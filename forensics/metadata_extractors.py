"""Format-specific, read-only metadata extractors."""

from __future__ import annotations

import csv
from datetime import datetime, timezone
from io import BytesIO, StringIO
import json
import re
import struct
import tarfile
from typing import Any
import wave
from xml.etree import ElementTree
from zipfile import BadZipFile, ZipFile

from mutagen import File as MutagenFile
from mutagen import MutagenError
from pypdf import PdfReader
from pypdf.errors import FileNotDecryptedError, PdfReadError


MAX_ARCHIVE_ENTRIES = 1000
MAX_REPORTED_ARCHIVE_NAMES = 100
MAX_STRUCTURED_ROWS = 10000
MAX_ARCHIVE_ANALYSIS_BYTES = 10 * 1024 * 1024
MAX_STRUCTURED_FILE_BYTES = 10 * 1024 * 1024
MAX_OFFICE_PACKAGE_ENTRIES = 2000
MAX_OFFICE_PACKAGE_PART_BYTES = 50 * 1024 * 1024
MAX_OFFICE_PACKAGE_UNCOMPRESSED_BYTES = 100 * 1024 * 1024
_CORE_PROPERTIES_NS = (
    "{http://schemas.openxmlformats.org/package/2006/metadata/core-properties}"
)
_DC_NS = "{http://purl.org/dc/elements/1.1/}"
_DCTERMS_NS = "{http://purl.org/dc/terms/}"
_APP_NS = (
    "{http://schemas.openxmlformats.org/officeDocument/2006/extended-properties}"
)


class MetadataExtractorError(Exception):
    """Raised when a format-specific parser cannot read a file."""


def _display(value: Any, limit: int = 2048) -> str:
    if isinstance(value, bytes):
        rendered = value.decode("utf-8", errors="replace").strip("\x00")
    elif isinstance(value, (list, tuple)):
        rendered = ", ".join(_display(item, limit=limit) for item in value)
    elif value is None:
        return "Not Available"
    else:
        rendered = str(value)
    return rendered[:limit]


def _xml_root(data: bytes, label: str) -> ElementTree.Element:
    try:
        return ElementTree.fromstring(data)
    except ElementTree.ParseError as error:
        raise MetadataExtractorError(f"The {label} XML is malformed.") from error


def extract_svg_metadata(data: bytes) -> dict[str, str]:
    root = _xml_root(data, "SVG")
    if root.tag.rsplit("}", 1)[-1].lower() != "svg":
        raise MetadataExtractorError("The XML file is not an SVG image.")

    fields = {
        "SVG width": root.attrib.get("width", "Not Available"),
        "SVG height": root.attrib.get("height", "Not Available"),
        "SVG viewBox": root.attrib.get("viewBox", "Not Available"),
    }
    for label, local_name in (("Title", "title"), ("Description", "desc")):
        element = next(
            (
                node
                for node in root.iter()
                if node.tag.rsplit("}", 1)[-1].lower() == local_name
            ),
            None,
        )
        fields[f"SVG {label}"] = (
            _display(" ".join(element.itertext()).strip())
            if element is not None and " ".join(element.itertext()).strip()
            else "Not Available"
        )
    return fields


def extract_audio_metadata(data: bytes, detected_format: str) -> dict[str, str]:
    if detected_format == "WAV":
        try:
            with wave.open(BytesIO(data), "rb") as audio:
                channels = audio.getnchannels()
                sample_width = audio.getsampwidth()
                sample_rate = audio.getframerate()
                frame_count = audio.getnframes()
                compression = audio.getcomptype()
        except (EOFError, OSError, ValueError, wave.Error) as error:
            raise MetadataExtractorError(
                "The WAV file is corrupted or cannot be read."
            ) from error
        if channels <= 0 or sample_rate <= 0 or frame_count < 0:
            raise MetadataExtractorError("The WAV file has invalid audio properties.")
        duration = frame_count / sample_rate
        fields = {
            "Duration (seconds)": f"{duration:.6f}",
            "Sample rate (Hz)": str(sample_rate),
            "Channels": f"{channels} ({'mono' if channels == 1 else 'stereo' if channels == 2 else 'multi-channel'})",
            "Sample width (bytes)": str(sample_width),
            "Bit depth": str(sample_width * 8),
            "Frame count": str(frame_count),
            "Codec": "PCM" if compression == "NONE" else compression,
        }
    else:
        fields = {}

    try:
        audio_file = MutagenFile(BytesIO(data), easy=False)
    except (EOFError, OSError, MutagenError, ValueError) as error:
        if detected_format == "WAV":
            audio_file = None
        else:
            raise MetadataExtractorError(
                f"The {detected_format} audio metadata could not be read."
            ) from error

    if audio_file is None:
        if detected_format == "WAV":
            fields["Tags"] = "Not Available"
            fields["Artist"] = "Not Available"
            fields["Software"] = "Not Available"
            return fields
        raise MetadataExtractorError(
            f"The {detected_format} audio metadata could not be read."
        )

    info = getattr(audio_file, "info", None)
    duration = getattr(info, "length", None)
    sample_rate = getattr(info, "sample_rate", None)
    channels = getattr(info, "channels", None)
    bitrate = getattr(info, "bitrate", None)
    bits_per_sample = getattr(info, "bits_per_sample", None)
    codec = getattr(info, "codec", None) or type(info).__name__ if info else "Not Available"
    if duration is not None:
        fields["Duration (seconds)"] = f"{float(duration):.6f}"
    if sample_rate is not None:
        fields["Sample rate (Hz)"] = str(sample_rate)
    if channels is not None:
        if detected_format != "WAV":
            fields["Channels"] = str(channels)
    if bitrate is not None:
        fields["Bitrate (bits/second)"] = str(bitrate)
    if bits_per_sample is not None:
        fields["Bit depth"] = str(bits_per_sample)
    fields["Codec"] = _display(codec)

    tags = getattr(audio_file, "tags", None)
    normalized_tags = {
        _display(key, limit=128): _display(value)
        for key, value in list(tags.items())[:100]
    } if tags else {}
    fields["Tags"] = (
        json.dumps(normalized_tags, ensure_ascii=False, sort_keys=True)
        if normalized_tags
        else "Not Available"
    )
    fields["Artist"] = normalized_tags.get(
        "Artist", normalized_tags.get("TPE1", "Not Available")
    )
    fields["Software"] = normalized_tags.get(
        "Software", normalized_tags.get("ISFT", "Not Available")
    )
    return fields


def _package_properties(package: ZipFile) -> dict[str, str]:
    parts = set(package.namelist())
    fields: dict[str, str] = {}
    if "docProps/core.xml" in parts:
        root = _xml_root(package.read("docProps/core.xml"), "Office core properties")
        for label, namespace, name in (
            ("Title", _DC_NS, "title"),
            ("Subject", _DC_NS, "subject"),
            ("Creator", _DC_NS, "creator"),
            ("Last modified by", _CORE_PROPERTIES_NS, "lastModifiedBy"),
            ("Revision", _CORE_PROPERTIES_NS, "revision"),
            ("Created", _DCTERMS_NS, "created"),
            ("Modified", _DCTERMS_NS, "modified"),
            ("Description", _DC_NS, "description"),
            ("Keywords", _CORE_PROPERTIES_NS, "keywords"),
        ):
            element = root.find(f"{namespace}{name}")
            fields[label] = (
                _display(element.text)
                if element is not None and element.text
                else "Not Available"
            )
        fields["Author"] = fields["Creator"]
    else:
        for label in (
            "Title",
            "Subject",
            "Creator",
            "Last modified by",
            "Revision",
            "Created",
            "Modified",
            "Description",
            "Keywords",
            "Author",
        ):
            fields[label] = "Not Available"

    if "docProps/app.xml" in parts:
        root = _xml_root(package.read("docProps/app.xml"), "Office application properties")
        for label, name in (
            ("Software", "Application"),
            ("Company", "Company"),
            ("Pages", "Pages"),
            ("Words", "Words"),
            ("Characters", "Characters"),
            ("Slides", "Slides"),
            ("Worksheets", "Worksheets"),
        ):
            element = root.find(f"{_APP_NS}{name}")
            fields[label] = (
                _display(element.text)
                if element is not None and element.text
                else "Not Available"
            )
    else:
        fields["Software"] = "Not Available"

    if "xl/workbook.xml" in parts:
        root = _xml_root(package.read("xl/workbook.xml"), "Excel workbook")
        spreadsheet_ns = "{http://schemas.openxmlformats.org/spreadsheetml/2006/main}"
        sheets = [
            node.attrib.get("name", "Not Available")
            for node in root.iter(f"{spreadsheet_ns}sheet")
        ]
        fields["Worksheet count"] = str(len(sheets))
        fields["Worksheet names"] = ", ".join(sheets[:100]) or "Not Available"
    elif "ppt/presentation.xml" in parts:
        slides = [
            name
            for name in parts
            if re.fullmatch(r"ppt/slides/slide\d+\.xml", name)
        ]
        fields["Slide count"] = str(len(slides))
    elif "word/document.xml" in parts:
        fields.setdefault("Pages", "Not Available")

    return fields


def _extract_office(data: bytes, detected_format: str) -> dict[str, str]:
    try:
        with ZipFile(BytesIO(data)) as package:
            parts = package.infolist()
            if (
                len(parts) > MAX_OFFICE_PACKAGE_ENTRIES
                or sum(part.file_size for part in parts)
                > MAX_OFFICE_PACKAGE_UNCOMPRESSED_BYTES
                or any(
                    part.file_size > MAX_OFFICE_PACKAGE_PART_BYTES
                    for part in parts
                )
            ):
                raise MetadataExtractorError(
                    f"The {detected_format} package exceeds metadata analysis "
                    "resource limits."
                )
            return _package_properties(package)
    except (BadZipFile, KeyError, OSError) as error:
        raise MetadataExtractorError(
            f"The {detected_format} package is corrupted or incomplete."
        ) from error


def extract_pdf_metadata(data: bytes) -> dict[str, str]:
    try:
        reader = PdfReader(
            BytesIO(data),
            strict=False,
            root_object_recovery_limit=1000,
            xref_stream_maximum_entries=100000,
            xref_rebuild_maximum_entries=100000,
        )
        if reader.is_encrypted:
            return {
                "Encrypted": "Yes",
                "Page count": "Not Available",
                "Document metadata": "Not Available",
            }
        pdf_info = reader.metadata
        page_count = len(reader.pages)
    except (FileNotDecryptedError, OSError, PdfReadError, ValueError) as error:
        raise MetadataExtractorError(
            "The PDF is corrupted, encrypted, or cannot be parsed."
        ) from error

    metadata = {
        "Encrypted": "No",
        "Page count": str(page_count),
        "Title": _display(getattr(pdf_info, "title", None)),
        "Author": _display(getattr(pdf_info, "author", None)),
        "Subject": _display(getattr(pdf_info, "subject", None)),
        "Creator": _display(getattr(pdf_info, "creator", None)),
        "Producer": _display(getattr(pdf_info, "producer", None)),
        "Software": _display(
            getattr(pdf_info, "producer", None)
            or getattr(pdf_info, "creator", None)
        ),
        "Created": _display(getattr(pdf_info, "creation_date", None)),
        "Modified": _display(getattr(pdf_info, "modification_date", None)),
    }
    return metadata


def _parse_metadata_datetime(value: str) -> datetime | None:
    if value == "Not Available":
        return None
    if value.startswith("D:") and len(value) >= 16:
        try:
            return datetime.strptime(value[2:16], "%Y%m%d%H%M%S")
        except ValueError:
            return None
    try:
        return datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None


def _extract_zip(data: bytes) -> tuple[dict[str, str], list[str]]:
    try:
        with ZipFile(BytesIO(data)) as archive:
            all_entries = archive.infolist()
    except (BadZipFile, OSError) as error:
        raise MetadataExtractorError("The ZIP archive is corrupted.") from error

    entries = all_entries[:MAX_ARCHIVE_ENTRIES]
    names = [
        entry.filename[:1024]
        for entry in entries[:MAX_REPORTED_ARCHIVE_NAMES]
    ]
    total_uncompressed = sum(entry.file_size for entry in all_entries)
    total_compressed = sum(entry.compress_size for entry in all_entries)
    compression_types = sorted({str(entry.compress_type) for entry in all_entries})
    suspicious_paths = [
        entry.filename
        for entry in entries
        if entry.filename.startswith(("/", "\\"))
        or ".." in entry.filename.replace("\\", "/").split("/")
    ]
    observations = []
    if len(all_entries) > MAX_ARCHIVE_ENTRIES:
        observations.append(
            f"Archive contains more than {MAX_ARCHIVE_ENTRIES} entries; "
            "only a bounded listing was inspected."
        )
    if total_uncompressed > 1024 * 1024 * 1024:
        observations.append(
            "Archive declares more than 1 GiB of uncompressed content; "
            "contents were not extracted."
        )
    if total_compressed and total_uncompressed / total_compressed > 1000:
        observations.append(
            "Archive metadata indicates a compression ratio above 1000:1; "
            "contents were not extracted."
        )
    if suspicious_paths:
        observations.append(
            "Archive includes absolute or parent-directory paths; no entries "
            "were extracted."
        )
    metadata = {
        "Archive format": "ZIP",
        "Entry count": str(len(all_entries)),
        "Reported file names": json.dumps(names, ensure_ascii=False),
        "Uncompressed size (bytes)": str(total_uncompressed),
        "Compressed size (bytes)": str(total_compressed),
        "Compression methods": ", ".join(compression_types) or "Not Available",
        "Encrypted entries": (
            "Yes"
            if any(entry.flag_bits & 0x1 for entry in all_entries)
            else "No"
        ),
    }
    return metadata, observations


def _extract_tar(data: bytes) -> tuple[dict[str, str], list[str]]:
    try:
        with tarfile.open(fileobj=BytesIO(data), mode="r:") as archive:
            members = []
            total_size = 0
            for member in archive:
                members.append(member)
                total_size += member.size
                if len(members) > MAX_ARCHIVE_ENTRIES:
                    break
    except (OSError, tarfile.TarError) as error:
        raise MetadataExtractorError("The TAR archive is corrupted.") from error

    names = [
        member.name[:1024]
        for member in members[:MAX_REPORTED_ARCHIVE_NAMES]
    ]
    observations = []
    if len(members) > MAX_ARCHIVE_ENTRIES:
        observations.append(
            f"TAR archive exceeds the {MAX_ARCHIVE_ENTRIES}-entry inspection limit."
        )
    if any(
        member.name.startswith(("/", "\\"))
        or ".." in member.name.replace("\\", "/").split("/")
        for member in members
    ):
        observations.append(
            "TAR archive includes absolute or parent-directory paths; no entries "
            "were extracted."
        )
    return {
        "Archive format": "TAR",
        "Entry count inspected": str(min(len(members), MAX_ARCHIVE_ENTRIES)),
        "Reported file names": json.dumps(names, ensure_ascii=False),
        "Uncompressed size inspected (bytes)": str(total_size),
        "Compression": "None (uncompressed TAR)",
    }, observations


def _extract_csv(data: bytes) -> dict[str, str]:
    try:
        text = data.decode("utf-8-sig")
    except UnicodeDecodeError:
        text = data.decode("cp1252", errors="replace")
    reader = csv.reader(StringIO(text))
    row_count = 0
    column_count = 0
    truncated = False
    try:
        for row in reader:
            row_count += 1
            if row_count == 1:
                column_count = len(row)
            if row_count >= MAX_STRUCTURED_ROWS:
                truncated = True
                break
    except csv.Error as error:
        raise MetadataExtractorError("The CSV file is malformed.") from error
    return {
        "Row count inspected": str(row_count),
        "Column count": str(column_count),
        "Row limit reached": "Yes" if truncated else "No",
    }


def extract_structured_metadata(
    detected_format: str, data: bytes
) -> dict[str, str]:
    if detected_format == "JSON":
        try:
            value = json.loads(data.decode("utf-8-sig"))
        except (UnicodeDecodeError, json.JSONDecodeError, RecursionError) as error:
            raise MetadataExtractorError("The JSON file is malformed.") from error
        if isinstance(value, dict):
            return {
                "JSON top-level type": "Object",
                "Top-level key count": str(len(value)),
                "Top-level keys": ", ".join(str(key) for key in list(value)[:100])
                or "Not Available",
            }
        if isinstance(value, list):
            return {
                "JSON top-level type": "Array",
                "Top-level item count": str(len(value)),
            }
        return {"JSON top-level type": type(value).__name__}

    if detected_format == "XML":
        root = _xml_root(data, "document")
        return {
            "XML root element": root.tag,
            "Root attribute count": str(len(root.attrib)),
            "Direct child count": str(len(root)),
        }

    if detected_format == "CSV":
        return _extract_csv(data)

    return {}


def _extract_gzip_header(data: bytes) -> dict[str, str]:
    if len(data) < 10 or data[:2] != b"\x1f\x8b":
        raise MetadataExtractorError("The GZIP header is incomplete.")
    flags = data[3]
    if flags & 0xE0:
        raise MetadataExtractorError("The GZIP header uses reserved flag bits.")
    timestamp = struct.unpack_from("<I", data, 4)[0]
    try:
        modified = (
            datetime.fromtimestamp(timestamp, timezone.utc).isoformat()
            if timestamp
            else "Not Available"
        )
    except (OSError, OverflowError, ValueError):
        modified = "Not Available"
    return {
        "Archive format": "GZIP",
        "Compression method": str(data[2]),
        "Header modification time (UTC)": modified,
        "Original filename in header": (
            "Present" if flags & 0x08 else "Not Available"
        ),
        "Comment in header": "Present" if flags & 0x10 else "Not Available",
    }


def extract_extended_metadata(
    detected_format: str, data: bytes
) -> tuple[dict[str, str], list[str]]:
    """Dispatch parsers outside the existing PNG/BMP/WAV/TXT/DOCX handlers."""
    if detected_format in {"MP3", "FLAC", "AAC", "OGG", "M4A"}:
        return extract_audio_metadata(data, detected_format), []
    if detected_format == "PDF":
        metadata = extract_pdf_metadata(data)
        created = _parse_metadata_datetime(metadata["Created"])
        modified = _parse_metadata_datetime(metadata["Modified"])
        observations = []
        if created is not None and modified is not None:
            try:
                if modified < created:
                    observations.append(
                        "The PDF modification timestamp predates its creation "
                        "timestamp; review timezone and document history."
                    )
            except TypeError:
                observations.append(
                    "The PDF timestamps have incompatible timezone information; "
                    "review their context before comparing them."
                )
        return metadata, observations
    if detected_format in {"XLSX", "PPTX"}:
        return _extract_office(data, detected_format), []
    if detected_format == "ZIP":
        if len(data) > MAX_ARCHIVE_ANALYSIS_BYTES:
            return (
                {"Format-specific metadata": "Not Available"},
                [
                    "Archive listing was skipped because the file exceeds "
                    "the 10 MiB archive-analysis limit; no entries were extracted."
                ],
            )
        return _extract_zip(data)
    if detected_format == "TAR":
        if len(data) > MAX_ARCHIVE_ANALYSIS_BYTES:
            return (
                {"Format-specific metadata": "Not Available"},
                [
                    "Archive listing was skipped because the file exceeds "
                    "the 10 MiB archive-analysis limit; no entries were extracted."
                ],
            )
        return _extract_tar(data)
    if detected_format in {"JSON", "XML", "CSV"}:
        if len(data) > MAX_STRUCTURED_FILE_BYTES:
            return (
                {"Format-specific metadata": "Not Available"},
                [
                    "Structured-data parsing was skipped because the file "
                    "exceeds the 10 MiB parsing limit."
                ],
            )
        return extract_structured_metadata(detected_format, data), []
    if detected_format == "SVG":
        return extract_svg_metadata(data), []
    if detected_format == "GZ":
        return _extract_gzip_header(data), []
    if detected_format in {"HTML", "MARKDOWN", "TEXT"}:
        try:
            text = data.decode("utf-8-sig")
            encoding = "UTF-8"
        except UnicodeDecodeError:
            text = data.decode("cp1252", errors="replace")
            encoding = "Windows-1252 (heuristic)"
        return {
            "Encoding": encoding,
            "Character count": str(len(text)),
            "Line count": str(text.count("\n") + (1 if text else 0)),
            "Embedded document metadata": (
                "Not Available; plain text generally has no standard "
                "embedded document metadata."
            ),
        }, []

    observations = [
        "No specialized extractor is configured for this format; only basic "
        "file information and its hash were collected."
    ]
    if detected_format in {"MP4", "AVI", "MKV", "MOV", "WEBM"}:
        observations.append(
            "Video stream details require a dedicated media probe and are not "
            "available in this installation."
        )
    if detected_format in {"DOC", "XLS", "PPT", "RAR", "7Z", "GZ"}:
        observations.append(
            "The file format was identified, but internal contents were not "
            "parsed or extracted."
        )
    return {"Format-specific metadata": "Not Available"}, observations
