"""Read-only metadata extraction for supported ForensiX file formats."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime
import hashlib
from io import BytesIO
import json
import mimetypes
from pathlib import Path
import struct
from typing import Any
from xml.etree import ElementTree
from zipfile import BadZipFile, ZipFile

from docx import Document
from docx.opc.exceptions import PackageNotFoundError
from lxml.etree import XMLSyntaxError
from PIL import ExifTags, Image, UnidentifiedImageError

from forensics.metadata_extractors import (
    MetadataExtractorError,
    extract_audio_metadata,
    extract_extended_metadata,
    extract_svg_metadata,
)

MAX_ANALYSIS_FILE_BYTES = 50 * 1024 * 1024
MAX_OFFICE_PACKAGE_ENTRIES = 2000
MAX_OFFICE_PACKAGE_PART_BYTES = 50 * 1024 * 1024
MAX_OFFICE_PACKAGE_UNCOMPRESSED_BYTES = 100 * 1024 * 1024
MAX_TEXT_DETECTION_BYTES = 10 * 1024 * 1024
_FORMAT_EXTENSIONS = {
    "PNG": {".png"},
    "JPEG": {".jpg", ".jpeg"},
    "BMP": {".bmp"},
    "GIF": {".gif"},
    "TIFF": {".tif", ".tiff"},
    "WEBP": {".webp"},
    "SVG": {".svg"},
    "WAV": {".wav"},
    "MP3": {".mp3"},
    "FLAC": {".flac"},
    "AAC": {".aac"},
    "OGG": {".ogg", ".opus"},
    "M4A": {".m4a", ".m4b"},
    "MP4": {".mp4"},
    "AVI": {".avi"},
    "MKV": {".mkv"},
    "MOV": {".mov"},
    "WEBM": {".webm"},
    "DOCX": {".docx"},
    "DOC": {".doc"},
    "PDF": {".pdf"},
    "XLSX": {".xlsx"},
    "XLS": {".xls"},
    "PPTX": {".pptx"},
    "PPT": {".ppt"},
    "CSV": {".csv"},
    "ZIP": {".zip"},
    "RAR": {".rar"},
    "7Z": {".7z"},
    "TAR": {".tar"},
    "GZ": {".gz", ".gzip", ".tgz"},
    "JSON": {".json"},
    "XML": {".xml"},
    "TXT": {".txt"},
    "HTML": {".html", ".htm"},
    "MARKDOWN": {".md", ".markdown"},
    "TEXT": {".log", ".ini", ".yaml", ".yml"},
}
_EXTENSION_FORMATS = {
    extension: file_format
    for file_format, extensions in _FORMAT_EXTENSIONS.items()
    for extension in extensions
}
_FORMAT_MIME_TYPES = {
    "PNG": "image/png",
    "JPEG": "image/jpeg",
    "BMP": "image/bmp",
    "GIF": "image/gif",
    "TIFF": "image/tiff",
    "WEBP": "image/webp",
    "SVG": "image/svg+xml",
    "WAV": "audio/wav",
    "MP3": "audio/mpeg",
    "FLAC": "audio/flac",
    "AAC": "audio/aac",
    "OGG": "audio/ogg",
    "M4A": "audio/mp4",
    "MP4": "video/mp4",
    "AVI": "video/x-msvideo",
    "MKV": "video/x-matroska",
    "MOV": "video/quicktime",
    "WEBM": "video/webm",
    "PDF": "application/pdf",
    "DOCX": "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
    "XLSX": "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
    "PPTX": "application/vnd.openxmlformats-officedocument.presentationml.presentation",
    "ZIP": "application/zip",
    "RAR": "application/vnd.rar",
    "7Z": "application/x-7z-compressed",
    "TAR": "application/x-tar",
    "GZ": "application/gzip",
    "JSON": "application/json",
    "XML": "application/xml",
    "CSV": "text/csv",
    "TXT": "text/plain",
    "HTML": "text/html",
    "MARKDOWN": "text/markdown",
    "TEXT": "text/plain",
}
_PNG_BINARY_INFO_KEYS = {"exif", "icc_profile"}
_WAV_INFO_TAGS = {
    b"IART": "Artist",
    b"ICMT": "Comment",
    b"ICOP": "Copyright",
    b"ICRD": "Creation date",
    b"IGNR": "Genre",
    b"IKEY": "Keywords",
    b"INAM": "Title",
    b"ISFT": "Software",
    b"ISRC": "Source",
    b"ITCH": "Technician",
}
_IMAGE_FORMATS = {"PNG", "JPEG", "BMP", "GIF", "TIFF", "WEBP"}
_OFFICE_ARCHIVE_PARTS = {
    "word/document.xml": "DOCX",
    "xl/workbook.xml": "XLSX",
    "ppt/presentation.xml": "PPTX",
}
_DOCX_REQUIRED_PARTS = {"[Content_Types].xml", "word/document.xml"}
_DOCX_APPLICATION_NAMESPACE = (
    "{http://schemas.openxmlformats.org/officeDocument/2006/extended-properties}"
)


class MetadataAnalysisError(Exception):
    """Base class for expected metadata analysis errors."""


class InvalidMetadataFileError(MetadataAnalysisError):
    """Raised when a supported file is corrupted or invalid."""


class UnsupportedMetadataFormatError(MetadataAnalysisError):
    """Raised when a file is not one of the supported analysis formats."""


@dataclass(frozen=True)
class MetadataReport:
    """Metadata and non-conclusive observations for one uploaded file."""

    filename: str
    file_size_bytes: int
    file_extension: str
    detected_format: str
    metadata: dict[str, str]
    observations: tuple[str, ...]
    mime_type: str
    sha256: str
    creation_timestamp: str
    modification_timestamp: str
    analysis_limited: bool

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON-serializable representation of this report."""
        basic_information = {
            "filename": self.filename,
            "file_extension": self.file_extension,
            "file_size_bytes": self.file_size_bytes,
            "file_size_readable": _readable_size(self.file_size_bytes),
            "detected_format": self.detected_format,
            "mime_type": self.mime_type,
            "creation_timestamp": self.creation_timestamp,
            "modification_timestamp": self.modification_timestamp,
            "sha256": self.sha256,
        }
        return {
            "filename": self.filename,
            "file_size_bytes": self.file_size_bytes,
            "file_extension": self.file_extension,
            "detected_format": self.detected_format,
            "mime_type": self.mime_type,
            "sha256": self.sha256,
            "basic_file_information": basic_information,
            "metadata": dict(self.metadata),
            "observations": list(self.observations),
            "forensic_observations": list(self.observations),
            "analysis_limited": self.analysis_limited,
        }

    def to_json(self) -> str:
        """Serialize this report as readable UTF-8-compatible JSON."""
        return json.dumps(self.to_dict(), ensure_ascii=False, indent=2)


def _display_value(value: Any, limit: int = 2048) -> str:
    if isinstance(value, bytes):
        rendered = value.decode("utf-8", errors="replace").strip("\x00")
        return rendered[:limit]
    if isinstance(value, (tuple, list)):
        rendered = ", ".join(_display_value(item, limit=limit) for item in value)
        return rendered[:limit]
    if value is None:
        return "Not Available"
    return str(value)[:limit]


def _readable_size(size: int) -> str:
    if size < 1024:
        return f"{size} bytes"
    if size < 1024 * 1024:
        return f"{size / 1024:.2f} KiB"
    return f"{size / (1024 * 1024):.2f} MiB"


def _make_report(
    filename: str,
    data: bytes,
    detected_format: str,
    metadata: dict[str, str],
    observations: list[str],
    *,
    mime_type: str | None = None,
    analysis_limited: bool = False,
) -> MetadataReport:
    extension = Path(filename).suffix.lower()
    expected_extensions = _FORMAT_EXTENSIONS.get(detected_format, set())
    if extension and expected_extensions and extension not in expected_extensions:
        observations.append(
            f"File extension '{extension}' does not match the detected "
            f"{detected_format} format (expected "
            f"{', '.join(sorted(expected_extensions))})."
        )
    missing_fields = [
        field
        for field, value in metadata.items()
        if value == "Not Available"
    ]
    if (
        missing_fields
        and set(metadata) != {"Format-specific metadata"}
        and not any("unavailable" in item.lower() for item in observations)
    ):
        observations.append(
            "Some format-specific fields are unavailable: "
            + ", ".join(missing_fields[:10])
            + ". Missing metadata is not, by itself, evidence of tampering."
        )

    return MetadataReport(
        filename=filename,
        file_size_bytes=len(data),
        file_extension=extension or "Not Available",
        detected_format=detected_format,
        metadata=metadata,
        observations=tuple(observations),
        mime_type=(
            mime_type
            or _FORMAT_MIME_TYPES.get(detected_format)
            or mimetypes.guess_type(filename)[0]
            or "Not Available"
        ),
        sha256=hashlib.sha256(data).hexdigest(),
        creation_timestamp="Not Available",
        modification_timestamp="Not Available",
        analysis_limited=analysis_limited,
    )


def _analyze_image(filename: str, data: bytes) -> MetadataReport:
    try:
        with Image.open(BytesIO(data)) as image:
            image_format = image.format
            image.load()
            width, height = image.size
            color_mode = image.mode
            frame_count = getattr(image, "n_frames", 1)
            image_info = dict(image.info)
            raw_exif = image.getexif()
    except (
        Image.DecompressionBombError,
        OSError,
        SyntaxError,
        UnidentifiedImageError,
        ValueError,
    ) as error:
        raise InvalidMetadataFileError(
            "The uploaded image is corrupted or cannot be read."
        ) from error

    if image_format not in _IMAGE_FORMATS:
        raise UnsupportedMetadataFormatError(
            f"Unsupported raster image format: {image_format or 'unknown'}."
        )

    exif_values: dict[str, str] = {}
    for tag_id, value in raw_exif.items():
        tag_name = ExifTags.TAGS.get(tag_id, str(tag_id))
        exif_values[tag_name] = _display_value(value)
    gps_values: dict[str, str] = {}
    for ifd_id, tag_names in (
        (0x8769, ExifTags.TAGS),
        (0x8825, ExifTags.GPSTAGS),
    ):
        try:
            ifd_values = raw_exif.get_ifd(ifd_id)
        except (AttributeError, KeyError, OSError, TypeError, ValueError):
            continue
        for tag_id, value in ifd_values.items():
            tag_name = tag_names.get(tag_id, str(tag_id))
            formatted = _display_value(value)
            if ifd_id == 0x8825:
                gps_values[tag_name] = formatted
            else:
                exif_values[tag_name] = formatted

    embedded_values = dict(exif_values)
    for key, value in image_info.items():
        if (
            isinstance(key, str)
            and key.lower() not in _PNG_BINARY_INFO_KEYS
            and isinstance(value, (str, int, float, tuple, list))
            or (
                isinstance(key, str)
                and key.lower() in {"comment", "description", "artist", "software"}
                and isinstance(value, bytes)
            )
        ):
            display_value = _display_value(value)
            if display_value and display_value != "Not Available":
                embedded_values[key] = display_value

    camera_make = exif_values.get("Make", "Not Available")
    camera_model = exif_values.get("Model", "Not Available")
    camera_parts = [
        value for value in (camera_make, camera_model) if value != "Not Available"
    ]
    date_tags = (
        "DateTimeOriginal",
        "DateTimeDigitized",
        "DateTime",
    )
    date_values = {
        tag: exif_values[tag] for tag in date_tags if tag in exif_values
    }
    image_dates = {
        str(key): _display_value(value)
        for key, value in image_info.items()
        if isinstance(key, str)
        and "time" in key.lower()
        and isinstance(value, (str, int, float))
    }
    date_values.update(image_dates)
    software = exif_values.get("Software", "Not Available")
    if software == "Not Available":
        software = next(
            (
                _display_value(value)
                for key, value in image_info.items()
                if isinstance(key, str)
                and key.lower() == "software"
                and value
            ),
            "Not Available",
        )

    metadata = {
        "Image format": image_format,
        "Width": str(width),
        "Height": str(height),
        "Dimensions": f"{width} x {height}",
        "Color mode": color_mode,
        "EXIF metadata": (
            json.dumps(exif_values, ensure_ascii=False, sort_keys=True)
            if exif_values
            else "Not Available"
        ),
        "GPS information": (
            json.dumps(gps_values, ensure_ascii=False, sort_keys=True)
            if gps_values
            else "Not Available"
        ),
        "Camera information": (
            " ".join(camera_parts) if camera_parts else "Not Available"
        ),
        "Date/time information": (
            json.dumps(date_values, ensure_ascii=False, sort_keys=True)
            if date_values
            else "Not Available"
        ),
        "Software": software,
        "Frame count": str(frame_count),
        "ICC profile": (
            f"Present ({len(image_info['icc_profile']):,} bytes)"
            if isinstance(image_info.get("icc_profile"), bytes)
            else "Not Available"
        ),
    }
    if embedded_values:
        metadata["Other embedded metadata"] = json.dumps(
            embedded_values, ensure_ascii=False, sort_keys=True
        )
    else:
        metadata["Other embedded metadata"] = "Not Available"

    observations: list[str] = []
    missing = [
        name
        for name, value in (
            ("camera information", metadata["Camera information"]),
            ("date/time information", metadata["Date/time information"]),
            ("software information", metadata["Software"]),
        )
        if value == "Not Available"
    ]
    if missing:
        observations.append(
            "Optional image metadata is unavailable: "
            + ", ".join(missing)
            + ". Missing metadata is not, by itself, evidence of tampering."
        )
    if software != "Not Available":
        observations.append(f"Embedded software metadata: {software}.")
    if len(set(date_values.values())) > 1:
        observations.append(
            "Image date/time fields differ; review timezone and editing context."
        )
    if image_format == "JPEG":
        end_marker = data.rfind(b"\xff\xd9")
        if end_marker >= 0 and data[end_marker + 2 :].strip(b"\x00\t\r\n "):
            observations.append(
                "Non-padding data follows the JPEG end marker; review the trailing "
                "bytes in context."
            )
    elif image_format == "PNG":
        end_marker = data.rfind(b"\x00\x00\x00\x00IEND\xaeB`\x82")
        if end_marker >= 0 and data[end_marker + 12 :].strip(b"\x00\t\r\n "):
            observations.append(
                "Non-padding data follows the PNG end chunk; review the trailing "
                "bytes in context."
            )

    return _make_report(
        filename, data, image_format, metadata, observations
    )


def _decode_text(data: bytes) -> tuple[str | None, str]:
    if data.startswith(b"\x00\x00\xfe\xff"):
        encodings = (("utf-32", "UTF-32"),)
    elif data.startswith(b"\xff\xfe\x00\x00"):
        encodings = (("utf-32", "UTF-32"),)
    elif data.startswith(b"\xef\xbb\xbf"):
        encodings = (("utf-8-sig", "UTF-8 with BOM"),)
    elif data.startswith(b"\xff\xfe"):
        encodings = (("utf-16", "UTF-16"),)
    elif data.startswith(b"\xfe\xff"):
        encodings = (("utf-16", "UTF-16"),)
    else:
        encodings = (("utf-8", "UTF-8"), ("cp1252", "Windows-1252 (heuristic)"))

    for encoding, label in encodings:
        try:
            return data.decode(encoding), label
        except UnicodeDecodeError:
            continue
    return None, "Not Available"


def _is_text_value(text: str | None) -> bool:
    if text is None or "\x00" in text:
        return False
    return not any(
        ord(character) < 32 and character not in "\t\n\r\f"
        for character in text
    )


def _analyze_text(filename: str, data: bytes) -> MetadataReport:
    text, encoding = _decode_text(data)
    if not _is_text_value(text):
        raise InvalidMetadataFileError("The uploaded TXT file is not valid text.")

    metadata = {
        "Encoding": encoding,
        "Embedded document metadata": (
            "Plain-text files generally do not contain standard embedded "
            "document metadata."
        ),
        "Source creation timestamp": "Not Available",
        "Source modification timestamp": "Not Available",
    }
    observations = [
        "Plain-text files generally have no standard embedded document metadata.",
        "Source filesystem timestamps are not included with browser uploads.",
    ]
    return _make_report(filename, data, "TXT", metadata, observations)


def _read_wav_info_tags(data: bytes) -> dict[str, str]:
    if len(data) < 12 or data[:4] != b"RIFF" or data[8:12] != b"WAVE":
        raise InvalidMetadataFileError("The uploaded file is not a valid RIFF/WAV file.")

    riff_end = 8 + struct.unpack_from("<I", data, 4)[0]
    if riff_end > len(data) or riff_end < 12:
        raise InvalidMetadataFileError("The WAV file has an invalid RIFF size.")

    tags: dict[str, str] = {}
    offset = 12
    while offset + 8 <= riff_end:
        chunk_id = data[offset : offset + 4]
        chunk_size = struct.unpack_from("<I", data, offset + 4)[0]
        chunk_start = offset + 8
        chunk_end = chunk_start + chunk_size
        if chunk_end > riff_end:
            raise InvalidMetadataFileError("The WAV file contains a truncated chunk.")

        if (
            chunk_id == b"LIST"
            and chunk_size >= 4
            and data[chunk_start : chunk_start + 4] == b"INFO"
        ):
            info_offset = chunk_start + 4
            while info_offset + 8 <= chunk_end:
                tag_id = data[info_offset : info_offset + 4]
                tag_size = struct.unpack_from("<I", data, info_offset + 4)[0]
                tag_start = info_offset + 8
                tag_end = tag_start + tag_size
                if tag_end > chunk_end:
                    raise InvalidMetadataFileError(
                        "The WAV INFO metadata contains a truncated tag."
                    )
                tag_name = _WAV_INFO_TAGS.get(
                    tag_id, tag_id.decode("ascii", "replace")
                )
                raw_tag_value = data[tag_start:tag_end].rstrip(b"\x00")
                try:
                    tag_value = raw_tag_value.decode("utf-8")
                except UnicodeDecodeError:
                    tag_value = raw_tag_value.decode("cp1252", errors="replace")
                if tag_value:
                    tags[tag_name] = tag_value
                info_offset = tag_end + (tag_size & 1)

        offset = chunk_end + (chunk_size & 1)
    return tags


def _analyze_audio(filename: str, data: bytes) -> MetadataReport:
    try:
        metadata = extract_audio_metadata(data, "WAV")
    except MetadataExtractorError as error:
        raise InvalidMetadataFileError(str(error)) from error

    tags = _read_wav_info_tags(data)
    if tags:
        mutagen_tags = metadata.get("Tags", "Not Available")
        try:
            parsed_tags = (
                json.loads(mutagen_tags)
                if mutagen_tags != "Not Available"
                else {}
            )
        except json.JSONDecodeError:
            parsed_tags = {}
        parsed_tags.update(tags)
        metadata["Tags"] = json.dumps(parsed_tags, ensure_ascii=False, sort_keys=True)
        metadata["Software"] = tags.get(
            "Software", metadata.get("Software", "Not Available")
        )

    metadata["Audio format"] = "WAV"
    observations = []
    if metadata.get("Tags") == "Not Available":
        observations.append(
            "No optional RIFF INFO tags were found; this is common and does not "
            "by itself indicate tampering."
        )
    else:
        try:
            wav_tags = json.loads(metadata["Tags"])
        except json.JSONDecodeError:
            wav_tags = {}
        missing_tags = [
            name
            for name in ("Artist", "Title", "Creation date", "Software")
            if name not in wav_tags
        ]
        if missing_tags:
            observations.append(
                "Optional WAV tags are unavailable: "
                + ", ".join(missing_tags)
                + ". Missing metadata is not, by itself, evidence of tampering."
            )
    if metadata.get("Software") != "Not Available":
        observations.append(
            f"Embedded software metadata: {metadata['Software']}."
        )
    return _make_report(filename, data, "WAV", metadata, observations)


def _format_datetime(value: datetime | None) -> str:
    return value.isoformat(sep=" ") if value is not None else "Not Available"


def _analyze_docx(filename: str, data: bytes) -> MetadataReport:
    try:
        with ZipFile(BytesIO(data)) as package:
            package_infos = package.infolist()
            if (
                len(package_infos) > MAX_OFFICE_PACKAGE_ENTRIES
                or sum(info.file_size for info in package_infos)
                > MAX_OFFICE_PACKAGE_UNCOMPRESSED_BYTES
                or any(
                    info.file_size > MAX_OFFICE_PACKAGE_PART_BYTES
                    for info in package_infos
                )
            ):
                raise InvalidMetadataFileError(
                    "The DOCX package exceeds metadata analysis resource limits."
                )
            package_parts = {info.filename for info in package_infos}
            app_properties = (
                package.read("docProps/app.xml")
                if "docProps/app.xml" in package_parts
                else None
            )
    except BadZipFile as error:
        raise InvalidMetadataFileError(
            "The uploaded DOCX file is corrupted or incomplete."
        ) from error

    if not _DOCX_REQUIRED_PARTS.issubset(package_parts):
        raise UnsupportedMetadataFormatError(
            "The uploaded ZIP file is not a valid Microsoft Word DOCX document."
        )

    try:
        document = Document(BytesIO(data))
        properties = document.core_properties
    except (
        BadZipFile,
        KeyError,
        OSError,
        PackageNotFoundError,
        ValueError,
        XMLSyntaxError,
    ) as error:
        raise InvalidMetadataFileError(
            "The uploaded DOCX file is corrupted or cannot be read."
        ) from error

    application = "Not Available"
    if app_properties:
        try:
            app_root = ElementTree.fromstring(app_properties)
        except ElementTree.ParseError as error:
            raise InvalidMetadataFileError(
                "The DOCX application metadata is malformed."
            ) from error
        application = (
            app_root.findtext(f"{_DOCX_APPLICATION_NAMESPACE}Application")
            or "Not Available"
        )
        metadata_properties = {
            name: app_root.findtext(f"{_DOCX_APPLICATION_NAMESPACE}{name}")
            for name in ("Pages", "Words", "Characters", "Company")
        }
    else:
        metadata_properties = {
            name: None for name in ("Pages", "Words", "Characters", "Company")
        }

    created = properties.created
    modified = properties.modified
    metadata = {
        "Title": properties.title or "Not Available",
        "Author": properties.author or "Not Available",
        "Subject": properties.subject or "Not Available",
        "Creator": properties.author or "Not Available",
        "Last modified by": properties.last_modified_by or "Not Available",
        "Created": _format_datetime(created),
        "Modified": _format_datetime(modified),
        "Revision": str(properties.revision) if properties.revision else "Not Available",
        "Software": application,
        "Embedded objects": str(
            sum(part.startswith("word/embeddings/") for part in package_parts)
        ),
    }
    metadata.update(
        {
            name: _display_value(value)
            for name, value in metadata_properties.items()
        }
    )
    observations = []
    missing = [
        name
        for name in (
            "Title",
            "Author",
            "Subject",
            "Last modified by",
            "Created",
            "Modified",
            "Software",
        )
        if metadata[name] == "Not Available"
    ]
    if missing:
        observations.append(
            "Optional DOCX properties are unavailable: "
            + ", ".join(missing)
            + ". Missing metadata is not, by itself, evidence of tampering."
        )
    if created is not None and modified is not None:
        try:
            if modified < created:
                observations.append(
                    "The DOCX modification timestamp predates its creation "
                    "timestamp; review timezone and document history."
                )
        except TypeError:
            observations.append(
                "The DOCX timestamps have incompatible timezone information; "
                "review their context before comparing them."
            )
    if metadata["Software"] != "Not Available":
        observations.append(
            f"Application metadata indicates: {metadata['Software']}."
        )
    return _make_report(filename, data, "DOCX", metadata, observations)


def _identify_office_archive(data: bytes) -> str | None:
    try:
        with ZipFile(BytesIO(data)) as package:
            parts = set(package.namelist())
    except (BadZipFile, OSError):
        return None
    for required_part, file_format in _OFFICE_ARCHIVE_PARTS.items():
        if required_part in parts:
            return file_format
    return None


def _detect_by_signature(filename: str, data: bytes) -> str | None:
    extension = Path(filename).suffix.lower()
    if data.startswith(b"\x89PNG\r\n\x1a\n"):
        return "PNG"
    if data.startswith(b"\xff\xd8\xff"):
        return "JPEG"
    if data.startswith(b"BM"):
        return "BMP"
    if data.startswith((b"GIF87a", b"GIF89a")):
        return "GIF"
    if data.startswith((b"II*\x00", b"MM\x00*")):
        return "TIFF"
    if len(data) >= 12 and data[:4] == b"RIFF":
        riff_type = data[8:12]
        if riff_type == b"WAVE":
            return "WAV"
        if riff_type == b"WEBP":
            return "WEBP"
        if riff_type == b"AVI ":
            return "AVI"
    if data.startswith(b"fLaC"):
        return "FLAC"
    if data.startswith(b"OggS"):
        return "OGG"
    if len(data) > 2 and data[0] == 0xFF and data[1] & 0xF6 == 0xF0:
        return "AAC"
    if data.startswith(b"ID3") or (
        len(data) > 1
        and data[0] == 0xFF
        and data[1] & 0xE0 == 0xE0
    ):
        return "MP3"
    if len(data) >= 12 and data[4:8] == b"ftyp":
        brand = data[8:12].lower()
        if brand in {b"m4a ", b"m4b ", b"m4p ", b"f4a "}:
            return "M4A"
        return "MOV" if brand == b"qt  " else "MP4"
    if data.startswith(b"\x1a\x45\xdf\xa3"):
        return "WEBM" if b"webm" in data[:1024].lower() else "MKV"
    if data.startswith(b"%PDF-"):
        return "PDF"
    if data.startswith(b"Rar!\x1a\x07"):
        return "RAR"
    if data.startswith(b"7z\xbc\xaf\x27\x1c"):
        return "7Z"
    if data.startswith(b"\x1f\x8b"):
        return "GZ"
    if len(data) > 262 and data[257:262] == b"ustar":
        return "TAR"
    if data.startswith(b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"):
        return {
            ".doc": "DOC",
            ".xls": "XLS",
            ".ppt": "PPT",
        }.get(extension, "OLE Compound File")
    if data.startswith(b"PK"):
        if len(data) <= 10 * 1024 * 1024:
            office_format = _identify_office_archive(data)
            if office_format:
                return office_format
        return "ZIP"
    return None


def _detect_text_format(filename: str, data: bytes) -> str | None:
    extension = Path(filename).suffix.lower()
    if extension in {
        ".json",
        ".xml",
        ".csv",
        ".txt",
        ".html",
        ".htm",
        ".md",
        ".markdown",
        ".log",
        ".ini",
        ".yaml",
        ".yml",
    }:
        return _EXTENSION_FORMATS[extension]

    sample = data[:4096].lstrip(b"\xef\xbb\xbf \t\r\n")
    if not sample:
        return None
    if sample.lower().startswith((b"<!doctype html", b"<html")):
        return "HTML"
    if sample.startswith((b"{", b"[")):
        if len(data) > MAX_TEXT_DETECTION_BYTES:
            return "JSON"
        try:
            json.loads(data.decode("utf-8-sig"))
            return "JSON"
        except (UnicodeDecodeError, json.JSONDecodeError, RecursionError):
            pass
    if sample.startswith(b"<"):
        if len(data) > MAX_TEXT_DETECTION_BYTES:
            return "XML"
        try:
            root = ElementTree.fromstring(data)
        except (ElementTree.ParseError, ValueError):
            return None
        return (
            "SVG"
            if root.tag.rsplit("}", 1)[-1].lower() == "svg"
            else "XML"
        )
    return None


def detect_file_format(filename: str, data: bytes) -> str:
    """Identify a file using content signatures first, then its extension."""
    detected_format = _detect_by_signature(filename, data)
    if detected_format:
        return detected_format

    text_format = _detect_text_format(filename, data)
    if text_format:
        return text_format

    extension = Path(filename).suffix.lower()
    return _EXTENSION_FORMATS.get(extension, "Unknown")


def _base_report(
    filename: str,
    data: bytes,
    detected_format: str,
    observations: list[str],
    *,
    analysis_limited: bool = False,
) -> MetadataReport:
    metadata = {"Format-specific metadata": "Not Available"}
    return _make_report(
        filename,
        data,
        detected_format,
        metadata,
        observations,
        analysis_limited=analysis_limited,
    )


def _trailing_data_observations(
    detected_format: str, data: bytes
) -> list[str]:
    if detected_format == "PDF":
        eof_marker = data.rfind(b"%%EOF")
        if eof_marker >= 0 and data[eof_marker + 5 :].strip(b"\x00\t\r\n "):
            return [
                "Non-whitespace data follows the PDF end marker; review the "
                "trailing bytes in context."
            ]
    if detected_format == "BMP" and len(data) >= 6:
        declared_size = int.from_bytes(data[2:6], "little")
        if 0 < declared_size < len(data):
            return [
                "The BMP header declares a shorter file size than the uploaded "
                "data; review the trailing bytes in context."
            ]
    return []


def analyze_metadata_file(filename: str, data: bytes) -> MetadataReport:
    """Identify and analyze a file without modifying its bytes or extracting contents."""
    if not isinstance(data, bytes):
        raise TypeError("data must be bytes")
    if not isinstance(filename, str) or not filename:
        raise ValueError("filename must be a non-empty string")

    detected_format = detect_file_format(filename, data)
    if len(data) > MAX_ANALYSIS_FILE_BYTES:
        observations = [
            f"Format-specific parsing was skipped because the file exceeds "
            f"the {MAX_ANALYSIS_FILE_BYTES // (1024 * 1024)} MiB analysis limit."
        ]
        return _base_report(
            filename,
            data,
            detected_format,
            observations,
            analysis_limited=True,
        )

    try:
        if detected_format in _IMAGE_FORMATS:
            report = _analyze_image(filename, data)
        elif detected_format == "SVG":
            if len(data) > 10 * 1024 * 1024:
                metadata = {"Format-specific metadata": "Not Available"}
                observations = [
                    "SVG parsing was skipped because the file exceeds the "
                    "10 MiB structured-data parsing limit."
                ]
            else:
                metadata = extract_svg_metadata(data)
                observations = []
            report = _make_report(
                filename, data, detected_format, metadata, observations
            )
        elif detected_format == "WAV":
            report = _analyze_audio(filename, data)
        elif detected_format in {"MP3", "FLAC", "AAC", "OGG", "M4A"}:
            metadata, observations = extract_extended_metadata(
                detected_format, data
            )
            report = _make_report(
                filename, data, detected_format, metadata, observations
            )
        elif detected_format == "DOCX":
            report = _analyze_docx(filename, data)
        elif detected_format == "TXT":
            report = _analyze_text(filename, data)
        else:
            metadata, observations = extract_extended_metadata(
                detected_format, data
            )
            report = _make_report(
                filename, data, detected_format, metadata, observations
            )
    except (MetadataAnalysisError, MetadataExtractorError) as error:
        report = _base_report(
            filename,
            data,
            detected_format,
            [
                "Format-specific metadata could not be fully read: "
                f"{error}. Basic file information is still available."
            ],
        )

    additional_observations = _trailing_data_observations(
        detected_format, data
    )
    if additional_observations:
        report = MetadataReport(
            filename=report.filename,
            file_size_bytes=report.file_size_bytes,
            file_extension=report.file_extension,
            detected_format=report.detected_format,
            metadata=report.metadata,
            observations=tuple(
                (*report.observations, *additional_observations)
            ),
            mime_type=report.mime_type,
            sha256=report.sha256,
            creation_timestamp=report.creation_timestamp,
            modification_timestamp=report.modification_timestamp,
            analysis_limited=report.analysis_limited,
        )
    if not report.observations:
        report = MetadataReport(
            filename=report.filename,
            file_size_bytes=report.file_size_bytes,
            file_extension=report.file_extension,
            detected_format=report.detected_format,
            metadata=report.metadata,
            observations=(
                "No specific anomalies were identified by the available "
                "checks. This is not a determination that the file is authentic."
            ),
            mime_type=report.mime_type,
            sha256=report.sha256,
            creation_timestamp=report.creation_timestamp,
            modification_timestamp=report.modification_timestamp,
            analysis_limited=report.analysis_limited,
        )
    return report
