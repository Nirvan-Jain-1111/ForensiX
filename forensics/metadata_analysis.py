"""Read-only metadata extraction for supported ForensiX file formats."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime
from io import BytesIO
import json
from pathlib import Path
import struct
from typing import Any
import wave
from xml.etree import ElementTree
from zipfile import BadZipFile, ZipFile

from docx import Document
from docx.opc.exceptions import PackageNotFoundError
from lxml.etree import XMLSyntaxError
from PIL import ExifTags, Image, UnidentifiedImageError


_FORMAT_EXTENSIONS = {
    "PNG": ".png",
    "BMP": ".bmp",
    "WAV": ".wav",
    "DOCX": ".docx",
    "TXT": ".txt",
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

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON-serializable representation of this report."""
        return {
            "filename": self.filename,
            "file_size_bytes": self.file_size_bytes,
            "file_extension": self.file_extension,
            "detected_format": self.detected_format,
            "metadata": dict(self.metadata),
            "observations": list(self.observations),
        }

    def to_json(self) -> str:
        """Serialize this report as readable UTF-8-compatible JSON."""
        return json.dumps(self.to_dict(), ensure_ascii=False, indent=2)


def _display_value(value: Any) -> str:
    if isinstance(value, bytes):
        return value.decode("utf-8", errors="replace").strip("\x00")
    if isinstance(value, (tuple, list)):
        return ", ".join(_display_value(item) for item in value)
    if value is None:
        return "Not Available"
    return str(value)


def _make_report(
    filename: str,
    data: bytes,
    detected_format: str,
    metadata: dict[str, str],
    observations: list[str],
) -> MetadataReport:
    extension = Path(filename).suffix.lower()
    expected_extension = _FORMAT_EXTENSIONS[detected_format]
    if extension and extension != expected_extension:
        observations.append(
            f"File extension '{extension}' does not match the detected "
            f"{detected_format} format (expected '{expected_extension}')."
        )

    return MetadataReport(
        filename=filename,
        file_size_bytes=len(data),
        file_extension=extension or "Not Available",
        detected_format=detected_format,
        metadata=metadata,
        observations=tuple(observations),
    )


def _analyze_image(filename: str, data: bytes) -> MetadataReport:
    try:
        with Image.open(BytesIO(data)) as image:
            image_format = image.format
            image.load()
            width, height = image.size
            color_mode = image.mode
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

    if image_format not in {"PNG", "BMP"}:
        raise UnsupportedMetadataFormatError(
            f"Unsupported image format: {image_format or 'unknown'}. Use PNG or BMP."
        )

    exif_values: dict[str, str] = {}
    for tag_id, value in raw_exif.items():
        tag_name = ExifTags.TAGS.get(tag_id, str(tag_id))
        exif_values[tag_name] = _display_value(value)

    embedded_values = dict(exif_values)
    for key, value in image_info.items():
        if (
            isinstance(key, str)
            and key.lower() not in _PNG_BINARY_INFO_KEYS
            and isinstance(value, (str, int, float, tuple, list))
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
        "Camera information": (
            " ".join(camera_parts) if camera_parts else "Not Available"
        ),
        "Date/time information": (
            json.dumps(date_values, ensure_ascii=False, sort_keys=True)
            if date_values
            else "Not Available"
        ),
        "Software": software,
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
        with wave.open(BytesIO(data), "rb") as audio:
            channels = audio.getnchannels()
            sample_width = audio.getsampwidth()
            sample_rate = audio.getframerate()
            frame_count = audio.getnframes()
            compression = audio.getcomptype()
    except wave.Error as error:
        if "unknown format" in str(error).lower():
            raise UnsupportedMetadataFormatError(
                "Only WAV audio formats supported by Python's wave module can be analyzed."
            ) from error
        raise InvalidMetadataFileError(
            "The uploaded WAV file is corrupted or cannot be read."
        ) from error
    except (EOFError, OSError, ValueError) as error:
        raise InvalidMetadataFileError(
            "The uploaded WAV file is corrupted or cannot be read."
        ) from error

    if channels <= 0 or sample_rate <= 0 or frame_count < 0:
        raise InvalidMetadataFileError("The WAV file has invalid audio properties.")

    tags = _read_wav_info_tags(data)
    metadata = {
        "Audio format": "WAV",
        "Duration (seconds)": f"{frame_count / sample_rate:.6f}",
        "Sample rate (Hz)": str(sample_rate),
        "Channels": f"{channels} ({'mono' if channels == 1 else 'stereo' if channels == 2 else 'multi-channel'})",
        "Sample width (bytes)": str(sample_width),
        "Bit depth": str(sample_width * 8),
        "Frame count": str(frame_count),
        "Compression": "PCM" if compression == "NONE" else compression,
        "Tags": (
            json.dumps(tags, ensure_ascii=False, sort_keys=True)
            if tags
            else "Not Available"
        ),
        "Software": tags.get("Software", "Not Available"),
    }
    observations = []
    if not tags:
        observations.append(
            "No optional RIFF INFO tags were found; this is common and does not "
            "by itself indicate tampering."
        )
    else:
        missing_tags = [
            name
            for name in ("Artist", "Title", "Creation date", "Software")
            if name not in tags
        ]
        if missing_tags:
            observations.append(
                "Optional WAV tags are unavailable: "
                + ", ".join(missing_tags)
                + ". Missing metadata is not, by itself, evidence of tampering."
            )
    if metadata["Software"] != "Not Available":
        observations.append(
            f"Embedded software metadata: {metadata['Software']}."
        )
    return _make_report(filename, data, "WAV", metadata, observations)


def _format_datetime(value: datetime | None) -> str:
    return value.isoformat(sep=" ") if value is not None else "Not Available"


def _analyze_docx(filename: str, data: bytes) -> MetadataReport:
    try:
        with ZipFile(BytesIO(data)) as package:
            package_parts = set(package.namelist())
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
    }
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


def analyze_metadata_file(filename: str, data: bytes) -> MetadataReport:
    """Extract metadata from a supported file without modifying its bytes."""
    if not isinstance(data, bytes):
        raise TypeError("data must be bytes")
    if not isinstance(filename, str) or not filename:
        raise ValueError("filename must be a non-empty string")

    extension = Path(filename).suffix.lower()
    if data.startswith(b"\x89PNG\r\n\x1a\n") or data.startswith(b"BM"):
        return _analyze_image(filename, data)
    if data.startswith(b"RIFF"):
        return _analyze_audio(filename, data)
    if data.startswith(b"PK"):
        return _analyze_docx(filename, data)
    if extension in {".png", ".bmp"}:
        return _analyze_image(filename, data)
    if extension == ".wav":
        return _analyze_audio(filename, data)
    if extension == ".docx":
        return _analyze_docx(filename, data)
    if extension == ".txt":
        return _analyze_text(filename, data)
    raise UnsupportedMetadataFormatError(
        "Metadata analysis supports PNG, BMP, WAV, TXT, and DOCX files."
    )
