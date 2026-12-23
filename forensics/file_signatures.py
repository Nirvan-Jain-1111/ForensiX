"""Magic-byte signatures and extension comparisons for uploaded files."""

from __future__ import annotations

from dataclasses import dataclass
from io import BytesIO
from pathlib import Path
from zipfile import BadZipFile, ZipFile


HEADER_PREVIEW_BYTES = 16
UNKNOWN_FORMAT = "Unknown or unsupported file format"
MAX_OFFICE_SIGNATURE_SCAN_BYTES = 10 * 1024 * 1024

FORMAT_EXTENSIONS = {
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

EXTENSION_FORMATS = {
    extension: file_format
    for file_format, extensions in FORMAT_EXTENSIONS.items()
    for extension in extensions
}

MAGIC_SIGNATURES = (
    ("PNG", (b"\x89PNG\r\n\x1a\n",)),
    ("JPEG", (b"\xff\xd8\xff",)),
    ("BMP", (b"BM",)),
    ("GIF", (b"GIF87a", b"GIF89a")),
    ("TIFF", (b"II*\x00", b"MM\x00*")),
    ("FLAC", (b"fLaC",)),
    ("OGG", (b"OggS",)),
    ("MP3", (b"ID3",)),
    ("PDF", (b"%PDF-",)),
    ("RAR", (b"Rar!\x1a\x07",)),
    ("7Z", (b"7z\xbc\xaf\x27\x1c",)),
    ("GZ", (b"\x1f\x8b",)),
)

_OFFICE_ARCHIVE_PARTS = {
    "word/document.xml": "DOCX",
    "xl/workbook.xml": "XLSX",
    "ppt/presentation.xml": "PPTX",
}
_OLE_SIGNATURE = b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"
_ZIP_SIGNATURES = (b"PK\x03\x04", b"PK\x05\x06", b"PK\x07\x08")


@dataclass(frozen=True)
class FileHeaderAnalysis:
    """Signature-based identification and extension comparison for a file."""

    signature_format: str | None
    header_bytes_hex: str
    extension_comparison: str
    mismatch_warning: str

    @property
    def display_format(self) -> str:
        return self.signature_format or UNKNOWN_FORMAT


def _identify_office_archive(data: bytes) -> str | None:
    if len(data) > MAX_OFFICE_SIGNATURE_SCAN_BYTES:
        return None
    try:
        with ZipFile(BytesIO(data)) as package:
            parts = set(package.namelist())
    except (BadZipFile, OSError):
        return None
    for part, file_format in _OFFICE_ARCHIVE_PARTS.items():
        if part in parts:
            return file_format
    return None


def detect_signature_format(data: bytes) -> str | None:
    """Identify formats from their bytes, without extension-based fallbacks."""
    for file_format, signatures in MAGIC_SIGNATURES:
        if any(data.startswith(signature) for signature in signatures):
            return file_format

    if len(data) >= 12 and data[:4] == b"RIFF":
        return {
            b"WAVE": "WAV",
            b"WEBP": "WEBP",
            b"AVI ": "AVI",
        }.get(data[8:12])

    if len(data) > 2 and data[0] == 0xFF and data[1] & 0xF6 == 0xF0:
        return "AAC"
    if len(data) > 1 and data[0] == 0xFF and data[1] & 0xE0 == 0xE0:
        return "MP3"

    if len(data) >= 12 and data[4:8] == b"ftyp":
        brand = data[8:12].lower()
        if brand in {b"m4a ", b"m4b ", b"m4p ", b"f4a "}:
            return "M4A"
        return "MOV" if brand == b"qt  " else "MP4"

    if data.startswith(b"\x1a\x45\xdf\xa3"):
        return "WEBM" if b"webm" in data[:1024].lower() else "MKV"
    if len(data) > 262 and data[257:262] == b"ustar":
        return "TAR"
    if data.startswith(_OLE_SIGNATURE):
        return "OLE Compound File"
    if any(data.startswith(signature) for signature in _ZIP_SIGNATURES):
        return _identify_office_archive(data) or "ZIP"

    return None


def analyze_file_header(filename: str, data: bytes) -> FileHeaderAnalysis:
    """Inspect a bounded header preview and compare its signature to the suffix."""
    extension = Path(filename).suffix.lower()
    signature_format = detect_signature_format(data)
    if signature_format is None:
        comparison = UNKNOWN_FORMAT
        warning = "Not Available"
    elif (
        signature_format == "ZIP"
        and extension in {".docx", ".xlsx", ".pptx"}
        and len(data) > MAX_OFFICE_SIGNATURE_SCAN_BYTES
    ):
        comparison = "ZIP container detected; Office subtype not verified"
        warning = "Not Available"
    elif not extension:
        comparison = "No extension to compare"
        warning = "Not Available"
    else:
        expected_extensions = FORMAT_EXTENSIONS.get(signature_format)
        if not expected_extensions:
            comparison = "Comparison unavailable for this format"
            warning = "Not Available"
        elif extension in expected_extensions:
            comparison = "Consistent"
            warning = "Not Available"
        else:
            comparison = "Mismatch"
            warning = (
                f"File extension '{extension}' does not match the detected "
                f"{signature_format} format (expected "
                f"{', '.join(sorted(expected_extensions))})."
            )

    header = data[:HEADER_PREVIEW_BYTES]
    return FileHeaderAnalysis(
        signature_format=signature_format,
        header_bytes_hex=header.hex(" ").upper() if header else "Not Available",
        extension_comparison=comparison,
        mismatch_warning=warning,
    )
