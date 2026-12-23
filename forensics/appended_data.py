"""Format-aware checks for data following a file's structural end."""

from __future__ import annotations

from dataclasses import dataclass
import re
import zlib

MAX_APPENDED_DATA_ANALYSIS_BYTES = 50 * 1024 * 1024
HEX_PREVIEW_BYTES = 32

_UNKNOWN_FORMAT = "Unknown or unsupported file format"
_APPENDED = "Appended data detected"
_CLEAN = "No unexpected trailing data detected"
_MALFORMED = "Malformed or incomplete file"
_UNSUPPORTED = "Appended data detection is not supported for this format."
_LIMITED = "Analysis limited"
_SUPPORTED_ENDS = {
    "JPEG": "JPEG End of Image marker (FF D9)",
    "PNG": "PNG IEND chunk, including its CRC",
    "GIF": "GIF trailer byte (3B)",
    "PDF": "Final PDF startxref and %%EOF markers",
    "WAV": "RIFF declared size (RIFF size field plus 8 bytes)",
}
_PDF_FINAL_EOF = re.compile(
    rb"startxref[\x00\x09\x0a\x0c\x0d\x20]+"
    rb"([0-9]+)[\x00\x09\x0a\x0c\x0d\x20]*%%EOF"
)


@dataclass(frozen=True)
class AppendedDataReport:
    """A non-conclusive result for format-specific trailing-data analysis."""

    filename: str
    detected_format: str
    status: str
    expected_end_marker: str
    actual_file_size_bytes: int
    expected_end_position_bytes: int | None
    extra_data_size_bytes: int | None
    extra_data_offset_bytes: int | None
    extra_data_hex_preview: str
    forensic_observation: str

    def to_dict(self) -> dict[str, str | int | None]:
        return {
            "filename": self.filename,
            "detected_format": self.detected_format,
            "status": self.status,
            "expected_end_marker": self.expected_end_marker,
            "actual_file_size_bytes": self.actual_file_size_bytes,
            "expected_end_position_bytes": self.expected_end_position_bytes,
            "extra_data_size_bytes": self.extra_data_size_bytes,
            "extra_data_offset_bytes": self.extra_data_offset_bytes,
            "extra_data_hex_preview": self.extra_data_hex_preview,
            "forensic_observation": self.forensic_observation,
        }


def _result(
    filename: str,
    detected_format: str,
    data: bytes,
    status: str,
    expected_end_marker: str,
    expected_end_position: int | None,
    extra_data_offset: int | None,
    observation: str,
) -> AppendedDataReport:
    if status == _APPENDED and extra_data_offset is not None:
        extra_data_size = len(data) - extra_data_offset
        preview = data[
            extra_data_offset : extra_data_offset + HEX_PREVIEW_BYTES
        ]
        preview_hex = preview.hex(" ").upper()
        if extra_data_size > len(preview):
            preview_hex += " ... (truncated)"
    elif status == _CLEAN:
        extra_data_size = 0
        extra_data_offset = None
        preview_hex = "Not Available"
    else:
        extra_data_size = None
        extra_data_offset = None
        preview_hex = "Not Available"

    return AppendedDataReport(
        filename=filename,
        detected_format=detected_format,
        status=status,
        expected_end_marker=expected_end_marker,
        actual_file_size_bytes=len(data),
        expected_end_position_bytes=expected_end_position,
        extra_data_size_bytes=extra_data_size,
        extra_data_offset_bytes=extra_data_offset,
        extra_data_hex_preview=preview_hex,
        forensic_observation=observation,
    )


def _jpeg_end(data: bytes) -> tuple[int | None, str | None]:
    if len(data) < 2 or not data.startswith(b"\xff\xd8"):
        return None, "The JPEG start marker is missing."

    offset = 2
    in_entropy_data = False
    while offset < len(data):
        if in_entropy_data:
            marker_start = data.find(b"\xff", offset)
            if marker_start < 0:
                return None, "The JPEG EOI marker is missing."
            code_offset = marker_start + 1
            while code_offset < len(data) and data[code_offset] == 0xFF:
                code_offset += 1
            if code_offset >= len(data):
                return None, "The JPEG ends inside an incomplete marker."

            marker = data[code_offset]
            if marker == 0x00 or marker == 0x01 or 0xD0 <= marker <= 0xD7:
                offset = code_offset + 1
                continue
            if marker == 0xD9:
                return code_offset + 1, None
            in_entropy_data = False
            offset = marker_start
            continue

        if data[offset] != 0xFF:
            return None, "The JPEG marker sequence is malformed."
        code_offset = offset + 1
        while code_offset < len(data) and data[code_offset] == 0xFF:
            code_offset += 1
        if code_offset >= len(data):
            return None, "The JPEG ends inside an incomplete marker."

        marker = data[code_offset]
        if marker == 0xD9:
            return code_offset + 1, None
        if marker == 0xD8:
            return None, "An unexpected JPEG start marker was found."
        if marker == 0x00:
            return None, "A stuffed JPEG byte was found outside image data."
        if marker == 0x01 or 0xD0 <= marker <= 0xD7:
            offset = code_offset + 1
            continue
        if code_offset + 3 > len(data):
            return None, "The JPEG ends inside a marker segment."

        segment_length = int.from_bytes(
            data[code_offset + 1 : code_offset + 3], "big"
        )
        if segment_length < 2:
            return None, "A JPEG marker segment has an invalid length."
        segment_end = code_offset + 1 + segment_length
        if segment_end > len(data):
            return None, "The JPEG ends inside a marker segment."

        offset = segment_end
        if marker == 0xDA:
            in_entropy_data = True

    return None, "The JPEG EOI marker is missing."


def _png_end(data: bytes) -> tuple[int | None, str | None]:
    if not data.startswith(b"\x89PNG\r\n\x1a\n"):
        return None, "The PNG signature is missing."

    offset = 8
    while offset < len(data):
        if len(data) - offset < 12:
            return None, "The PNG ends inside a chunk header or CRC."

        chunk_length = int.from_bytes(data[offset : offset + 4], "big")
        chunk_type = data[offset + 4 : offset + 8]
        chunk_data_start = offset + 8
        chunk_data_end = chunk_data_start + chunk_length
        chunk_end = chunk_data_end + 4
        if chunk_end > len(data):
            return None, "The PNG ends inside a chunk or CRC."

        if chunk_type == b"IEND":
            if chunk_length != 0:
                return None, "The PNG IEND chunk has an invalid length."
            stored_crc = int.from_bytes(data[chunk_data_end:chunk_end], "big")
            calculated_crc = zlib.crc32(chunk_type) & 0xFFFFFFFF
            if stored_crc != calculated_crc:
                return None, "The PNG IEND CRC is invalid."
            return chunk_end, None

        offset = chunk_end

    return None, "The PNG IEND chunk is missing."


def _skip_gif_sub_blocks(data: bytes, offset: int) -> int | None:
    while offset < len(data):
        block_size = data[offset]
        offset += 1
        if block_size == 0:
            return offset
        offset += block_size
        if offset > len(data):
            return None
    return None


def _gif_end(data: bytes) -> tuple[int | None, str | None]:
    if len(data) < 13 or not data.startswith((b"GIF87a", b"GIF89a")):
        return None, "The GIF header or logical screen descriptor is incomplete."

    packed_fields = data[10]
    offset = 13
    if packed_fields & 0x80:
        offset += 3 * (2 ** ((packed_fields & 0x07) + 1))
    if offset > len(data):
        return None, "The GIF global color table is incomplete."

    while offset < len(data):
        introducer = data[offset]
        offset += 1
        if introducer == 0x3B:
            return offset, None
        if introducer == 0x21:
            if offset >= len(data):
                return None, "The GIF extension block is incomplete."
            offset += 1
            block_end = _skip_gif_sub_blocks(data, offset)
            if block_end is None:
                return None, "The GIF extension data is incomplete."
            offset = block_end
            continue
        if introducer == 0x2C:
            if len(data) - offset < 9:
                return None, "The GIF image descriptor is incomplete."
            image_fields = data[offset + 8]
            offset += 9
            if image_fields & 0x80:
                offset += 3 * (2 ** ((image_fields & 0x07) + 1))
            if offset >= len(data):
                return None, "The GIF image data is incomplete."
            offset += 1
            block_end = _skip_gif_sub_blocks(data, offset)
            if block_end is None:
                return None, "The GIF image data is incomplete."
            offset = block_end
            continue
        return None, "The GIF contains an unexpected block introducer."

    return None, "The GIF trailer byte is missing."


def _pdf_end(data: bytes) -> tuple[int | None, str | None]:
    if not data.startswith(b"%PDF-"):
        return None, "The PDF header is missing."

    final_match = None
    for match in _PDF_FINAL_EOF.finditer(data):
        xref_digits = match.group(1)
        if len(xref_digits) > 20:
            continue
        xref_offset = int(xref_digits)
        if xref_offset >= match.start() or xref_offset >= len(data):
            continue
        xref_target = data[xref_offset : xref_offset + 32]
        if not (
            xref_target.startswith(b"xref")
            or re.match(rb"\d+\s+\d+\s+obj\b", xref_target)
        ):
            continue
        final_match = match

    if final_match is None:
        return None, "A valid PDF startxref/%%EOF ending was not found."
    return final_match.end(), None


def _wav_end(data: bytes) -> tuple[int | None, str | None]:
    if len(data) < 12 or data[:4] != b"RIFF" or data[8:12] != b"WAVE":
        return None, "The RIFF/WAVE header is incomplete."

    riff_size = int.from_bytes(data[4:8], "little")
    if riff_size < 4:
        return None, "The RIFF size field is too small to contain WAVE data."
    expected_end = riff_size + 8
    if expected_end > len(data):
        return expected_end, "The RIFF size declares data beyond the actual file."
    return expected_end, None


def analyze_appended_data(
    filename: str, data: bytes, detected_format: str | None
) -> AppendedDataReport:
    """Inspect a supported format's structural end without extracting data."""
    display_format = detected_format or _UNKNOWN_FORMAT
    expected_end_marker = _SUPPORTED_ENDS.get(detected_format, "Not Available")

    if detected_format not in _SUPPORTED_ENDS:
        return _result(
            filename,
            display_format,
            data,
            _UNSUPPORTED,
            expected_end_marker,
            None,
            None,
            _UNSUPPORTED,
        )

    if len(data) > MAX_APPENDED_DATA_ANALYSIS_BYTES:
        return _result(
            filename,
            display_format,
            data,
            _LIMITED,
            expected_end_marker,
            None,
            None,
            "Appended-data analysis was skipped because the file exceeds "
            "the 50 MiB analysis limit.",
        )

    end_finders = {
        "JPEG": _jpeg_end,
        "PNG": _png_end,
        "GIF": _gif_end,
        "PDF": _pdf_end,
        "WAV": _wav_end,
    }
    expected_end, error = end_finders[detected_format](data)
    if expected_end is None or error is not None:
        reason = error or "The file's structural ending could not be determined."
        return _result(
            filename,
            display_format,
            data,
            _MALFORMED,
            expected_end_marker,
            expected_end,
            None,
            f"{reason} Appended data was not inferred.",
        )

    if detected_format == "PDF":
        extra_offset = expected_end
        while extra_offset < len(data) and data[extra_offset] in b"\x00\x09\x0c\x0a\x0d ":
            extra_offset += 1
        if extra_offset == len(data):
            extra_offset = None
    else:
        extra_offset = expected_end if expected_end < len(data) else None

    if extra_offset is None:
        return _result(
            filename,
            display_format,
            data,
            _CLEAN,
            expected_end_marker,
            expected_end,
            None,
            f"{_CLEAN}.",
        )

    observation = (
        f"{len(data) - extra_offset} byte(s) follow the expected "
        f"{expected_end_marker} end at byte offset {extra_offset}. This is a "
        "finding for investigation, not proof of hidden or malicious content."
    )
    return _result(
        filename,
        display_format,
        data,
        _APPENDED,
        expected_end_marker,
        expected_end,
        extra_offset,
        observation,
    )
