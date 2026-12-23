from io import BytesIO
import json
import struct
from datetime import datetime
import wave
from zipfile import ZipFile

from docx import Document
from PIL import Image, PngImagePlugin
from pypdf import PdfWriter
import pytest

from forensics.appended_data import analyze_appended_data
from forensics.metadata_analysis import (
    analyze_metadata_file,
)

def _png_bytes_with_metadata() -> bytes:
    output = BytesIO()
    image = Image.new("RGB", (13, 7), (20, 40, 60))
    exif = Image.Exif()
    exif[271] = "Example Camera"
    exif[272] = "Model One"
    exif[306] = "2024:04:05 06:07:08"
    exif[305] = "Example Editor"
    png_info = PngImagePlugin.PngInfo()
    png_info.add_text("Description", "Metadata test image")
    image.save(output, format="PNG", exif=exif, pnginfo=png_info)
    return output.getvalue()


def test_extracts_image_properties_exif_and_software() -> None:
    image_bytes = _png_bytes_with_metadata()

    report = analyze_metadata_file("evidence.png", image_bytes)

    assert report.detected_format == "PNG"
    assert report.file_size_bytes == len(image_bytes)
    assert report.metadata["Image format"] == "PNG"
    assert report.metadata["Dimensions"] == "13 x 7"
    assert report.metadata["Color mode"] == "RGB"
    assert "Example Camera" in report.metadata["Camera information"]
    assert "2024:04:05 06:07:08" in report.metadata["Date/time information"]
    assert report.metadata["Software"] == "Example Editor"
    assert "Description" in report.metadata["Other embedded metadata"]
    assert report.signature_detected_format == "PNG"
    assert report.extension_comparison == "Consistent"
    assert report.header_bytes_hex == "89 50 4E 47 0D 0A 1A 0A 00 00 00 0D 49 48 44 52"


def test_reports_absent_image_metadata_as_not_available() -> None:
    output = BytesIO()
    Image.new("L", (4, 3), 127).save(output, format="BMP")

    report = analyze_metadata_file("plain.bmp", output.getvalue())

    assert report.metadata["Color mode"] == "L"
    assert report.metadata["EXIF metadata"] == "Not Available"
    assert report.metadata["Camera information"] == "Not Available"
    assert any("not, by itself, evidence of tampering" in item for item in report.observations)


def test_reports_extension_and_detected_format_mismatch() -> None:
    report = analyze_metadata_file("misnamed.bmp", _png_bytes_with_metadata())

    assert report.detected_format == "PNG"
    assert any("does not match the detected PNG format" in item for item in report.observations)


def test_rejects_corrupted_image_bytes() -> None:
    report = analyze_metadata_file("broken.png", b"\x89PNG\r\n\x1a\nbroken")

    assert report.detected_format == "PNG"
    assert report.metadata["Format-specific metadata"] == "Not Available"
    assert any("could not be fully read" in item for item in report.observations)


def _wav_bytes_with_software_tag() -> bytes:
    output = BytesIO()
    with wave.open(output, "wb") as wav_file:
        wav_file.setnchannels(2)
        wav_file.setsampwidth(2)
        wav_file.setframerate(8000)
        wav_file.writeframes(b"\x00\x00" * 2 * 8)

    tag_value = b"Example Recorder\x00"
    info_entry = b"ISFT" + struct.pack("<I", len(tag_value)) + tag_value
    info_chunk = b"LIST" + struct.pack("<I", len(b"INFO" + info_entry))
    info_chunk += b"INFO" + info_entry
    wav_bytes = output.getvalue() + info_chunk
    return wav_bytes[:4] + struct.pack("<I", len(wav_bytes) - 8) + wav_bytes[8:]


def test_extracts_wav_properties_and_optional_info_tags() -> None:
    report = analyze_metadata_file("recording.wav", _wav_bytes_with_software_tag())

    assert report.detected_format == "WAV"
    assert report.metadata["Duration (seconds)"] == "0.001000"
    assert report.metadata["Sample rate (Hz)"] == "8000"
    assert report.metadata["Channels"] == "2 (stereo)"
    assert report.metadata["Sample width (bytes)"] == "2"
    assert report.metadata["Bit depth"] == "16"
    assert report.metadata["Frame count"] == "8"
    assert report.metadata["Software"] == "Example Recorder"


def test_audio_content_detection_overrides_mismatched_extension() -> None:
    report = analyze_metadata_file("misnamed.png", _wav_bytes_with_software_tag())

    assert report.detected_format == "WAV"
    assert any("does not match the detected WAV format" in item for item in report.observations)


def test_audio_without_optional_tags_is_reported_without_classifying_it() -> None:
    output = BytesIO()
    with wave.open(output, "wb") as wav_file:
        wav_file.setnchannels(1)
        wav_file.setsampwidth(1)
        wav_file.setframerate(8000)
        wav_file.writeframes(b"\x00" * 8)

    report = analyze_metadata_file("plain.wav", output.getvalue())

    assert report.metadata["Tags"] == "Not Available"
    assert any("common" in item and "tampering" in item for item in report.observations)


def _docx_bytes(
    created: datetime = datetime(2023, 1, 2, 3, 4, 5),
    modified: datetime = datetime(2025, 6, 7, 8, 9, 10),
) -> bytes:
    document = Document()
    properties = document.core_properties
    properties.title = "Evidence Notes"
    properties.author = "Analyst"
    properties.subject = "Metadata test"
    properties.last_modified_by = "Reviewer"
    properties.created = created
    properties.modified = modified
    properties.revision = 4
    output = BytesIO()
    document.save(output)
    return output.getvalue()


def test_extracts_docx_core_properties_and_json_report() -> None:
    report = analyze_metadata_file("case.docx", _docx_bytes())
    encoded_report = json.loads(report.to_json())

    assert report.detected_format == "DOCX"
    assert report.metadata["Title"] == "Evidence Notes"
    assert report.metadata["Author"] == "Analyst"
    assert report.metadata["Creator"] == "Analyst"
    assert report.metadata["Last modified by"] == "Reviewer"
    assert report.metadata["Revision"] == "4"
    assert report.metadata["Created"].startswith("2023-01-02")
    assert report.metadata["Modified"].startswith("2025-06-07")
    assert encoded_report["filename"] == "case.docx"
    assert isinstance(encoded_report["observations"], list)


def test_reports_docx_timestamps_that_are_out_of_order() -> None:
    report = analyze_metadata_file(
        "case.docx",
        _docx_bytes(
            created=datetime(2025, 6, 7, 8, 9, 10),
            modified=datetime(2023, 1, 2, 3, 4, 5),
        ),
    )

    assert any("predates its creation timestamp" in item for item in report.observations)


def test_reports_txt_encoding_and_upload_timestamp_limitation() -> None:
    report = analyze_metadata_file("notes.txt", "caf\u00e9".encode("cp1252"))

    assert report.detected_format == "TXT"
    assert report.metadata["Encoding"] == "Windows-1252 (heuristic)"
    assert report.metadata["Source creation timestamp"] == "Not Available"
    assert report.metadata["Source modification timestamp"] == "Not Available"
    assert any("filesystem timestamps" in item for item in report.observations)


def test_rejects_non_text_data_with_txt_extension() -> None:
    report = analyze_metadata_file("broken.txt", b"\x00\x01\x02\x03")

    assert report.detected_format == "TXT"
    assert any("could not be fully read" in item for item in report.observations)


def test_rejects_corrupted_wav_and_docx_files() -> None:
    wav_report = analyze_metadata_file("broken.wav", b"RIFF\x04\x00\x00\x00WAVE")
    docx_report = analyze_metadata_file("broken.docx", b"PK\x03\x04truncated")

    assert wav_report.detected_format == "WAV"
    assert docx_report.detected_format in {"DOCX", "ZIP"}
    assert any("could not be fully read" in item for item in wav_report.observations)
    assert docx_report.metadata["Format-specific metadata"] == "Not Available"


def test_generates_basic_report_for_truncated_pdf() -> None:
    report = analyze_metadata_file("paper.pdf", b"%PDF-1.7")

    assert report.detected_format == "PDF"
    assert report.mime_type == "application/pdf"
    assert any("could not be fully read" in item for item in report.observations)


def _flac_bytes_with_title() -> bytes:
    stream_info = struct.pack(">HH", 4096, 4096) + b"\x00" * 6
    packed_info = (44100 << 44) | (1 << 41) | (15 << 36)
    stream_info += packed_info.to_bytes(8, "big") + b"\x00" * 16
    vendor = b"ForensiX test"
    comment = b"TITLE=Example FLAC"
    comments = (
        struct.pack("<I", len(vendor))
        + vendor
        + struct.pack("<I", 1)
        + struct.pack("<I", len(comment))
        + comment
    )
    blocks = b"\x00\x00\x00\x22" + stream_info
    blocks += bytes([0x84]) + len(comments).to_bytes(3, "big") + comments
    return b"fLaC" + blocks


def test_extracts_metadata_from_jpeg_and_flac() -> None:
    image_buffer = BytesIO()
    Image.new("RGB", (9, 6), (50, 60, 70)).save(image_buffer, format="JPEG")

    image_report = analyze_metadata_file("photo.jpg", image_buffer.getvalue())
    audio_report = analyze_metadata_file("sound.flac", _flac_bytes_with_title())

    assert image_report.detected_format == "JPEG"
    assert image_report.signature_detected_format == "JPEG"
    assert image_report.extension_comparison == "Consistent"
    assert image_report.mime_type == "image/jpeg"
    assert image_report.metadata["Dimensions"] == "9 x 6"
    assert len(image_report.sha256) == 64
    assert audio_report.detected_format == "FLAC"
    assert "Example FLAC" in audio_report.metadata["Tags"]


def test_reports_zip_signature_and_mismatch_for_jpg_extension() -> None:
    zip_output = BytesIO()
    with ZipFile(zip_output, "w") as archive:
        archive.writestr("evidence.txt", "sample")

    report = analyze_metadata_file("photo.jpg", zip_output.getvalue())

    assert report.signature_detected_format == "ZIP"
    assert report.extension_comparison == "Mismatch"
    assert ".jpg" in report.mismatch_warning
    assert "ZIP" in report.mismatch_warning
    assert report.to_dict()["header_analysis"]["detected_format"] == "ZIP"


def test_unknown_and_empty_uploads_have_safe_header_results() -> None:
    unknown_report = analyze_metadata_file("blob.bin", b"\x00\x01\x02\x03")
    empty_report = analyze_metadata_file("empty.png", b"")

    assert unknown_report.signature_detected_format == (
        "Unknown or unsupported file format"
    )
    assert unknown_report.header_bytes_hex == "00 01 02 03"
    assert unknown_report.extension_comparison == (
        "Unknown or unsupported file format"
    )
    assert empty_report.signature_detected_format == (
        "Unknown or unsupported file format"
    )
    assert empty_report.header_bytes_hex == "Not Available"
    assert empty_report.mismatch_warning == "Not Available"


def test_extracts_pdf_metadata_and_page_count() -> None:
    writer = PdfWriter()
    writer.add_blank_page(width=72, height=72)
    writer.add_metadata({"/Title": "ForensiX sample", "/Author": "Analyst"})
    output = BytesIO()
    writer.write(output)

    report = analyze_metadata_file("report.pdf", output.getvalue())

    assert report.detected_format == "PDF"
    assert report.metadata["Page count"] == "1"
    assert report.metadata["Title"] == "ForensiX sample"
    assert report.metadata["Author"] == "Analyst"


def test_extracts_xlsx_and_zip_structure_without_extracting_entries() -> None:
    xlsx_output = BytesIO()
    with ZipFile(xlsx_output, "w") as archive:
        archive.writestr(
            "xl/workbook.xml",
            '<workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">'
            '<sheets><sheet name="Evidence" sheetId="1"/></sheets></workbook>',
        )
    zip_output = BytesIO()
    with ZipFile(zip_output, "w") as archive:
        archive.writestr("../outside.txt", "not extracted")

    workbook_report = analyze_metadata_file("case.xlsx", xlsx_output.getvalue())
    archive_report = analyze_metadata_file("bundle.zip", zip_output.getvalue())

    assert workbook_report.detected_format == "XLSX"
    assert workbook_report.metadata["Worksheet names"] == "Evidence"
    assert archive_report.detected_format == "ZIP"
    assert archive_report.metadata["Entry count"] == "1"
    assert any("no entries were extracted" in item for item in archive_report.observations)


def test_identifies_video_json_and_unknown_generic_formats() -> None:
    video_bytes = b"\x00\x00\x00\x18ftypisom" + b"\x00" * 12
    video_report = analyze_metadata_file("clip.mp4", video_bytes)
    json_report = analyze_metadata_file("record.json", b'{"case": 1}')
    generic_report = analyze_metadata_file("blob.bin", b"\x00\x01\x02\x03")

    assert video_report.detected_format == "MP4"
    assert video_report.metadata["Format-specific metadata"] == "Not Available"
    assert json_report.detected_format == "JSON"
    assert json_report.metadata["Top-level keys"] == "case"
    assert generic_report.detected_format == "Unknown"
    assert len(generic_report.sha256) == 64


def test_report_contains_basic_fields_and_separate_observations() -> None:
    report = analyze_metadata_file("record.json", b'{"case": 1}')
    report_data = report.to_dict()

    assert report_data["basic_file_information"]["filename"] == "record.json"
    assert report_data["basic_file_information"]["file_size_readable"]
    assert report_data["basic_file_information"]["mime_type"] == "application/json"
    assert report_data["basic_file_information"]["sha256"] == report.sha256
    assert report_data["forensic_observations"] == report_data["observations"]
    assert report_data["appended_data_analysis"]["filename"] == "record.json"
    assert report_data["appended_data_analysis"]["status"] == (
        "Appended data detection is not supported for this format."
    )


def _pdf_bytes() -> bytes:
    writer = PdfWriter()
    writer.add_blank_page(width=72, height=72)
    output = BytesIO()
    writer.write(output)
    return output.getvalue()


def test_detects_jpeg_and_png_appended_bytes_at_structural_end() -> None:
    jpeg_output = BytesIO()
    Image.new("RGB", (9, 6), (50, 60, 70)).save(jpeg_output, format="JPEG")
    jpeg_bytes = jpeg_output.getvalue()
    jpeg_report = analyze_metadata_file("photo.jpg", jpeg_bytes)
    jpeg_appended_report = analyze_metadata_file(
        "photo.jpg", jpeg_bytes + b"tail"
    )

    png_bytes = _png_bytes_with_metadata()
    png_report = analyze_metadata_file("evidence.png", png_bytes)
    png_appended_report = analyze_metadata_file(
        "evidence.png", png_bytes + b"tail"
    )

    assert jpeg_report.appended_data_analysis.status == (
        "No unexpected trailing data detected"
    )
    assert jpeg_report.appended_data_analysis.expected_end_position_bytes == len(
        jpeg_bytes
    )
    assert jpeg_appended_report.appended_data_analysis.status == (
        "Appended data detected"
    )
    assert jpeg_appended_report.appended_data_analysis.extra_data_offset_bytes == len(
        jpeg_bytes
    )
    assert jpeg_appended_report.appended_data_analysis.extra_data_size_bytes == 4
    assert jpeg_appended_report.appended_data_analysis.extra_data_hex_preview == (
        "74 61 69 6C"
    )
    assert png_report.appended_data_analysis.status == (
        "No unexpected trailing data detected"
    )
    assert png_appended_report.appended_data_analysis.status == (
        "Appended data detected"
    )
    assert png_appended_report.appended_data_analysis.expected_end_position_bytes == len(
        png_bytes
    )


def test_gif_structural_end_and_pdf_trailing_whitespace() -> None:
    gif_output = BytesIO()
    Image.new("RGB", (4, 3), (10, 20, 30)).save(gif_output, format="GIF")
    gif_bytes = gif_output.getvalue()
    gif_report = analyze_metadata_file("animation.gif", gif_bytes)
    gif_appended_report = analyze_metadata_file(
        "animation.gif", gif_bytes + b"tail"
    )

    pdf_bytes = _pdf_bytes()
    pdf_report = analyze_metadata_file(
        "paper.pdf", pdf_bytes + b"\r\n \t"
    )

    assert gif_report.appended_data_analysis.status == (
        "No unexpected trailing data detected"
    )
    assert gif_report.appended_data_analysis.expected_end_position_bytes == len(
        gif_bytes
    )
    assert gif_appended_report.appended_data_analysis.status == (
        "Appended data detected"
    )
    assert gif_appended_report.appended_data_analysis.extra_data_offset_bytes == len(
        gif_bytes
    )
    assert pdf_report.appended_data_analysis.status == (
        "No unexpected trailing data detected"
    )
    assert pdf_report.appended_data_analysis.expected_end_position_bytes < len(
        pdf_bytes + b"\r\n \t"
    )


def test_pdf_incremental_update_uses_latest_valid_eof() -> None:
    pdf_bytes = _pdf_bytes()
    revision_prefix = b"\n% incremental revision\n"
    xref_offset = len(pdf_bytes) + len(revision_prefix)
    revision = (
        revision_prefix
        + b"xref\n0 1\n0000000000 65535 f \nstartxref\n"
        + str(xref_offset).encode("ascii")
        + b"\n%%EOF\n"
    )

    report = analyze_appended_data(
        "incremental.pdf", pdf_bytes + revision, "PDF"
    )

    assert report.status == "No unexpected trailing data detected"
    expected_end = pdf_bytes + revision
    assert report.expected_end_position_bytes == (
        expected_end.rfind(b"%%EOF") + len(b"%%EOF")
    )


def test_detects_pdf_and_wav_structural_size_discrepancies() -> None:
    pdf_bytes = _pdf_bytes()
    pdf_report = analyze_metadata_file("paper.pdf", pdf_bytes + b"extra")

    wav_bytes = _wav_bytes_with_software_tag()
    wav_report = analyze_metadata_file("recording.wav", wav_bytes + b"tail")
    incomplete_wav = (
        wav_bytes[:4]
        + struct.pack("<I", len(wav_bytes) + 10 - 8)
        + wav_bytes[8:]
    )
    incomplete_report = analyze_metadata_file("incomplete.wav", incomplete_wav)

    assert pdf_report.appended_data_analysis.status == "Appended data detected"
    assert wav_report.appended_data_analysis.status == "Appended data detected"
    assert wav_report.appended_data_analysis.extra_data_offset_bytes == len(wav_bytes)
    assert wav_report.appended_data_analysis.extra_data_size_bytes == 4
    assert incomplete_report.appended_data_analysis.status == (
        "Malformed or incomplete file"
    )
    assert incomplete_report.appended_data_analysis.extra_data_size_bytes is None


def test_malformed_empty_and_unsupported_appended_data_results() -> None:
    malformed_png = analyze_metadata_file(
        "broken.png", b"\x89PNG\r\n\x1a\nbroken"
    )
    empty_report = analyze_metadata_file("empty.png", b"")
    unknown_report = analyze_metadata_file("blob.bin", b"\x00\x01\x02\x03")

    assert malformed_png.appended_data_analysis.status == (
        "Malformed or incomplete file"
    )
    assert empty_report.appended_data_analysis.status == (
        "Appended data detection is not supported for this format."
    )
    assert unknown_report.appended_data_analysis.status == (
        "Appended data detection is not supported for this format."
    )
    assert "not inferred" in malformed_png.appended_data_analysis.forensic_observation


def test_limits_appended_data_analysis_independently(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(
        "forensics.appended_data.MAX_APPENDED_DATA_ANALYSIS_BYTES", 8
    )

    report = analyze_metadata_file("evidence.png", _png_bytes_with_metadata())

    assert report.appended_data_analysis.status == "Analysis limited"
    assert "exceeds" in report.appended_data_analysis.forensic_observation


def test_limits_expensive_format_parsing(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(
        "forensics.metadata_analysis.MAX_ANALYSIS_FILE_BYTES",
        len(b"\x89PNG\r\n\x1a\n") - 1,
    )

    report = analyze_metadata_file("large.png", b"\x89PNG\r\n\x1a\n")

    assert report.analysis_limited
    assert report.detected_format == "PNG"
    assert report.metadata["Format-specific metadata"] == "Not Available"
    assert report.file_size_bytes == len(b"\x89PNG\r\n\x1a\n")
