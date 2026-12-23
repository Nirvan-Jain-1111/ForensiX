from io import BytesIO
import json
import struct
from datetime import datetime
from pathlib import Path
import wave

from docx import Document
from PIL import Image, PngImagePlugin
import pytest
from streamlit.testing.v1 import AppTest

from forensics.metadata_analysis import (
    InvalidMetadataFileError,
    UnsupportedMetadataFormatError,
    analyze_metadata_file,
)


_APP_PATH = Path(__file__).parents[1] / "interface" / "app.py"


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
    with pytest.raises(InvalidMetadataFileError, match="corrupted"):
        analyze_metadata_file("broken.png", b"\x89PNG\r\n\x1a\nbroken")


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
    with pytest.raises(InvalidMetadataFileError, match="valid text"):
        analyze_metadata_file("broken.txt", b"\x00\x01\x02\x03")


def test_rejects_corrupted_wav_and_docx_files() -> None:
    with pytest.raises(InvalidMetadataFileError):
        analyze_metadata_file("broken.wav", b"RIFF\x04\x00\x00\x00WAVE")
    with pytest.raises(InvalidMetadataFileError):
        analyze_metadata_file("broken.docx", b"PK\x03\x04truncated")


def test_rejects_unsupported_file_formats() -> None:
    with pytest.raises(UnsupportedMetadataFormatError):
        analyze_metadata_file("paper.pdf", b"%PDF-1.7")


def test_metadata_analysis_page_renders_report_and_json_download() -> None:
    app = AppTest.from_file(str(_APP_PATH), default_timeout=15).run()
    app.sidebar.radio[0].set_value("Metadata Analysis").run()

    image_bytes = _png_bytes_with_metadata()
    app.file_uploader[0].set_value(
        ("evidence.png", image_bytes, "image/png")
    ).run()
    next(
        button
        for button in app.button
        if button.label == "Analyze metadata"
    ).click().run()

    assert not app.exception
    assert app.session_state["metadata_analysis_report"]["detected_format"] == "PNG"
    assert len(app.get("table")) == 1
    assert any(
        button.label == "Download JSON report" for button in app.get("download_button")
    )


def test_metadata_analysis_page_reports_invalid_upload() -> None:
    app = AppTest.from_file(str(_APP_PATH), default_timeout=15).run()
    app.sidebar.radio[0].set_value("Metadata Analysis").run()
    app.file_uploader[0].set_value(("broken.png", b"invalid", "image/png")).run()
    next(
        button
        for button in app.button
        if button.label == "Analyze metadata"
    ).click().run()

    assert not app.exception
    assert any("corrupted" in item.value for item in app.error)
