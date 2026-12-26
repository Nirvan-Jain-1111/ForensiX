from io import BytesIO
from pathlib import Path
import wave

import numpy as np
from PIL import Image
import pytest
from streamlit.testing.v1 import AppTest


_APP_PATH = Path(__file__).parents[1] / "interface" / "app.py"


def _image_bytes(color: tuple[int, int, int] = (40, 100, 180)) -> bytes:
    output = BytesIO()
    Image.new("RGB", (16, 12), color).save(output, format="PNG")
    return output.getvalue()


def _wav_bytes() -> bytes:
    output = BytesIO()
    samples = (np.sin(np.arange(2048) * 2 * np.pi / 32) * 12000).astype("<i2")
    with wave.open(output, "wb") as audio_file:
        audio_file.setnchannels(1)
        audio_file.setsampwidth(2)
        audio_file.setframerate(8000)
        audio_file.writeframes(samples.tobytes())
    return output.getvalue()


def _app_with_upload(
    section: str,
    uploader_index: int,
    filename: str,
    content: bytes,
    mime: str,
) -> AppTest:
    app = AppTest.from_file(str(_APP_PATH), default_timeout=20).run()
    app.sidebar.radio[0].set_value(section).run()
    app.file_uploader[uploader_index].set_value((filename, content, mime)).run()
    return app


def _click_advanced(app: AppTest, key: str) -> AppTest:
    app.button(key=key).click().run()
    return app


def _assert_no_arrow_conversion_warnings(caplog) -> None:
    assert not any(
        "Arrow-incompatible dataframe columns" in record.getMessage()
        for record in caplog.records
    )


def test_image_analysis_is_optional_and_resets_for_a_changed_upload(caplog) -> None:
    app = _app_with_upload(
        "Image Steganography", 0, "sample.png", _image_bytes(), "image/png"
    )

    assert not app.exception
    assert any(item.value == "File Metadata Report" for item in app.subheader)
    assert len(app.dataframe) == 1
    table = app.dataframe[0].value
    assert list(table.columns) == [
        "Category",
        "Parameter",
        "Value",
        "Status / Remarks",
    ]
    assert table["Parameter"].tolist().count("Filename") == 1
    assert table["Parameter"].tolist().count("File size") == 1
    assert not app.table
    assert any(
        item.label == "Run Advanced Analysis" for item in app.button
    )
    assert not any(item.value == "RGB intensity histograms" for item in app.subheader)

    _click_advanced(app, "image_hide_run_advanced_analysis")

    assert not app.exception
    assert any(item.value == "RGB intensity histograms" for item in app.subheader)
    assert any(
        item.label == "Download Consolidated Report"
        for item in app.get("download_button")
    )
    table = app.dataframe[0].value
    assert "Channels / Red / Mean" in table["Parameter"].tolist()
    _assert_no_arrow_conversion_warnings(caplog)

    app.file_uploader[0].set_value(
        ("replacement.png", _image_bytes((200, 30, 80)), "image/png")
    ).run()
    assert not app.exception
    assert not any(item.value == "RGB intensity histograms" for item in app.subheader)


def test_audio_analysis_runs_on_request_from_audio_steganography(caplog) -> None:
    app = _app_with_upload(
        "Audio Steganography", 0, "sample.wav", _wav_bytes(), "audio/wav"
    )

    assert not app.exception
    assert any(item.value == "File Metadata Report" for item in app.subheader)
    assert any(
        item.label == "Run Advanced Analysis" for item in app.button
    )
    assert not any(
        item.value == "Short-time Fourier transform spectrogram"
        for item in app.subheader
    )

    _click_advanced(app, "audio_hide_run_advanced_analysis")

    assert not app.exception
    assert any(
        item.value == "Short-time Fourier transform spectrogram"
        for item in app.subheader
    )
    assert app.echarts_chart
    assert any(
        item.label == "Download Consolidated Report"
        for item in app.get("download_button")
    )
    assert len(app.dataframe) == 1
    assert any(
        category == "Audio Forensics" and parameter != "Advanced analysis status"
        for category, parameter in zip(
            app.dataframe[0].value["Category"],
            app.dataframe[0].value["Parameter"],
        )
    )
    _assert_no_arrow_conversion_warnings(caplog)


def test_document_analysis_runs_on_request_from_document_steganography(caplog) -> None:
    app = _app_with_upload(
        "Document Steganography",
        0,
        "notes.txt",
        "Review\u200b this document".encode("utf-8"),
        "text/plain",
    )

    assert not app.exception
    assert any(item.value == "File Metadata Report" for item in app.subheader)
    assert any(
        item.label == "Run Advanced Analysis" for item in app.button
    )
    _click_advanced(app, "document_hide_run_advanced_analysis")

    assert not app.exception
    assert not any(
        item.label in {"Overview", "Text and Unicode", "Document structure"}
        for item in app.tabs
    )
    assert len(app.dataframe) == 1
    assert any(
        "zero width space" in parameter.lower()
        for parameter in app.dataframe[0].value["Parameter"].tolist()
    )
    assert not app.table
    assert any(
        item.label == "Download Consolidated Report"
        for item in app.get("download_button")
    )
    _assert_no_arrow_conversion_warnings(caplog)


@pytest.mark.parametrize(
    ("section", "filename", "content", "mime"),
    [
        ("Image Steganography", "sample.png", _image_bytes(), "image/png"),
        ("Audio Steganography", "sample.wav", _wav_bytes(), "audio/wav"),
        ("Document Steganography", "notes.txt", b"sample text", "text/plain"),
    ],
)
def test_extract_workflows_offer_optional_advanced_analysis(
    section: str, filename: str, content: bytes, mime: str
) -> None:
    app = _app_with_upload(section, 1, filename, content, mime)

    assert not app.exception
    assert any(item.value == "Extract Message" for item in app.subheader)
    assert any(
        item.label == "Run Advanced Analysis" for item in app.button
    )
    assert any(
        item.label == "Download Consolidated Report"
        for item in app.get("download_button")
    )
    assert any(
        item.label == "Download Metadata Report"
        for item in app.get("download_button")
    )
    assert len(app.dataframe) == 1
    assert not app.table
    assert not any(
        item.value
        in {
            "RGB intensity histograms",
            "Short-time Fourier transform spectrogram",
            "Unicode and whitespace findings",
        }
        for item in app.subheader
    )


def test_advanced_forensics_are_not_separate_navigation_sections() -> None:
    app = AppTest.from_file(str(_APP_PATH), default_timeout=20).run()

    assert not app.exception
    options = app.sidebar.radio[0].options
    assert options == [
        "Image Steganography",
        "Audio Steganography",
        "Document Steganography",
        "About ForensiX",
    ]
