from io import BytesIO
from pathlib import Path
import wave
from zipfile import ZipFile

import numpy as np
from PIL import Image
from streamlit.testing.v1 import AppTest


_APP_PATH = Path(__file__).parents[1] / "interface" / "app.py"


def _app() -> AppTest:
    return AppTest.from_file(str(_APP_PATH), default_timeout=15).run()


def _report_rows(app: AppTest, index: int = 0):
    assert len(app.dataframe) > index
    return app.dataframe[index].value


def _png_bytes() -> bytes:
    image_buffer = BytesIO()
    Image.new("RGB", (64, 64), (90, 120, 150)).save(image_buffer, format="PNG")
    return image_buffer.getvalue()


def _jpeg_bytes() -> bytes:
    image_buffer = BytesIO()
    Image.new("RGB", (20, 12), (90, 120, 150)).save(image_buffer, format="JPEG")
    return image_buffer.getvalue()


def _wav_bytes() -> bytes:
    audio_buffer = BytesIO()
    samples = np.arange(4096, dtype="<i2")
    with wave.open(audio_buffer, "wb") as wav_file:
        wav_file.setnchannels(1)
        wav_file.setsampwidth(2)
        wav_file.setframerate(22050)
        wav_file.writeframes(samples.tobytes())
    return audio_buffer.getvalue()


def test_image_preview_embed_compare_and_extract_workflow() -> None:
    original_bytes = _png_bytes()
    app = _app()
    app.file_uploader[0].set_value(("source.png", original_bytes, "image/png")).run()

    assert not app.exception
    assert len(app.image) >= 1
    assert not any(
        "Image information:" in item.label for item in app.expander
    )
    assert not any(
        item.label
        in {"Filename", "Image format", "Dimensions", "Color mode", "Total pixels", "File size"}
        for item in app.metric
    )
    app.text_area[0].set_value("image preview workflow").run()
    next(button for button in app.button if button.label == "Hide Message").click().run()

    assert not app.exception
    assert not any(
        "Image information:" in item.label for item in app.expander
    )
    stego_bytes = app.session_state["image_compare_stego_bytes"]
    assert stego_bytes != original_bytes
    assert len(app.image) >= 2
    app.file_uploader[1].set_value(
        ("source_stego.png", stego_bytes, "image/png")
    ).run()
    next(
        button for button in app.button if button.label == "Extract Message"
    ).click().run()

    assert not app.exception
    assert any(item.value == "image preview workflow" for item in app.text_area)
    assert app.session_state["image_compare_original_bytes"] == original_bytes


def test_audio_playback_embed_compare_and_extract_workflow() -> None:
    original_bytes = _wav_bytes()
    app = _app()
    app.sidebar.radio[0].set_value("Audio Steganography").run()
    app.file_uploader[0].set_value(("source.wav", original_bytes, "audio/wav")).run()

    assert not app.exception
    assert any(item.value == "File Metadata Report" for item in app.subheader)
    assert not any(
        "Audio information:" in item.label for item in app.expander
    )
    assert not any(
        item.label in {"Filename", "Audio format", "Duration", "Sample rate", "Channels"}
        for item in app.metric
    )
    assert len(app.get("audio")) >= 1
    app.text_area[0].set_value("audio playback workflow").run()
    next(button for button in app.button if button.label == "Embed Message").click().run()

    assert not app.exception
    stego_bytes = app.session_state["audio_compare_stego_bytes"]
    assert not any(
        "Audio information:" in item.label for item in app.expander
    )
    assert stego_bytes != original_bytes
    assert len(app.get("audio")) >= 2
    app.file_uploader[1].set_value(
        ("source_stego.wav", stego_bytes, "audio/wav")
    ).run()
    assert not app.exception
    assert any(item.value == "File Metadata Report" for item in app.subheader)
    next(
        button for button in app.button if button.label == "Extract Message"
    ).click().run()

    assert not app.exception
    assert any(item.value == "audio playback workflow" for item in app.text_area)
    assert app.session_state["audio_compare_original_bytes"] == original_bytes


def test_jpeg_is_analyzed_but_rejected_for_image_steganography() -> None:
    app = _app()
    image_bytes = _jpeg_bytes()

    app.file_uploader[0].set_value(
        ("photo.jpg", image_bytes, "image/jpeg")
    ).run()

    assert not app.exception
    assert any(item.value == "File Metadata Report" for item in app.subheader)
    rows = _report_rows(app)
    assert "Header signature" in rows["Parameter"].tolist()
    assert "Appended data status" in rows["Parameter"].tolist()
    assert any(
        "JPEG files can be analyzed, but message hiding" in item.value
        for item in app.info
    )
    assert any(
        button.label == "Download Metadata Report"
        for button in app.get("download_button")
    )

    app.file_uploader[1].set_value(
        ("photo.jpg", image_bytes, "image/jpeg")
    ).run()

    assert not app.exception
    rows = _report_rows(app, 1)
    assert "Header signature" in rows["Parameter"].tolist()
    assert "Appended data status" in rows["Parameter"].tolist()
    assert any(
        "JPEG files can be analyzed, but message extraction" in item.value
        for item in app.info
    )
    assert any(
        button.label == "Download Metadata Report"
        for button in app.get("download_button")
    )


def test_appended_jpeg_bytes_are_reported_in_hide_workflow() -> None:
    app = _app()
    image_bytes = _jpeg_bytes() + b"tail"

    app.file_uploader[0].set_value(
        ("photo.jpg", image_bytes, "image/jpeg")
    ).run()

    assert not app.exception
    rows = _report_rows(app)
    assert any("4 byte(s) follow" in value for value in rows["Value"].tolist())


def test_mp3_gets_report_but_no_audio_steganography() -> None:
    app = _app()
    mp3_bytes = b"ID3\x04\x00\x00\x00\x00\x00\x00"
    app.sidebar.radio[0].set_value("Audio Steganography").run()

    app.file_uploader[0].set_value(
        ("track.mp3", mp3_bytes, "audio/mpeg")
    ).run()

    assert not app.exception
    assert any(item.value == "File Metadata Report" for item in app.subheader)
    assert any(
        "MP3 files can be analyzed, but message hiding" in item.value
        for item in app.info
    )

    app.file_uploader[1].set_value(
        ("track.mp3", mp3_bytes, "audio/mpeg")
    ).run()

    assert not app.exception
    assert any(
        "MP3 files can be analyzed, but message extraction" in item.value
        for item in app.info
    )


def test_renamed_zip_upload_shows_an_extension_mismatch_warning() -> None:
    app = _app()
    zip_buffer = BytesIO()
    with ZipFile(zip_buffer, "w") as archive:
        archive.writestr("evidence.txt", "sample")

    app.file_uploader[0].set_value(
        ("photo.jpg", zip_buffer.getvalue(), "image/jpeg")
    ).run()

    assert not app.exception
    rows = _report_rows(app)
    assert any(
        "does not match the detected ZIP format" in value
        for value in rows["Value"].tolist()
    )


def test_empty_upload_gets_unknown_header_report_without_crashing() -> None:
    app = _app()

    app.file_uploader[0].set_value(("empty.png", b"", "image/png")).run()

    assert not app.exception
    rows = _report_rows(app)
    assert "Header signature" in rows["Parameter"].tolist()
    assert "Appended data status" in rows["Parameter"].tolist()
    assert any("unknown signature" in item.value.lower() for item in app.caption)
