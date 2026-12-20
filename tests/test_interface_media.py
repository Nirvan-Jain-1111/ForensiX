from io import BytesIO
from pathlib import Path
import wave

import numpy as np
from PIL import Image
from streamlit.testing.v1 import AppTest


_APP_PATH = Path(__file__).parents[1] / "interface" / "app.py"


def _app() -> AppTest:
    return AppTest.from_file(str(_APP_PATH), default_timeout=15).run()


def _png_bytes() -> bytes:
    image_buffer = BytesIO()
    Image.new("RGB", (64, 64), (90, 120, 150)).save(image_buffer, format="PNG")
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
    app.text_area[0].set_value("image preview workflow").run()
    next(button for button in app.button if button.label == "Hide Message").click().run()

    assert not app.exception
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
    assert len(app.get("audio")) >= 1
    app.text_area[0].set_value("audio playback workflow").run()
    next(button for button in app.button if button.label == "Embed Message").click().run()

    assert not app.exception
    stego_bytes = app.session_state["audio_compare_stego_bytes"]
    assert stego_bytes != original_bytes
    assert len(app.get("audio")) >= 2
    app.file_uploader[1].set_value(
        ("source_stego.wav", stego_bytes, "audio/wav")
    ).run()
    next(
        button for button in app.button if button.label == "Extract Message"
    ).click().run()

    assert not app.exception
    assert any(item.value == "audio playback workflow" for item in app.text_area)
    assert app.session_state["audio_compare_original_bytes"] == original_bytes
