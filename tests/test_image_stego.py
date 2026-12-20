from io import BytesIO

import numpy as np
from PIL import Image
import pytest

from steganography.image_lsb import (
    InsufficientCapacityError,
    InvalidImageError,
    InvalidStegoImageError,
    UnsupportedImageFormatError,
    embed_message,
    extract_message,
    get_max_message_bytes,
    load_supported_image,
)


def _image(mode: str = "RGB", size: tuple[int, int] = (64, 64)) -> Image.Image:
    color = (120, 80, 40) if mode == "RGB" else (120, 80, 40, 137)
    return Image.new(mode, size, color)


def test_hides_and_extracts_text_without_changing_original() -> None:
    original = _image()
    original_pixels = np.array(original)

    stego_image = embed_message(original, "Evidence recovered: café")

    assert extract_message(stego_image) == "Evidence recovered: café"
    assert stego_image.size == original.size
    assert np.array_equal(np.array(original), original_pixels)


def test_hides_and_extracts_empty_message() -> None:
    assert extract_message(embed_message(_image(), "")) == ""


def test_message_survives_png_save_and_reload() -> None:
    encoded = BytesIO()
    embed_message(_image(mode="RGBA"), "saved PNG round trip").save(
        encoded, format="PNG"
    )

    reloaded = load_supported_image(encoded.getvalue())

    assert reloaded.format == "PNG"
    assert extract_message(reloaded) == "saved PNG round trip"


def test_extracts_images_with_legacy_frame_identifier() -> None:
    pixels = np.array(embed_message(_image(), "legacy image"))
    channels = pixels[:, :, :3].copy().reshape(-1)
    legacy_bits = np.unpackbits(np.frombuffer(b"DFMSTLSB", dtype=np.uint8))
    channels[: len(legacy_bits)] = (
        (channels[: len(legacy_bits)] & 0xFE) | legacy_bits
    )
    pixels[:, :, :3] = channels.reshape(pixels.shape[0], pixels.shape[1], 3)

    assert extract_message(Image.fromarray(pixels)) == "legacy image"


def test_bmp_input_can_be_embedded_and_saved_as_png() -> None:
    bmp = BytesIO()
    _image().save(bmp, format="BMP")
    source_image = load_supported_image(bmp.getvalue())

    encoded = BytesIO()
    embed_message(source_image, "BMP input").save(encoded, format="PNG")

    assert extract_message(load_supported_image(encoded.getvalue())) == "BMP input"


def test_extracting_image_without_message_fails_gracefully() -> None:
    with pytest.raises(InvalidStegoImageError, match="No valid ForensiX"):
        extract_message(_image())


def test_insufficient_capacity_reports_available_message_bytes() -> None:
    image = _image(size=(3, 3))

    assert get_max_message_bytes(image) == 0
    with pytest.raises(InsufficientCapacityError, match="at most 0 bytes"):
        embed_message(image, "too large")


def test_invalid_image_bytes_are_rejected() -> None:
    with pytest.raises(InvalidImageError):
        load_supported_image(b"not an image")


def test_non_png_bmp_image_format_is_rejected() -> None:
    jpeg = BytesIO()
    _image().save(jpeg, format="JPEG")

    with pytest.raises(UnsupportedImageFormatError, match="Use BMP, PNG"):
        load_supported_image(jpeg.getvalue())


@pytest.mark.parametrize("mode", ["RGB", "RGBA"])
def test_rgb_and_rgba_images_preserve_dimensions_and_alpha(mode: str) -> None:
    original = _image(mode=mode)
    original_alpha = np.array(original)[:, :, 3].copy() if mode == "RGBA" else None

    stego_image = embed_message(original, "alpha stays unchanged")

    assert stego_image.mode == mode
    assert stego_image.size == original.size
    assert extract_message(stego_image) == "alpha stays unchanged"
    if original_alpha is not None:
        assert np.array_equal(np.array(stego_image)[:, :, 3], original_alpha)
