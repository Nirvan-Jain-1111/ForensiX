"""RGB least-significant-bit steganography for PNG and BMP input images."""

from __future__ import annotations

from io import BytesIO
import struct

import numpy as np
from PIL import Image, UnidentifiedImageError


_MAGIC = b"FORENSIX"
_LEGACY_MAGIC = b"DFMSTLSB"  # Keep images created by earlier releases readable.
_LENGTH_FORMAT = ">Q"
_HEADER_SIZE = len(_MAGIC) + struct.calcsize(_LENGTH_FORMAT)
_SUPPORTED_FORMATS = {"PNG", "BMP"}


class SteganographyError(Exception):
    """Base class for expected image steganography errors."""


class InvalidImageError(SteganographyError):
    """Raised when image bytes cannot be decoded as a valid image."""


class UnsupportedImageFormatError(SteganographyError):
    """Raised when an image is not PNG or BMP."""


class InsufficientCapacityError(SteganographyError):
    """Raised when the image cannot hold the framed message."""


class InvalidStegoImageError(SteganographyError):
    """Raised when the image does not contain a valid ForensiX message."""


def load_supported_image(image_data: bytes) -> Image.Image:
    """Decode and validate PNG/BMP bytes, returning a fully loaded image."""
    try:
        with Image.open(BytesIO(image_data)) as image:
            image_format = image.format
            image.verify()
        if image_format not in _SUPPORTED_FORMATS:
            supported = ", ".join(sorted(_SUPPORTED_FORMATS))
            raise UnsupportedImageFormatError(
                f"Unsupported image format: {image_format or 'unknown'}. "
                f"Use {supported}."
            )
        with Image.open(BytesIO(image_data)) as image:
            image.load()
            loaded_image = image.copy()
            loaded_image.format = image_format
            return loaded_image
    except UnsupportedImageFormatError:
        raise
    except (
        UnidentifiedImageError,
        OSError,
        ValueError,
        Image.DecompressionBombError,
    ) as error:
        raise InvalidImageError("The uploaded file is not a valid readable image.") from error


def _working_pixels(image: Image.Image) -> tuple[np.ndarray, str]:
    """Return a writable RGB/RGBA pixel array, preserving transparency."""
    if "A" in image.getbands() or "transparency" in image.info:
        working_image = image.convert("RGBA")
    else:
        working_image = image.convert("RGB")
    pixels = np.array(working_image, dtype=np.uint8, copy=True)
    return pixels, working_image.mode


def get_max_message_bytes(image: Image.Image) -> int:
    """Return the maximum UTF-8 payload bytes available after the framing header."""
    pixels, _ = _working_pixels(image)
    byte_capacity = (pixels.shape[0] * pixels.shape[1] * 3) // 8
    return max(0, byte_capacity - _HEADER_SIZE)


def embed_message(image: Image.Image, message: str) -> Image.Image:
    """Embed a UTF-8 message in a copy of an image and return the new image."""
    if not isinstance(message, str):
        raise TypeError("message must be a string")

    message_bytes = message.encode("utf-8")
    pixels, mode = _working_pixels(image)
    available_bytes = (pixels.shape[0] * pixels.shape[1] * 3) // 8
    framed_message = (
        _MAGIC
        + struct.pack(_LENGTH_FORMAT, len(message_bytes))
        + message_bytes
    )
    if len(framed_message) > available_bytes:
        raise InsufficientCapacityError(
            f"Message requires {len(message_bytes)} bytes, but this image "
            f"can store at most {max(0, available_bytes - _HEADER_SIZE)} bytes."
        )

    channels = pixels[:, :, :3].copy().reshape(-1)
    data_bits = np.unpackbits(np.frombuffer(framed_message, dtype=np.uint8))
    channels[: len(data_bits)] = (channels[: len(data_bits)] & 0xFE) | data_bits
    pixels[:, :, :3] = channels.reshape(pixels.shape[0], pixels.shape[1], 3)
    return Image.fromarray(pixels, mode=mode)


def extract_message(image: Image.Image) -> str:
    """Extract and decode a framed UTF-8 message from an image."""
    pixels, _ = _working_pixels(image)
    channels = pixels[:, :, :3].reshape(-1)
    if channels.size < _HEADER_SIZE * 8:
        raise InvalidStegoImageError("Image is too small to contain a ForensiX message.")

    header_bits = channels[: _HEADER_SIZE * 8] & 1
    header = np.packbits(header_bits).tobytes()
    if header[: len(_MAGIC)] not in (_MAGIC, _LEGACY_MAGIC):
        raise InvalidStegoImageError("No valid ForensiX message was found in this image.")

    message_length = struct.unpack(
        _LENGTH_FORMAT, header[len(_MAGIC) : _HEADER_SIZE]
    )[0]
    maximum_length = get_max_message_bytes(image)
    if message_length > maximum_length:
        raise InvalidStegoImageError("The hidden message length is invalid for this image.")

    message_end = (_HEADER_SIZE + message_length) * 8
    message_bits = channels[_HEADER_SIZE * 8 : message_end] & 1
    message_bytes = np.packbits(message_bits).tobytes()
    try:
        return message_bytes.decode("utf-8")
    except UnicodeDecodeError as error:
        raise InvalidStegoImageError("The hidden message is not valid UTF-8 text.") from error
