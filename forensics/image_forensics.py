"""Statistical and bit-plane analysis for raster images."""

from __future__ import annotations

from dataclasses import dataclass, field
from io import BytesIO
from typing import Any

import numpy as np
from PIL import Image, UnidentifiedImageError

from forensics.forensic_report import (
    ForensicAnalysisError,
    ForensicReport,
    ForensicResourceLimitError,
    UnsupportedForensicFormatError,
)
from forensics.metadata_analysis import MetadataReport, analyze_metadata_file

MAX_IMAGE_FILE_BYTES = 50 * 1024 * 1024
MAX_IMAGE_PIXELS = 16_000_000
MAX_DISTINCT_COLORS = 65_536
_CHANNELS = {"Red": 0, "Green": 1, "Blue": 2}
_SUPPORTED_IMAGE_FORMATS = {"BMP", "GIF", "JPEG", "PNG", "TIFF", "WEBP"}


@dataclass(frozen=True)
class ImageForensicsResult:
    """Image report plus bounded pixel data used for channel visualizations."""

    report: ForensicReport
    rgb_pixels: np.ndarray = field(repr=False, compare=False)

    def channel_image(self, channel_name: str) -> np.ndarray:
        """Return one channel as a grayscale image."""
        try:
            channel_index = _CHANNELS[channel_name]
        except KeyError as error:
            raise ValueError(f"Unknown RGB channel: {channel_name}") from error
        return self.rgb_pixels[:, :, channel_index]

    def bit_plane(self, channel_name: str, bit_index: int) -> np.ndarray:
        """Return a selected bit plane scaled to black and white."""
        if not isinstance(bit_index, int) or not 0 <= bit_index <= 7:
            raise ValueError("bit_index must be between 0 and 7")
        channel = self.channel_image(channel_name)
        return (((channel >> bit_index) & 1) * 255).astype(np.uint8)


def _channel_results(pixels: np.ndarray) -> tuple[dict[str, Any], list[str]]:
    channels: dict[str, Any] = {}
    observations: list[str] = []
    pixel_count = int(pixels.shape[0] * pixels.shape[1])

    for channel_name, channel_index in _CHANNELS.items():
        channel = pixels[:, :, channel_index]
        histogram = np.bincount(channel.ravel(), minlength=256)
        bit_values = channel & 1
        ones = int(np.count_nonzero(bit_values))
        transitions = (
            int(np.count_nonzero(bit_values.ravel()[1:] != bit_values.ravel()[:-1]))
            if pixel_count > 1
            else 0
        )
        one_ratio = ones / pixel_count
        transition_rate = transitions / max(1, pixel_count - 1)
        dominant_ratio = int(histogram.max()) / pixel_count
        channels[channel_name] = {
            "minimum": int(channel.min()),
            "maximum": int(channel.max()),
            "mean": float(channel.mean(dtype=np.float64)),
            "standard_deviation": float(channel.std(dtype=np.float64)),
            "dominant_intensity_ratio": float(dominant_ratio),
            "lsb_zero_count": pixel_count - ones,
            "lsb_one_count": ones,
            "lsb_one_ratio": float(one_ratio),
            "lsb_transition_rate": float(transition_rate),
            "histogram": histogram.astype(int).tolist(),
        }

        if pixel_count >= 1000 and dominant_ratio >= 0.95:
            observations.append(
                f"{channel_name} intensity is concentrated at one value for "
                f"{dominant_ratio:.1%} of pixels. This can be normal for simple "
                "graphics; review it in image context."
            )
        if pixel_count >= 1000 and abs(one_ratio - 0.5) >= 0.1:
            observations.append(
                f"{channel_name} LSBs contain {one_ratio:.1%} ones, differing "
                "from an even split. This is a statistical indicator only and "
                "does not establish steganography."
            )
        if pixel_count >= 1000 and (
            transition_rate <= 0.1 or transition_rate >= 0.9
        ):
            observations.append(
                f"{channel_name} LSBs change between adjacent pixels at a "
                f"{transition_rate:.1%} rate; inspect the bit plane and image "
                "content before drawing conclusions."
            )

    return channels, observations


def analyze_image_file(
    filename: str,
    data: bytes,
    *,
    metadata_report: MetadataReport | None = None,
) -> ImageForensicsResult:
    """Analyze the first raster frame without altering the uploaded bytes."""
    if not isinstance(data, bytes):
        raise TypeError("data must be bytes")
    if not filename:
        raise ValueError("filename must be a non-empty string")
    if len(data) > MAX_IMAGE_FILE_BYTES:
        raise ForensicResourceLimitError(
            "Image analysis is limited to files of 50 MiB or smaller."
        )

    try:
        with Image.open(BytesIO(data)) as probe:
            image_format = probe.format or "Unknown"
            width, height = probe.size
            frame_count = int(getattr(probe, "n_frames", 1))
            if width <= 0 or height <= 0:
                raise ForensicAnalysisError("The image has invalid dimensions.")
            if width * height > MAX_IMAGE_PIXELS:
                raise ForensicResourceLimitError(
                    "Image analysis is limited to 16 million pixels."
                )
            if image_format not in _SUPPORTED_IMAGE_FORMATS:
                raise UnsupportedForensicFormatError(
                    f"Advanced image analysis does not support {image_format}."
                )
            probe.verify()

        with Image.open(BytesIO(data)) as image:
            image.seek(0)
            image.load()
            color_mode = image.mode
            rgb_image = image.convert("RGB")
            rgb_pixels = np.array(rgb_image, dtype=np.uint8, copy=True)
            colors = rgb_image.getcolors(maxcolors=MAX_DISTINCT_COLORS)
    except (
        Image.DecompressionBombError,
        OSError,
        SyntaxError,
        UnidentifiedImageError,
        ValueError,
    ) as error:
        raise ForensicAnalysisError(
            "The uploaded image is corrupted or could not be decoded."
        ) from error

    pixel_count = width * height
    channel_results, observations = _channel_results(rgb_pixels)
    luminance = np.asarray(rgb_image.convert("L"), dtype=np.uint8)
    distinct_colors: int | str = (
        len(colors) if colors is not None else f"More than {MAX_DISTINCT_COLORS:,}"
    )
    channel_means = [
        channel_results[name]["mean"] for name in _CHANNELS
    ]
    mean_spread = max(channel_means) - min(channel_means)
    if frame_count > 1:
        observations.append(
            f"The image has {frame_count} frames; statistical results and "
            "bit-plane views use only the first frame."
        )
    if isinstance(distinct_colors, int) and distinct_colors <= 16:
        observations.append(
            "The image uses 16 or fewer distinct RGB colors. This is common for "
            "icons and diagrams and is not, by itself, an anomaly."
        )
    if mean_spread >= 80:
        observations.append(
            "The average RGB channel intensities differ substantially; this may "
            "reflect the image's subject or color palette."
        )

    analysis = {
        "format": image_format,
        "dimensions": {"width": width, "height": height},
        "total_pixels": pixel_count,
        "color_mode": color_mode,
        "distinct_rgb_colors": distinct_colors,
        "intensity_statistics": {
            "minimum": int(luminance.min()),
            "maximum": int(luminance.max()),
            "mean": float(luminance.mean(dtype=np.float64)),
            "standard_deviation": float(luminance.std(dtype=np.float64)),
        },
        "rgb_mean_spread": float(mean_spread),
        "channels": channel_results,
        "bit_plane_note": (
            "Planes are generated on demand for the selected channel and bit "
            "index; bit 0 is the least-significant bit."
        ),
    }

    if metadata_report is None:
        try:
            metadata_report = analyze_metadata_file(filename, data)
        except (OSError, ValueError) as error:
            raise ForensicAnalysisError(
                f"Basic file metadata could not be generated: {error}"
            ) from error

    rgb_pixels.setflags(write=False)
    return ImageForensicsResult(
        report=ForensicReport(
            module_name="Advanced Image Forensics",
            metadata_report=metadata_report,
            analysis=analysis,
            observations=tuple(observations),
        ),
        rgb_pixels=rgb_pixels,
    )
