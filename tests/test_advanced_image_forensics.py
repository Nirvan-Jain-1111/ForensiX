from io import BytesIO

import numpy as np
from PIL import Image
import pytest

from forensics.forensic_report import (
    ForensicAnalysisError,
    ForensicResourceLimitError,
    UnsupportedForensicFormatError,
)
from forensics.image_forensics import analyze_image_file
from forensics.metadata_analysis import analyze_metadata_file


def _image_bytes(pixels: np.ndarray, image_format: str = "PNG") -> bytes:
    output = BytesIO()
    Image.fromarray(pixels).save(output, format=image_format)
    return output.getvalue()


def test_reports_rgb_statistics_histograms_and_bit_planes() -> None:
    pixels = np.zeros((16, 16, 3), dtype=np.uint8)
    pixels[:, :, 0] = np.arange(256, dtype=np.uint8).reshape(16, 16)
    pixels[:, :, 1] = 128
    pixels[:, :, 2] = 85

    data = _image_bytes(pixels)
    basic_report = analyze_metadata_file("pattern.png", data)
    result = analyze_image_file(
        "pattern.png", data, metadata_report=basic_report
    )
    report_data = result.report.to_dict()
    analysis = report_data["analysis"]

    assert result.report.metadata_report is basic_report
    assert report_data["basic_file_information"]["filename"] == "pattern.png"
    assert report_data["header_analysis"]["detected_format"] == "PNG"
    assert "appended_data_analysis" in report_data
    assert analysis["dimensions"] == {"width": 16, "height": 16}
    assert analysis["total_pixels"] == 256
    assert analysis["channels"]["Red"]["minimum"] == 0
    assert analysis["channels"]["Red"]["maximum"] == 255
    assert analysis["channels"]["Green"]["standard_deviation"] == 0
    assert sum(analysis["channels"]["Red"]["histogram"]) == 256
    assert result.channel_image("Green").shape == (16, 16)
    assert np.array_equal(
        result.bit_plane("Red", 0),
        ((pixels[:, :, 0] & 1) * 255).astype(np.uint8),
    )
    assert np.array_equal(
        result.bit_plane("Green", 7),
        np.full((16, 16), 255, dtype=np.uint8),
    )
    assert len(result.report.metadata_report.sha256) == 64


def test_reports_lsb_distribution_without_declaring_steganography() -> None:
    pixels = np.zeros((40, 40, 3), dtype=np.uint8)
    pixels[:, :, 0] = 2
    pixels[:, :, 1] = 3
    pixels[:, :, 2] = np.indices((40, 40)).sum(axis=0).astype(np.uint8)

    result = analyze_image_file("lsb-pattern.png", _image_bytes(pixels))
    channels = result.report.analysis["channels"]

    assert channels["Red"]["lsb_one_count"] == 0
    assert channels["Green"]["lsb_one_count"] == 1600
    assert any("does not establish steganography" in item for item in result.report.observations)


def test_rejects_corrupted_unsupported_and_oversized_images(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    with pytest.raises(ForensicAnalysisError):
        analyze_image_file("broken.png", b"\x89PNG\r\n\x1a\nbroken")

    unsupported_image = BytesIO()
    Image.new("RGB", (4, 4)).save(unsupported_image, format="ICO")
    with pytest.raises(UnsupportedForensicFormatError):
        analyze_image_file("icon.ico", unsupported_image.getvalue())

    monkeypatch.setattr("forensics.image_forensics.MAX_IMAGE_PIXELS", 4)
    with pytest.raises(ForensicResourceLimitError):
        analyze_image_file(
            "large.png",
            _image_bytes(np.zeros((3, 3, 3), dtype=np.uint8)),
        )
