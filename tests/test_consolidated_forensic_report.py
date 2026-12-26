from io import BytesIO

import numpy as np
from PIL import Image

from forensics.forensic_report import (
    ForensicReport,
    build_consolidated_forensic_report,
    build_consolidated_report_rows,
)
from forensics.metadata_analysis import analyze_metadata_file


def _png_bytes() -> bytes:
    output = BytesIO()
    pixels = np.zeros((8, 8, 3), dtype=np.uint8)
    pixels[:, :, 0] = 90
    pixels[:, :, 1] = 140
    pixels[:, :, 2] = 210
    Image.fromarray(pixels).save(output, format="PNG")
    return output.getvalue()


def test_metadata_only_report_marks_advanced_modules_without_merging_metadata() -> None:
    metadata_report = analyze_metadata_file("sample.png", _png_bytes())

    report = build_consolidated_forensic_report(metadata_report).to_dict()

    assert report["analysis_summary"] == {
        "filename": "sample.png",
        "detected_format": "PNG",
        "automatic_checks": {
            "File Header Analysis": "Completed",
            "Appended Data Detection": "No unexpected trailing data detected",
        },
        "advanced_analyses": {
            "Image Forensics": "Not run",
            "Audio Forensics": "Not applicable",
            "Document Forensics": "Not applicable",
        },
    }
    assert report["image_forensics"]["analysis"] is None
    assert report["audio_forensics"]["analysis"] is None
    assert "sha256" not in str(report).lower()
    assert "basic_file_information" not in report
    assert "metadata" not in report
    assert "EXIF metadata" not in str(report)

    consolidated = build_consolidated_forensic_report(metadata_report)
    markdown = consolidated.to_markdown()
    assert markdown.count(
        "| Category | Parameter | Value | Status / Remarks |"
    ) == 1
    assert "| `Basic Information` | `File format` | `PNG` |" in markdown
    assert "| `Image Forensics` | `Advanced analysis status` | `Not run` |" in markdown
    assert "| `Audio Forensics` | `Advanced analysis status` | `Not applicable` |" in markdown
    assert "| `Document Forensics` | `Advanced analysis status` | `Not applicable` |" in markdown
    assert len(consolidated.table_rows) == len(
        {row["Category"] + row["Parameter"] for row in consolidated.table_rows}
    )
    assert sum(row["Parameter"] == "Filename" for row in consolidated.table_rows) == 1
    assert sum(row["Parameter"] == "SHA-256" for row in consolidated.table_rows) == 1


def test_markdown_report_keeps_uploaded_filename_as_literal_text() -> None:
    metadata_report = analyze_metadata_file(
        'sample <img src=x onerror=alert(1)>.png', _png_bytes()
    )

    markdown = build_consolidated_forensic_report(
        metadata_report
    ).to_markdown()

    assert "`sample <img src=x onerror=alert(1)>.png`" in markdown


def test_image_results_are_included_without_repeating_metadata_or_histograms() -> None:
    data = _png_bytes()
    metadata_report = analyze_metadata_file("sample.png", data)
    analysis = {
        "format": "PNG",
        "dimensions": {"width": 8, "height": 8},
        "channels": {
            "Red": {"mean": 90.0, "histogram": [0, 0, 90]},
        },
    }
    advanced_report = ForensicReport(
        module_name="Advanced Image Forensics",
        metadata_report=metadata_report,
        analysis=analysis,
        observations=(),
    )

    result = build_consolidated_forensic_report(
        metadata_report, advanced_report
    ).to_dict()

    assert (
        result["analysis_summary"]["advanced_analyses"]["Image Forensics"]
        == "Completed"
    )
    assert result["image_forensics"]["analysis"]["dimensions"] == {
        "width": 8,
        "height": 8,
    }
    assert "format" not in result["image_forensics"]["analysis"]
    assert "histogram" not in result["image_forensics"]["analysis"]["channels"]["Red"]
    assert result["suspicious_findings"] == []

    rows = build_consolidated_report_rows(metadata_report, advanced_report)
    assert any(row["Parameter"] == "Channels / Red / Histogram" for row in rows)
    assert sum(row["Parameter"] == "File format" for row in rows) == 1
    assert any(row["Parameter"] == "Dimensions" for row in rows)


def test_duplicate_observation_preserves_all_sources() -> None:
    data = _png_bytes() + b"unexpected tail"
    metadata_report = analyze_metadata_file("sample.png", data)
    appended_observation = (
        metadata_report.appended_data_analysis.forensic_observation
    )
    advanced_report = ForensicReport(
        module_name="Advanced Image Forensics",
        metadata_report=metadata_report,
        analysis={"dimensions": {"width": 8, "height": 8}},
        observations=(appended_observation, appended_observation),
    )

    result = build_consolidated_forensic_report(
        metadata_report, advanced_report
    ).to_dict()

    assert (
        result["analysis_summary"]["automatic_checks"]["Appended Data Detection"]
        == "Appended data detected"
    )
    assert "status" not in result["appended_data_detection"]
    assert len(result["suspicious_findings"]) == 1
    assert result["suspicious_findings"][0]["description"] == appended_observation
    assert result["suspicious_findings"][0]["sources"] == [
        "Appended Data Detection",
        "Image Forensics",
    ]
