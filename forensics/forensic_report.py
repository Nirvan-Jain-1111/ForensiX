"""Shared report and error types for advanced forensic analysis."""

from __future__ import annotations

from dataclasses import dataclass
import json
from typing import Any

from forensics.metadata_analysis import MetadataReport


class ForensicAnalysisError(Exception):
    """Base error for expected advanced forensic analysis failures."""


class UnsupportedForensicFormatError(ForensicAnalysisError):
    """Raised when an advanced analyzer does not support a file format."""


class ForensicResourceLimitError(ForensicAnalysisError):
    """Raised when an input exceeds a documented analysis resource limit."""


@dataclass(frozen=True)
class ForensicReport:
    """Advanced findings combined with the existing metadata report."""

    module_name: str
    metadata_report: MetadataReport
    analysis: dict[str, Any]
    observations: tuple[str, ...]

    def to_dict(self) -> dict[str, Any]:
        existing = self.metadata_report.to_dict()
        return {
            "module": self.module_name,
            "filename": self.metadata_report.filename,
            "detected_format": self.metadata_report.detected_format,
            "sha256": self.metadata_report.sha256,
            "basic_file_information": existing["basic_file_information"],
            "header_analysis": existing["header_analysis"],
            "metadata": dict(self.metadata_report.metadata),
            "appended_data_analysis": existing["appended_data_analysis"],
            "analysis": self.analysis,
            "forensic_observations": [
                *self.metadata_report.observations,
                *self.observations,
            ],
        }

    def to_json(self) -> str:
        """Return a JSON-serializable forensic report."""
        return json.dumps(self.to_dict(), ensure_ascii=False, indent=2)


@dataclass(frozen=True)
class ConsolidatedForensicReport:
    """Deduplicated forensic findings for one uploaded file."""

    sections: dict[str, Any]
    table_rows: tuple[dict[str, str], ...] = ()

    def to_dict(self) -> dict[str, Any]:
        """Return the report sections as JSON-compatible data."""
        return self.sections

    def to_markdown(self) -> str:
        """Render all unique report fields as one readable table."""
        lines = [
            "# Consolidated Forensic Report",
            "",
            "| Category | Parameter | Value | Status / Remarks |",
            "| --- | --- | --- | --- |",
        ]
        for row in self.table_rows:
            lines.append(
                "| "
                + " | ".join(
                    _markdown_cell(row[column])
                    for column in (
                        "Category",
                        "Parameter",
                        "Value",
                        "Status / Remarks",
                    )
                )
                + " |"
            )
        return "\n".join(lines) + "\n"


def _markdown_cell(value: str) -> str:
    escaped = (
        value.replace("\\", "\\\\")
        .replace("\r\n", "<br>")
        .replace("\r", "<br>")
        .replace("\n", "<br>")
        .replace("|", "\\|")
    )
    fence = "`"
    while fence in escaped:
        fence += "`"
    return f"{fence}{escaped}{fence}"


def _compact_module_analysis(report: ForensicReport) -> dict[str, Any]:
    analysis = dict(report.analysis)
    if report.module_name == "Advanced Image Forensics":
        analysis.pop("format", None)
        channels = analysis.get("channels")
        if isinstance(channels, dict):
            analysis["channels"] = {
                name: {
                    key: value
                    for key, value in channel.items()
                    if key != "histogram"
                }
                for name, channel in channels.items()
            }
    elif report.module_name == "Advanced Document Forensics":
        structure = analysis.get("structure")
        if isinstance(structure, dict):
            structure = dict(structure)
            structure.pop("document_type", None)
            analysis["structure"] = structure
        text_analysis = analysis.get("text_analysis")
        if isinstance(text_analysis, dict):
            text_analysis = dict(text_analysis)
            text_analysis.pop("extracted_text_preview", None)
            text_analysis.pop("text_preview_truncated", None)
            analysis["text_analysis"] = text_analysis
    return analysis


def _analysis_status(
    detected_format: str, supported_formats: set[str], was_run: bool
) -> str:
    if was_run:
        return "Completed"
    if detected_format in supported_formats:
        return "Not run"
    return "Not applicable"


def _row_status(value: Any, category: str, parameter: str) -> str:
    if value is None or (
        isinstance(value, str) and value.strip().lower() in {"", "not available"}
    ):
        return "Unavailable"
    if parameter == "Appended data status":
        if value == "Appended data detected":
            return "Detected"
        if value == "No unexpected trailing data detected":
            return "Not detected"
        if value == "Malformed or incomplete file":
            return "Review"
        if value == "Appended data detection is not supported for this format.":
            return "Not applicable"
        if value == "Analysis limited":
            return "Limited"
    if parameter == "Extension comparison":
        comparison = str(value).lower()
        if "mismatch" in comparison:
            return "Review"
        if "match" in comparison or "consistent" in comparison:
            return "Consistent"
        return "Unavailable"
    if parameter == "Advanced analysis status":
        return str(value)
    if category == "Forensic observations":
        return "Review" if any(
            word in str(value).lower()
            for word in ("mismatch", "malformed", "unexpected", "differ")
        ) else "Informational"
    return "Generated" if category.endswith("Forensics") else "Available"


def _render_report_value(value: Any) -> str:
    if isinstance(value, (dict, list, tuple)):
        return json.dumps(value, ensure_ascii=False, sort_keys=True, default=str)
    if value is None:
        return "Not Available"
    if isinstance(value, bool):
        return "Yes" if value else "No"
    return str(value)


def _parameter_key(parameter: str) -> str:
    return "".join(character.lower() for character in parameter if character.isalnum())


def _analysis_rows(
    analysis: dict[str, Any], category: str, metadata_report: MetadataReport
) -> list[tuple[str, Any]]:
    rows: list[tuple[str, Any]] = []

    def visit(value: Any, path: tuple[str, ...]) -> None:
        if isinstance(value, dict):
            for key, item in value.items():
                if (
                    not path
                    and key == "format"
                    and category == "Image Forensics"
                ):
                    continue
                if (
                    key == "document_type"
                    and category == "Document Forensics"
                    and str(item).upper() == metadata_report.detected_format
                ):
                    continue
                if key == "dimensions" and isinstance(item, dict):
                    width = item.get("width")
                    height = item.get("height")
                    if width is not None and height is not None:
                        rows.append(
                            (
                                "Dimensions",
                                f"{width} × {height} pixels",
                            )
                        )
                        continue
                visit(item, (*path, str(key).replace("_", " ").title()))
        else:
            label = " / ".join(path) or category
            rows.append((label, value))

    visit(analysis, ())
    return rows


def build_consolidated_report_rows(
    metadata_report: MetadataReport,
    advanced_report: ForensicReport | None = None,
) -> tuple[dict[str, str], ...]:
    """Create one deduplicated, display-ready table for all forensic findings."""
    if (
        advanced_report is not None
        and (
            advanced_report.metadata_report.filename != metadata_report.filename
            or advanced_report.metadata_report.sha256 != metadata_report.sha256
        )
    ):
        advanced_report = None

    rows: list[dict[str, str]] = []
    seen_parameters: set[str] = set()
    seen_observations: set[str] = set()

    def add(
        category: str,
        parameter: str,
        value: Any,
        *,
        status: str | None = None,
        deduplicate: bool = True,
    ) -> None:
        key = _parameter_key(parameter)
        if deduplicate and key in seen_parameters:
            return
        if deduplicate:
            seen_parameters.add(key)
        rendered = _render_report_value(value)
        rows.append(
            {
                "Category": category,
                "Parameter": parameter,
                "Value": rendered,
                "Status / Remarks": status or _row_status(
                    rendered, category, parameter
                ),
            }
        )

    report_data = metadata_report.to_dict()
    basic = report_data["basic_file_information"]
    add("Basic Information", "Filename", basic["filename"])
    add("Basic Information", "File extension", basic["file_extension"])
    size_bytes = basic["file_size_bytes"]
    add(
        "Basic Information",
        "File size",
        f"{basic['file_size_readable']} ({size_bytes:,} bytes)",
    )
    add("Basic Information", "File format", basic["detected_format"])
    add("Basic Information", "MIME type", basic["mime_type"])
    add("Basic Information", "Creation timestamp", basic["creation_timestamp"])
    add("Basic Information", "Modification timestamp", basic["modification_timestamp"])
    add("Integrity Analysis", "SHA-256", basic["sha256"], status="Generated")

    header = report_data["header_analysis"]
    add(
        "File Header Analysis",
        "Header signature",
        header["detected_format"],
        status=(
            "Valid"
            if header["detected_format"] != "Unknown or unsupported file format"
            else "Unavailable"
        ),
    )
    add("File Header Analysis", "Header bytes (hex)", header["header_bytes_hex"])
    add(
        "File Header Analysis",
        "Extension comparison",
        header["extension_comparison"],
    )
    if header["mismatch_warning"] != "Not Available":
        add(
            "File Header Analysis",
            "Mismatch warning",
            header["mismatch_warning"],
            status="Review",
        )

    appended = report_data["appended_data_analysis"]
    add(
        "Integrity Analysis",
        "Appended data status",
        appended["status"],
        status=_row_status(
            appended["status"], "Integrity Analysis", "Appended data status"
        ),
    )
    for key, label in (
        ("expected_end_marker", "Expected end marker or structure"),
        ("expected_end_position_bytes", "Expected end position (byte offset)"),
        ("extra_data_size_bytes", "Extra data size (bytes)"),
        ("extra_data_offset_bytes", "Starting byte offset of extra data"),
        ("extra_data_hex_preview", "Extra data preview (hex)"),
    ):
        add("Appended Data Detection", label, appended[key])
    add(
        "Appended Data Detection",
        "Forensic observation",
        appended["forensic_observation"],
        status=(
            "Review"
            if appended["status"]
            in {"Appended data detected", "Malformed or incomplete file"}
            else "Informational"
        ),
    )

    for parameter, value in report_data["metadata"].items():
        if parameter.lower() in {"image format", "audio format"} and str(
            value
        ).upper() == metadata_report.detected_format:
            continue
        if parameter.lower() in {"width", "height"} and "Dimensions" in report_data[
            "metadata"
        ]:
            continue
        add("Format-specific Metadata", parameter, value)

    for index, observation in enumerate(
        (
            *metadata_report.observations,
            *(advanced_report.observations if advanced_report is not None else ()),
        ),
        start=1,
    ):
        if observation in {
            metadata_report.mismatch_warning,
            appended["forensic_observation"],
        } or observation in seen_observations:
            continue
        seen_observations.add(observation)
        add(
            "Forensic observations",
            f"Observation {index}",
            observation,
            deduplicate=False,
        )

    supported_formats = {
        "Image": {"BMP", "GIF", "JPEG", "PNG", "TIFF", "WEBP"},
        "Audio": {"WAV"},
        "Document": {"DOCX", "PDF", "TXT"},
    }
    advanced_module = (
        advanced_report.module_name.removeprefix("Advanced ")
        if advanced_report is not None
        else None
    )
    for name, formats in supported_formats.items():
        was_run = advanced_module == f"{name} Forensics"
        analysis_status = _analysis_status(
            metadata_report.detected_format, formats, was_run
        )
        add(
            f"{name} Forensics",
            "Advanced analysis status",
            analysis_status,
            status=analysis_status,
            deduplicate=False,
        )
        if was_run and advanced_report is not None:
            analysis = advanced_report.analysis
            for parameter, value in _analysis_rows(
                analysis,
                f"{name} Forensics",
                metadata_report,
            ):
                if _parameter_key(parameter) in seen_parameters:
                    continue
                add(
                    f"{name} Forensics",
                    parameter,
                    value,
                    deduplicate=True,
                )

    module_observations = (
        tuple(
            observation
            for observation in advanced_report.observations
            if not observation.startswith("SNR is not estimated")
        )
        if advanced_report is not None
        else ()
    )
    has_inconsistency = (
        metadata_report.mismatch_warning != "Not Available"
        or appended["status"]
        in {"Appended data detected", "Malformed or incomplete file"}
    )
    if has_inconsistency:
        conclusion = (
            "Potential inconsistencies were identified and should be reviewed "
            "in context. They are not, on their own, proof of malicious activity "
            "or tampering."
        )
    elif module_observations:
        conclusion = (
            "The completed checks produced observations for review. Their "
            "significance depends on file context; they are not proof of hidden "
            "or malicious content."
        )
    else:
        conclusion = (
            "No potential inconsistencies or module observations were reported "
            "by the completed checks."
        )
    add(
        "Overall assessment",
        "Overall conclusion",
        conclusion,
        status=(
            "Review"
            if has_inconsistency or module_observations
            else "Informational"
        ),
    )

    return tuple(rows)


def build_consolidated_forensic_report(
    metadata_report: MetadataReport,
    advanced_report: ForensicReport | None = None,
) -> ConsolidatedForensicReport:
    """Combine report sections and deduplicated display rows for one file."""
    report_data = metadata_report.to_dict()
    header = report_data["header_analysis"]
    appended = report_data["appended_data_analysis"]
    detected_format = metadata_report.detected_format

    if (
        advanced_report is not None
        and (
            advanced_report.metadata_report.filename != metadata_report.filename
            or advanced_report.metadata_report.sha256 != metadata_report.sha256
        )
    ):
        advanced_report = None

    module_names = {
        "image": "Advanced Image Forensics",
        "audio": "Advanced Audio Forensics",
        "document": "Advanced Document Forensics",
    }
    image_report = (
        advanced_report
        if advanced_report is not None
        and advanced_report.module_name == module_names["image"]
        else None
    )
    audio_report = (
        advanced_report
        if advanced_report is not None
        and advanced_report.module_name == module_names["audio"]
        else None
    )
    document_report = (
        advanced_report
        if advanced_report is not None
        and advanced_report.module_name == module_names["document"]
        else None
    )

    supported_formats = {
        "image": {"BMP", "GIF", "JPEG", "PNG", "TIFF", "WEBP"},
        "audio": {"WAV"},
        "document": {"DOCX", "PDF", "TXT"},
    }
    reports = {
        "image": image_report,
        "audio": audio_report,
        "document": document_report,
    }
    advanced_statuses = {
        f"{name.title()} Forensics": _analysis_status(
            detected_format, supported_formats[name], reports[name] is not None
        )
        for name in module_names
    }

    findings: list[dict[str, Any]] = []
    finding_index: dict[str, dict[str, Any]] = {}

    def add_finding(source: str, description: str, finding_type: str) -> None:
        description = description.strip()
        if not description:
            return
        finding = finding_index.get(description)
        if finding is None:
            finding = {
                "type": finding_type,
                "description": description,
                "sources": [],
            }
            finding_index[description] = finding
            findings.append(finding)
        elif finding_type == "Potential inconsistency":
            finding["type"] = finding_type
        if source not in finding["sources"]:
            finding["sources"].append(source)

    if metadata_report.mismatch_warning != "Not Available":
        add_finding(
            "File Header Analysis",
            metadata_report.mismatch_warning,
            "Potential inconsistency",
        )

    if appended["status"] in {
        "Appended data detected",
        "Malformed or incomplete file",
    }:
        add_finding(
            "Appended Data Detection",
            appended["forensic_observation"],
            "Potential inconsistency",
        )

    for module_report in (image_report, audio_report, document_report):
        if module_report is None:
            continue
        for observation in module_report.observations:
            if observation.startswith("SNR is not estimated"):
                continue
            add_finding(
                module_report.module_name.removeprefix("Advanced "),
                observation,
                "Forensic observation",
            )

    image_analysis = (
        _compact_module_analysis(image_report)
        if image_report is not None
        else None
    )
    audio_analysis = (
        _compact_module_analysis(audio_report)
        if audio_report is not None
        else None
    )
    document_analysis = (
        _compact_module_analysis(document_report)
        if document_report is not None
        else None
    )

    def module_section(
        name: str, analysis: dict[str, Any] | None
    ) -> dict[str, Any]:
        status = advanced_statuses[f"{name.title()} Forensics"]
        result_note = (
            "No advanced analysis was executed for this file."
            if status == "Not run"
            else "This module does not support the detected format."
        )
        return {
            "analysis": analysis,
            "result_note": result_note,
        }

    if any(finding["type"] == "Potential inconsistency" for finding in findings):
        conclusion = (
            "Potential inconsistencies were identified and should be reviewed "
            "in context. They are not, on their own, proof of malicious activity "
            "or tampering."
        )
    elif findings:
        conclusion = (
            "The completed module produced observations for review. Their "
            "significance depends on file context; they are not proof of hidden "
            "or malicious content."
        )
    else:
        conclusion = (
            "No potential inconsistencies or module observations were reported "
            "by the completed checks."
        )

    appended_fields = {
        key: appended[key]
        for key in (
            "expected_end_marker",
            "actual_file_size_bytes",
            "expected_end_position_bytes",
            "extra_data_size_bytes",
            "extra_data_offset_bytes",
            "extra_data_hex_preview",
        )
    }
    if appended["status"] not in {
        "Appended data detected",
        "Malformed or incomplete file",
    }:
        appended_fields["forensic_observation"] = appended[
            "forensic_observation"
        ]

    sections = {
        "analysis_summary": {
            "filename": metadata_report.filename,
            "detected_format": detected_format,
            "automatic_checks": {
                "File Header Analysis": "Completed",
                "Appended Data Detection": appended["status"],
            },
            "advanced_analyses": advanced_statuses,
        },
        "file_header_analysis": {
            "file_extension": header["file_extension"],
            "header_bytes_hex": header["header_bytes_hex"],
            "extension_comparison": header["extension_comparison"],
        },
        "appended_data_detection": appended_fields,
        "image_forensics": module_section("image", image_analysis),
        "audio_forensics": module_section("audio", audio_analysis),
        "document_forensics": module_section("document", document_analysis),
        "suspicious_findings": findings,
        "overall_conclusion": conclusion,
    }
    return ConsolidatedForensicReport(
        sections=sections,
        table_rows=build_consolidated_report_rows(
            metadata_report, advanced_report
        ),
    )
