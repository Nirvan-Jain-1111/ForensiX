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

    def to_dict(self) -> dict[str, Any]:
        """Return the report sections as JSON-compatible data."""
        return self.sections

    def to_markdown(self) -> str:
        """Render a readable report without merging general file metadata."""
        sections = self.sections
        summary = sections["analysis_summary"]
        lines = [
            "# Consolidated Forensic Report",
            "",
            "## Analysis Summary",
        ]
        lines.extend(_markdown_items("File name", summary["filename"]))
        lines.extend(
            _markdown_items("Detected format", summary["detected_format"])
        )
        lines.extend(
            _markdown_items("Automatic checks", summary["automatic_checks"])
        )
        lines.extend(
            _markdown_items("Advanced analyses", summary["advanced_analyses"])
        )

        for heading, key in (
            ("File Header Analysis", "file_header_analysis"),
            ("Appended Data Detection", "appended_data_detection"),
        ):
            lines.extend(("", f"## {heading}"))
            lines.extend(_markdown_items("", sections[key]))

        for heading, key in (
            ("Image Forensics", "image_forensics"),
            ("Audio Forensics", "audio_forensics"),
            ("Document Forensics", "document_forensics"),
        ):
            section = sections[key]
            lines.extend(("", f"## {heading}"))
            if section["analysis"] is None:
                lines.extend(
                    _markdown_items("Result", section["result_note"])
                )
            else:
                lines.extend(
                    _markdown_items("Findings", section["analysis"])
                )

        lines.extend(("", "## Suspicious Findings"))
        findings = sections["suspicious_findings"]
        if findings:
            for index, finding in enumerate(findings, start=1):
                lines.extend(
                    _markdown_items(f"Finding {index}", finding)
                )
        else:
            lines.append(
                "- No potential inconsistency or module observation was "
                "reported by the completed checks."
            )

        lines.extend(
            (
                "",
                "## Overall Conclusion",
                sections["overall_conclusion"],
                "",
                "Forensic observations require context and do not, on their "
                "own, prove malicious activity or tampering. Analyses marked "
                "not run or not applicable do not establish that no anomalies "
                "exist.",
            )
        )
        return "\n".join(lines) + "\n"


def _markdown_items(label: str, value: Any, level: int = 0) -> list[str]:
    prefix = "  " * level + "- "
    if isinstance(value, dict):
        if not value:
            return [f"{prefix}**{label}:** None"]
        lines = [f"{prefix}**{label}:**"] if label else []
        for key, item in value.items():
            lines.extend(
                _markdown_items(
                    str(key).replace("_", " ").title(), item, level + 1
                )
            )
        return lines
    if isinstance(value, list):
        if not value:
            return [f"{prefix}**{label}:** None"]
        lines = [f"{prefix}**{label}:**"] if label else []
        for index, item in enumerate(value, start=1):
            lines.extend(_markdown_items(f"Item {index}", item, level + 1))
        return lines
    rendered = json.dumps(value, ensure_ascii=False)
    fence = "`"
    while fence in rendered:
        fence += "`"
    rendered = f"{fence}{rendered}{fence}"
    if label:
        return [f"{prefix}**{label}:** {rendered}"]
    return [f"{prefix}{rendered}"]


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


def build_consolidated_forensic_report(
    metadata_report: MetadataReport,
    advanced_report: ForensicReport | None = None,
) -> ConsolidatedForensicReport:
    """Combine forensic findings while keeping the Metadata Report separate."""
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

    return ConsolidatedForensicReport(
        sections={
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
    )
