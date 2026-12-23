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
