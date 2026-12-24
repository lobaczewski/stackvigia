"""Machine-readable scan reports and severity thresholds."""

from stackvigia.reporting.json_report import JSON_SCHEMA_VERSION, render_json
from stackvigia.reporting.model import ScanReport, ScanStatus, build_report
from stackvigia.reporting.sarif import render_sarif
from stackvigia.reporting.thresholds import (
    SeverityThreshold,
    findings_at_or_above,
    scan_exit_code,
)

__all__ = [
    "JSON_SCHEMA_VERSION",
    "ScanReport",
    "ScanStatus",
    "SeverityThreshold",
    "build_report",
    "findings_at_or_above",
    "render_json",
    "render_sarif",
    "scan_exit_code",
]
