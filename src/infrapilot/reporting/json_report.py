"""Versioned InfraPilot JSON report."""

import json
from collections import Counter
from pathlib import Path
from typing import Any, Final

from infrapilot.analysis import (
    Finding,
    FindingSeverity,
    ResourceIdentity,
    UnevaluatedCheck,
)
from infrapilot.reporting.model import (
    TOOL_NAME,
    ScanReport,
    report_path,
    resource_reference,
)

JSON_SCHEMA_VERSION: Final = "1.0.0"


def render_json(report: ScanReport) -> str:
    """Render the report as deterministic, ASCII-only JSON text."""
    return json.dumps(report_to_dict(report), indent=2, ensure_ascii=True) + "\n"


def report_to_dict(report: ScanReport) -> dict[str, Any]:
    """Return the JSON-serializable report structure."""
    parsed = report.parsed
    analysis = report.analysis
    findings = report.findings
    severity_counts = Counter(finding.severity for finding in findings)
    rule_titles = {
        rule.metadata.id: rule.metadata.title for rule in report.registry.rules
    }

    return {
        "schema_version": JSON_SCHEMA_VERSION,
        "tool": {"name": TOOL_NAME, "version": report.tool_version},
        "scan": {
            "root": _path(report.discovery.root, report),
            "status": report.status.value,
            "exit_code": report.exit_code,
            "fail_on": report.threshold.value,
            "threshold_exceeded": bool(report.failing_findings),
        },
        "summary": {
            "discovered_files": len(report.discovery.files),
            "parsed_files": 0 if parsed is None else parsed.parsed_count,
            "kubernetes_resource_candidates": (
                0 if parsed is None else len(parsed.resources)
            ),
            "unrelated_yaml_files": 0
            if parsed is None
            else parsed.unrelated_yaml_count,
            "normalized_resources": 0 if analysis is None else len(analysis.resources),
            "findings": len(findings),
            "findings_by_severity": {
                severity.value: severity_counts.get(severity, 0)
                for severity in FindingSeverity
            },
            "failing_findings": len(report.failing_findings),
            "unevaluated_checks": 0 if analysis is None else len(analysis.unevaluated),
        },
        "files": [
            {"path": _path(file.path, report), "kind": file.kind.value}
            for file in report.discovery.files
        ],
        "diagnostics": _diagnostics(report),
        "findings": [_finding(finding, rule_titles, report) for finding in findings],
        "unevaluated_checks": (
            []
            if analysis is None
            else [_unevaluated(check, report) for check in analysis.unevaluated]
        ),
        "rules": [
            {
                "id": rule.metadata.id,
                "title": rule.metadata.title,
                "severity": rule.metadata.severity.value,
                "remediation": rule.metadata.remediation,
            }
            for rule in report.registry.rules
        ],
    }


def _diagnostics(report: ScanReport) -> list[dict[str, Any]]:
    diagnostics: list[dict[str, Any]] = [
        {
            "stage": "discovery",
            "code": diagnostic.code.value,
            "severity": diagnostic.severity.value,
            "path": _path(diagnostic.path, report),
            "message": diagnostic.message,
            "document": None,
            "line": None,
            "column": None,
        }
        for diagnostic in report.discovery.diagnostics
    ]
    if report.parsed is not None:
        diagnostics.extend(
            {
                "stage": "parsing",
                "code": diagnostic.code.value,
                "severity": diagnostic.severity.value,
                "path": _path(diagnostic.path, report),
                "message": diagnostic.message,
                "document": diagnostic.document,
                "line": diagnostic.line,
                "column": diagnostic.column,
            }
            for diagnostic in report.parsed.diagnostics
        )
    return diagnostics


def _resource(identity: ResourceIdentity, report: ScanReport) -> dict[str, Any]:
    return {
        "platform": identity.platform.value,
        "type": identity.resource_type,
        "reference": resource_reference(identity),
        "address": identity.address,
        "api_version": identity.api_version,
        "namespace": identity.namespace,
        "name": identity.name,
        "generate_name": identity.generate_name,
        "path": _path(identity.source.path, report),
        "document": identity.source.document,
    }


def _finding(
    finding: Finding, rule_titles: dict[str, str], report: ScanReport
) -> dict[str, Any]:
    return {
        "rule_id": finding.rule_id,
        "title": rule_titles.get(finding.rule_id),
        "severity": finding.severity.value,
        "message": finding.message,
        "remediation": finding.remediation,
        "subject": finding.subject,
        "resource": _resource(finding.resource, report),
    }


def _unevaluated(check: UnevaluatedCheck, report: ScanReport) -> dict[str, Any]:
    return {
        "rule_id": check.rule_id,
        "reason": check.reason.value,
        "subject": check.subject,
        "resource": _resource(check.resource, report),
    }


def _path(path: Path, report: ScanReport) -> str:
    """Return a POSIX path relative to the working directory when inside it."""
    return report_path(path, report.source_root).posix
