"""SARIF 2.1.0 report for code-scanning integrations."""

import hashlib
import json
import os
from pathlib import Path
from typing import Any, Final
from urllib.parse import quote

from stackvigia.analysis import (
    Finding,
    FindingSeverity,
    ResourceIdentity,
    RuleMetadata,
)
from stackvigia.discovery import DiagnosticSeverity
from stackvigia.reporting.model import (
    ScanReport,
    ScanStatus,
    report_path,
    resource_reference,
)

SARIF_VERSION: Final = "2.1.0"
SARIF_SCHEMA: Final = (
    "https://docs.oasis-open.org/sarif/sarif/v2.1.0/errata01/os/schemas/"
    "sarif-schema-2.1.0.json"
)
SOURCE_ROOT_BASE_ID: Final = "%SRCROOT%"
FINGERPRINT_KEY: Final = "stackvigiaFinding/v1"

SARIF_LEVELS: Final = {
    FindingSeverity.LOW: "note",
    FindingSeverity.MEDIUM: "warning",
    FindingSeverity.HIGH: "error",
    FindingSeverity.CRITICAL: "error",
}

DIAGNOSTIC_LEVELS: Final = {
    DiagnosticSeverity.WARNING: "warning",
    DiagnosticSeverity.ERROR: "error",
}


def render_sarif(report: ScanReport) -> str:
    """Render the report as deterministic, ASCII-only SARIF 2.1.0 JSON."""
    return json.dumps(report_to_sarif(report), indent=2, ensure_ascii=True) + "\n"


def report_to_sarif(report: ScanReport) -> dict[str, Any]:
    """Return the SARIF log structure for one run."""
    rules = report.registry.rules
    rule_indices = {rule.metadata.id: index for index, rule in enumerate(rules)}

    return {
        "$schema": SARIF_SCHEMA,
        "version": SARIF_VERSION,
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "StackVigia",
                        "version": report.tool_version,
                        "semanticVersion": report.tool_version,
                        "rules": [_rule(rule.metadata) for rule in rules],
                    }
                },
                "invocations": [_invocation(report, rule_indices)],
                "results": [
                    _result(finding, rule_indices, report.source_root)
                    for finding in report.findings
                ],
                "properties": {
                    "scanStatus": report.status.value,
                    "failOn": report.threshold.value,
                },
            }
        ],
    }


def _rule(metadata: RuleMetadata) -> dict[str, Any]:
    return {
        "id": metadata.id,
        "name": _rule_name(metadata.title),
        "shortDescription": {"text": metadata.title},
        "fullDescription": {"text": metadata.title},
        "help": {"text": metadata.remediation},
        "defaultConfiguration": {"level": SARIF_LEVELS[metadata.severity]},
        "properties": {
            "severity": metadata.severity.value,
            "tags": ["security"],
        },
    }


def _rule_name(title: str) -> str:
    """Return a PascalCase rule name derived from the stable title."""
    words = "".join(c if c.isalnum() else " " for c in title).split()
    return "".join(word[:1].upper() + word[1:] for word in words)


def _invocation(report: ScanReport, rule_indices: dict[str, int]) -> dict[str, Any]:
    notifications: list[dict[str, Any]] = [
        _notification(
            level=DIAGNOSTIC_LEVELS[diagnostic.severity],
            code=diagnostic.code.value,
            message=diagnostic.message,
            path=diagnostic.path,
            source_root=report.source_root,
        )
        for diagnostic in report.discovery.diagnostics
    ]
    if report.parsed is not None:
        for diagnostic in report.parsed.diagnostics:
            notification = _notification(
                level=DIAGNOSTIC_LEVELS[diagnostic.severity],
                code=diagnostic.code.value,
                message=diagnostic.message,
                path=diagnostic.path,
                source_root=report.source_root,
            )
            if diagnostic.line is not None:
                region: dict[str, int] = {"startLine": diagnostic.line}
                if diagnostic.column is not None:
                    region["startColumn"] = diagnostic.column
                physical = notification["locations"][0]["physicalLocation"]
                physical["region"] = region
            if diagnostic.document is not None:
                notification["properties"] = {"document": diagnostic.document}
            notifications.append(notification)
    if report.analysis is not None:
        for check in report.analysis.unevaluated:
            notification = _notification(
                level="note",
                code="STATIC_ANALYSIS_LIMIT",
                message="The rule could not be evaluated statically.",
                path=check.resource.source.path,
                source_root=report.source_root,
            )
            notification["associatedRule"] = {
                "id": check.rule_id,
                "index": rule_indices[check.rule_id],
            }
            notification["locations"][0]["logicalLocations"] = [
                _logical_location(check.resource)
            ]
            notification["properties"] = {
                "reason": check.reason.value,
                "subject": check.subject,
                "document": check.resource.source.document,
            }
            notifications.append(notification)

    return {
        "executionSuccessful": report.status is not ScanStatus.FAILED,
        "exitCode": report.exit_code,
        "toolExecutionNotifications": notifications,
    }


def _notification(
    *, level: str, code: str, message: str, path: Path, source_root: Path
) -> dict[str, Any]:
    location = {"artifactLocation": _artifact(path, source_root)}
    return {
        "level": level,
        "descriptor": {"id": code},
        "message": {"text": message},
        "locations": [{"physicalLocation": location}],
    }


def _result(
    finding: Finding, rule_indices: dict[str, int], source_root: Path
) -> dict[str, Any]:
    identity = finding.resource
    properties: dict[str, Any] = {
        "severity": finding.severity.value,
        "subject": finding.subject,
        "remediation": finding.remediation,
    }
    if identity.source.document is not None:
        properties["document"] = identity.source.document
    return {
        "ruleId": finding.rule_id,
        "ruleIndex": rule_indices[finding.rule_id],
        "level": SARIF_LEVELS[finding.severity],
        "message": {
            "text": (
                f"{finding.message} Resource: {resource_reference(identity)}; "
                f"Subject: {finding.subject}."
            )
        },
        "locations": [
            {
                "physicalLocation": {
                    "artifactLocation": _artifact(identity.source.path, source_root)
                },
                "logicalLocations": [_logical_location(identity)],
            }
        ],
        "partialFingerprints": {FINGERPRINT_KEY: _fingerprint(finding, source_root)},
        "properties": properties,
    }


def _logical_location(identity: ResourceIdentity) -> dict[str, str]:
    return {"fullyQualifiedName": resource_reference(identity), "kind": "resource"}


def _artifact(path: Path, source_root: Path) -> dict[str, str]:
    """Return a percent-encoded URI.

    Paths inside the source root (the working directory) are relative URIs
    resolved against %SRCROOT%; others are absolute ``file://`` URIs. Every byte
    except unreserved characters and ``/`` is percent-encoded, so ``:``, ``?``,
    ``#`` and ``%`` in file names cannot change the URI's meaning.
    """
    location = report_path(path, source_root)
    encoded = quote(os.fsencode(location.posix), safe="/")
    if not location.is_relative:
        if not encoded.startswith("/"):
            encoded = "/" + encoded
        return {"uri": f"file://{encoded}"}
    return {"uri": encoded, "uriBaseId": SOURCE_ROOT_BASE_ID}


def _fingerprint(finding: Finding, source_root: Path) -> str:
    """Return a line-independent, stable identifier for one finding.

    It uses the normalized report path, so it does not depend on whether the
    scan was started with a relative or an absolute path.
    """
    identity = finding.resource
    source = identity.source
    parts = (
        finding.rule_id,
        report_path(source.path, source_root).posix,
        str(source.document or 0),
        str(source.occurrence),
        identity.platform.value,
        identity.resource_type,
        identity.address or "",
        identity.api_version or "",
        identity.namespace or "",
        identity.name or "",
        identity.generate_name or "",
        finding.subject,
    )
    payload = "\x1f".join(parts).encode("utf-8", "surrogateescape")
    return hashlib.sha256(payload).hexdigest()
