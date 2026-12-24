"""Offline validation of SARIF output against the official OASIS 2.1.0 schema.

The schema is an external fixture that this project does not distribute. It is
read from STACKVIGIA_SARIF_SCHEMA and pinned by SHA-256; the tests never access
the network and fail, rather than skip, if the file is missing or different.
``jsonschema`` is a development-only dependency.
"""

import hashlib
import json
from pathlib import Path

import jsonschema
import pytest

from stackvigia.analysis import (
    AnalysisResult,
    UnevaluatedCheck,
    UnevaluatedReason,
    analyze,
)
from stackvigia.discovery import (
    Diagnostic,
    DiagnosticCode,
    DiagnosticSeverity,
    DiscoveryResult,
    discover,
)
from stackvigia.parsing import ParseBatchResult, parse_files
from stackvigia.reporting import SeverityThreshold, build_report, render_sarif
from test_packaging import validate_sarif

# OASIS SARIF 2.1.0 errata01 schema, prepared by scripts/fetch_sarif_schema.py from
# https://docs.oasis-open.org/sarif/sarif/v2.1.0/errata01/os/schemas/sarif-schema-2.1.0.json
SCHEMA_SHA256 = "c3b4bb2d6093897483348925aaa73af03b3e3f4bd4ca38cef26dcb4212a2682e"


@pytest.fixture(scope="module")
def validator():
    raw = validate_sarif.read_schema()
    assert hashlib.sha256(raw).hexdigest() == SCHEMA_SHA256
    schema = json.loads(raw)
    validator_class = jsonschema.validators.validator_for(schema)
    assert validator_class is jsonschema.Draft4Validator
    validator_class.check_schema(schema)
    return validator_class(schema)


def _assert_valid(validator, rendered: str) -> None:
    errors = sorted(
        validator.iter_errors(json.loads(rendered)), key=lambda e: list(e.path)
    )
    assert not errors, [
        f"{'/'.join(map(str, error.path))}: {error.message}" for error in errors
    ]


def _scan(path: Path) -> str:
    discovery = discover(path)
    parsed = parse_files(discovery.files)
    return render_sarif(
        build_report(
            discovery, parsed, analyze(parsed), threshold=SeverityThreshold.LOW
        )
    )


def test_findings_report_is_schema_valid(validator, tmp_path: Path) -> None:
    (tmp_path / "main #1.tf").write_text(
        'resource "aws_s3_bucket" "logs" { acl = "public-read" }\n',
        encoding="utf-8",
    )
    (tmp_path / "pod.yaml").write_text(
        "apiVersion: v1\nkind: Pod\nmetadata:\n  name: web\nspec:\n"
        "  containers:\n    - name: app\n      image: nginx:latest\n",
        encoding="utf-8",
    )

    rendered = _scan(tmp_path)

    assert json.loads(rendered)["runs"][0]["results"]
    _assert_valid(validator, rendered)


def test_partial_report_with_notifications_is_schema_valid(
    validator, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    (tmp_path / "main.tf").write_text(
        'resource "aws_s3_bucket" "logs" { acl = var.acl }\n', encoding="utf-8"
    )
    (tmp_path / "broken.yaml").write_text("a: 1\nbroken: [\n", encoding="utf-8")
    monkeypatch.chdir(tmp_path)

    rendered = _scan(Path("."))

    notifications = json.loads(rendered)["runs"][0]["invocations"][0][
        "toolExecutionNotifications"
    ]
    assert {n["descriptor"]["id"] for n in notifications} == {
        "INVALID_YAML",
        "STATIC_ANALYSIS_LIMIT",
    }
    _assert_valid(validator, rendered)


def test_fatal_report_is_schema_valid(validator) -> None:
    discovery = DiscoveryResult(
        root=Path("missing"),
        diagnostics=(
            Diagnostic(
                code=DiagnosticCode.PATH_NOT_FOUND,
                severity=DiagnosticSeverity.ERROR,
                path=Path("missing"),
                message="No such file or directory",
            ),
        ),
    )
    report = build_report(discovery, None, None, threshold=SeverityThreshold.LOW)

    _assert_valid(validator, render_sarif(report))


def test_outside_root_and_undecodable_paths_are_schema_valid(validator) -> None:
    from stackvigia.analysis import FindingSeverity
    from test_reporting import _finding

    undecodable = b"bad\xff.tf".decode("utf-8", "surrogateescape")
    checks = tuple(
        UnevaluatedCheck(
            rule_id="TF-002",
            resource=_finding(FindingSeverity.HIGH, path=path).resource,
            subject="acl",
            reason=UnevaluatedReason.UNRESOLVED_EXPRESSION,
        )
        for path in (undecodable, "/elsewhere/main.tf")
    )
    report = build_report(
        DiscoveryResult(root=Path(".")),
        ParseBatchResult(),
        AnalysisResult(
            findings=(_finding(FindingSeverity.CRITICAL, path="../x.tf"),),
            unevaluated=checks,
        ),
        threshold=SeverityThreshold.LOW,
        source_root=Path("/repo"),
    )

    _assert_valid(validator, render_sarif(report))


def test_validator_rejects_invalid_sarif(validator) -> None:
    report = build_report(
        DiscoveryResult(root=Path(".")),
        ParseBatchResult(),
        AnalysisResult(),
        threshold=SeverityThreshold.LOW,
    )
    log = json.loads(render_sarif(report))
    log["runs"][0]["tool"]["driver"]["rules"][0]["defaultConfiguration"]["level"] = (
        "fatal"
    )
    del log["version"]

    messages = [error.message for error in validator.iter_errors(log)]

    assert any("'version' is a required property" in m for m in messages)
    assert any("'fatal' is not one of" in m for m in messages)
