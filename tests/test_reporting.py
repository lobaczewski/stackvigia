"""Tests for severity thresholds and JSON/SARIF report rendering."""

import json
import re
from pathlib import Path

import pytest

from infrapilot.analysis import (
    AnalysisResult,
    Finding,
    FindingSeverity,
    Platform,
    ResourceIdentity,
    SourceLocation,
    UnevaluatedCheck,
    UnevaluatedReason,
    analyze,
)
from infrapilot.analysis.rules import DEFAULT_RULE_REGISTRY
from infrapilot.discovery import (
    Diagnostic,
    DiagnosticCode,
    DiagnosticSeverity,
    DiscoveryResult,
    discover,
)
from infrapilot.parsing import ParseBatchResult, parse_files
from infrapilot.reporting import (
    JSON_SCHEMA_VERSION,
    ScanStatus,
    SeverityThreshold,
    build_report,
    findings_at_or_above,
    render_json,
    render_sarif,
    scan_exit_code,
)
from infrapilot.reporting.model import ReportPath, report_path
from infrapilot.reporting.sarif import FINGERPRINT_KEY


def _finding(
    severity: FindingSeverity,
    *,
    rule_id: str = "TF-002",
    path: str = "main.tf",
    subject: str = "acl",
) -> Finding:
    return Finding(
        rule_id=rule_id,
        severity=severity,
        resource=ResourceIdentity(
            platform=Platform.TERRAFORM,
            source=SourceLocation(Path(path)),
            resource_type="aws_s3_bucket",
            address="aws_s3_bucket.logs",
        ),
        subject=subject,
        message="Static message.",
        remediation="Static remediation.",
    )


def _scan(path: Path, threshold: SeverityThreshold = SeverityThreshold.LOW):
    discovery = discover(path)
    parsed = parse_files(discovery.files)
    return build_report(discovery, parsed, analyze(parsed), threshold=threshold)


def _write_findings_fixture(root: Path) -> None:
    (root / "main.tf").write_text(
        'resource "aws_s3_bucket" "logs" { acl = "public-read" }\n',
        encoding="utf-8",
    )
    (root / "pod.yaml").write_text(
        "apiVersion: v1\n"
        "kind: Pod\n"
        "metadata:\n"
        "  name: web\n"
        "  namespace: testing\n"
        "spec:\n"
        "  containers:\n"
        "    - name: app\n"
        "      image: registry.invalid/synthetic-sensitive-image:latest\n"
        "      resources:\n"
        "        limits: {cpu: 1, memory: 1Gi}\n",
        encoding="utf-8",
    )


# --- thresholds -------------------------------------------------------------


@pytest.mark.parametrize(
    ("threshold", "expected"),
    [
        (SeverityThreshold.LOW, ["low", "medium", "high", "critical"]),
        (SeverityThreshold.MEDIUM, ["medium", "high", "critical"]),
        (SeverityThreshold.HIGH, ["high", "critical"]),
        (SeverityThreshold.CRITICAL, ["critical"]),
        (SeverityThreshold.NONE, []),
    ],
)
def test_findings_at_or_above_threshold(
    threshold: SeverityThreshold, expected: list[str]
) -> None:
    findings = [_finding(severity) for severity in FindingSeverity]

    selected = findings_at_or_above(findings, threshold)

    assert [finding.severity.value for finding in selected] == expected


@pytest.mark.parametrize(
    ("fatal", "partial", "severity", "threshold", "expected"),
    [
        (True, True, FindingSeverity.HIGH, SeverityThreshold.LOW, 3),
        (False, True, FindingSeverity.HIGH, SeverityThreshold.LOW, 4),
        (False, True, None, SeverityThreshold.NONE, 4),
        (False, False, FindingSeverity.HIGH, SeverityThreshold.HIGH, 1),
        (False, False, FindingSeverity.MEDIUM, SeverityThreshold.HIGH, 0),
        (False, False, FindingSeverity.CRITICAL, SeverityThreshold.NONE, 0),
        (False, False, None, SeverityThreshold.LOW, 0),
    ],
)
def test_scan_exit_code_precedence(
    fatal: bool,
    partial: bool,
    severity: FindingSeverity | None,
    threshold: SeverityThreshold,
    expected: int,
) -> None:
    findings = [] if severity is None else [_finding(severity)]

    assert (
        scan_exit_code(
            fatal=fatal, partial=partial, findings=findings, threshold=threshold
        )
        == expected
    )


# --- JSON -------------------------------------------------------------------


def test_json_report_structure_and_counts(tmp_path: Path) -> None:
    _write_findings_fixture(tmp_path)

    data = json.loads(render_json(_scan(tmp_path)))

    assert data["schema_version"] == JSON_SCHEMA_VERSION
    assert data["tool"]["name"] == "infrapilot"
    assert data["scan"] == {
        "root": tmp_path.as_posix(),
        "status": "complete",
        "exit_code": 1,
        "fail_on": "low",
        "threshold_exceeded": True,
    }
    summary = data["summary"]
    assert summary["discovered_files"] == 2
    assert summary["parsed_files"] == 2
    assert summary["normalized_resources"] == 2
    assert summary["findings"] == 2
    assert summary["findings_by_severity"] == {
        "low": 0,
        "medium": 1,
        "high": 1,
        "critical": 0,
    }
    assert summary["failing_findings"] == 2
    assert [finding["rule_id"] for finding in data["findings"]] == [
        "TF-002",
        "K8S-004",
    ]
    pod_finding = data["findings"][1]
    assert pod_finding["title"] == "Container images explicitly using the latest tag"
    assert pod_finding["subject"] == "spec.containers[0]"
    assert pod_finding["resource"]["reference"] == "v1 Pod testing/web"
    assert pod_finding["resource"]["document"] == 1
    assert [rule["id"] for rule in data["rules"]] == [
        rule.metadata.id for rule in DEFAULT_RULE_REGISTRY.rules
    ]


def test_json_threshold_reflected_in_report(tmp_path: Path) -> None:
    _write_findings_fixture(tmp_path)

    data = json.loads(render_json(_scan(tmp_path, SeverityThreshold.CRITICAL)))

    assert data["scan"]["exit_code"] == 0
    assert data["scan"]["threshold_exceeded"] is False
    assert data["summary"]["failing_findings"] == 0
    assert data["summary"]["findings"] == 2


def test_json_report_is_deterministic_and_ascii(tmp_path: Path) -> None:
    _write_findings_fixture(tmp_path)

    first = render_json(_scan(tmp_path))
    second = render_json(_scan(tmp_path))

    assert first == second
    assert first.isascii()
    assert first.endswith("}\n")


def test_reports_omit_raw_configuration_values(tmp_path: Path) -> None:
    _write_findings_fixture(tmp_path)
    report = _scan(tmp_path)

    for rendered in (render_json(report), render_sarif(report)):
        assert "synthetic-sensitive-image" not in rendered
        assert "public-read" not in rendered
        assert "1Gi" not in rendered


def test_json_unevaluated_checks_and_partial_status(tmp_path: Path) -> None:
    (tmp_path / "main.tf").write_text(
        'resource "aws_s3_bucket" "logs" { acl = var.acl }\n', encoding="utf-8"
    )
    (tmp_path / "broken.yaml").write_text("broken: [\n", encoding="utf-8")

    data = json.loads(render_json(_scan(tmp_path)))

    assert data["scan"]["status"] == "partial"
    assert data["scan"]["exit_code"] == 4
    assert data["unevaluated_checks"] == [
        {
            "rule_id": "TF-002",
            "reason": "unresolved-expression",
            "subject": "acl",
            "resource": data["unevaluated_checks"][0]["resource"],
        }
    ]
    assert "var.acl" not in json.dumps(data)
    assert [(d["stage"], d["code"]) for d in data["diagnostics"]] == [
        ("parsing", "INVALID_YAML")
    ]


def test_json_fatal_report_without_parsing() -> None:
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
    data = json.loads(render_json(report))

    assert report.status is ScanStatus.FAILED
    assert data["scan"]["exit_code"] == 3
    assert data["findings"] == []
    assert data["diagnostics"][0]["code"] == "PATH_NOT_FOUND"


def test_json_escapes_control_characters_in_paths(tmp_path: Path) -> None:
    path = tmp_path / "finding\n\x1b.tf"
    path.write_text(
        'resource "aws_s3_bucket" "logs" { acl = "public-read" }', encoding="utf-8"
    )

    rendered = render_json(_scan(path))

    assert "\x1b" not in rendered
    assert "\\u001b" in rendered
    assert json.loads(rendered)["findings"][0]["resource"]["path"] == (path.as_posix())


# --- SARIF ------------------------------------------------------------------


def test_sarif_log_structure(tmp_path: Path) -> None:
    _write_findings_fixture(tmp_path)

    log = json.loads(render_sarif(_scan(tmp_path)))

    assert log["version"] == "2.1.0"
    assert log["$schema"] == (
        "https://docs.oasis-open.org/sarif/sarif/v2.1.0/errata01/os/schemas/"
        "sarif-schema-2.1.0.json"
    )
    (run,) = log["runs"]
    driver = run["tool"]["driver"]
    assert driver["name"] == "InfraPilot"
    rule_ids = [rule["id"] for rule in driver["rules"]]
    assert rule_ids == sorted(rule_ids)
    tf002 = driver["rules"][rule_ids.index("TF-002")]
    assert tf002["name"] == "ExplicitlyPublicAWSS3ACLConfiguration"
    assert tf002["defaultConfiguration"] == {"level": "error"}
    assert tf002["properties"] == {"severity": "high", "tags": ["security"]}
    for rule in driver["rules"]:
        assert "security-severity" not in rule["properties"]
    assert run["invocations"] == [
        {"executionSuccessful": True, "exitCode": 1, "toolExecutionNotifications": []}
    ]

    results = run["results"]
    assert [(r["ruleId"], r["level"]) for r in results] == [
        ("TF-002", "error"),
        ("K8S-004", "warning"),
    ]
    for result in results:
        assert driver["rules"][result["ruleIndex"]]["id"] == result["ruleId"]
        assert len(result["partialFingerprints"][FINGERPRINT_KEY]) == 64
    location = results[1]["locations"][0]
    assert location["physicalLocation"]["artifactLocation"]["uri"].startswith(
        "file:///"
    )
    assert location["logicalLocations"] == [
        {"fullyQualifiedName": "v1 Pod testing/web", "kind": "resource"}
    ]
    assert results[1]["properties"]["document"] == 1


def test_sarif_relative_paths_use_source_root(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    nested = tmp_path / "infra dir"
    nested.mkdir()
    (nested / "main #1.tf").write_text(
        'resource "aws_s3_bucket" "logs" { acl = "public-read" }', encoding="utf-8"
    )
    monkeypatch.chdir(tmp_path)

    log = json.loads(render_sarif(_scan(Path("infra dir"))))

    artifact = log["runs"][0]["results"][0]["locations"][0]["physicalLocation"][
        "artifactLocation"
    ]
    assert artifact == {"uri": "infra%20dir/main%20%231.tf", "uriBaseId": "%SRCROOT%"}


def test_sarif_fingerprints_are_stable_and_distinct() -> None:
    from infrapilot.reporting.sarif import _fingerprint

    root = Path("/repo")

    def fingerprint(**kwargs: str) -> str:
        return _fingerprint(_finding(FindingSeverity.HIGH, **kwargs), root)

    first = fingerprint()
    assert first == fingerprint()
    assert first == fingerprint(path="/repo/main.tf")
    assert first == fingerprint(path="sub/../main.tf")
    assert first != fingerprint(subject="other")
    assert first != fingerprint(path="other.tf")
    assert first != fingerprint(rule_id="TF-001")


def test_sarif_notifications_for_diagnostics_and_unevaluated(tmp_path: Path) -> None:
    (tmp_path / "main.tf").write_text(
        'resource "aws_s3_bucket" "logs" { acl = var.acl }\n', encoding="utf-8"
    )
    (tmp_path / "broken.yaml").write_text("broken: [\n", encoding="utf-8")

    log = json.loads(render_sarif(_scan(tmp_path)))

    (invocation,) = log["runs"][0]["invocations"]
    assert invocation["executionSuccessful"] is True
    assert invocation["exitCode"] == 4
    assert log["runs"][0]["properties"]["scanStatus"] == "partial"
    notifications = invocation["toolExecutionNotifications"]
    assert [(n["level"], n["descriptor"]["id"]) for n in notifications] == [
        ("warning", "INVALID_YAML"),
        ("note", "STATIC_ANALYSIS_LIMIT"),
    ]
    assert notifications[1]["associatedRule"]["id"] == "TF-002"
    assert log["runs"][0]["results"] == []
    assert "var.acl" not in json.dumps(log)


def test_sarif_fatal_scan_is_unsuccessful() -> None:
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

    (invocation,) = json.loads(render_sarif(report))["runs"][0]["invocations"]

    assert invocation["executionSuccessful"] is False
    assert invocation["exitCode"] == 3
    assert invocation["toolExecutionNotifications"][0]["level"] == "error"


def test_sarif_encodes_undecodable_path_bytes() -> None:
    path = Path(b"bad\xff.tf".decode("utf-8", "surrogateescape"))
    report = build_report(
        DiscoveryResult(root=Path(".")),
        ParseBatchResult(),
        AnalysisResult(
            unevaluated=(
                UnevaluatedCheck(
                    rule_id="TF-002",
                    resource=_finding(
                        FindingSeverity.HIGH, path=path.as_posix()
                    ).resource,
                    subject="acl",
                    reason=UnevaluatedReason.UNRESOLVED_EXPRESSION,
                ),
            )
        ),
        threshold=SeverityThreshold.LOW,
    )

    log = json.loads(render_sarif(report))

    notification = log["runs"][0]["invocations"][0]["toolExecutionNotifications"][0]
    assert (
        notification["locations"][0]["physicalLocation"]["artifactLocation"]["uri"]
        == "bad%FF.tf"
    )


# --- review regressions: schema keys, paths, URIs, sensitive values ---------


def _all_keys(value: object) -> list[str]:
    if isinstance(value, dict):
        keys = list(value)
        for child in value.values():
            keys.extend(_all_keys(child))
        return keys
    if isinstance(value, list):
        return [key for child in value for key in _all_keys(child)]
    return []


def test_json_report_uses_snake_case_keys(tmp_path: Path) -> None:
    _write_findings_fixture(tmp_path)
    (tmp_path / "vars.tf").write_text(
        'resource "aws_s3_bucket" "x" { acl = var.acl }\n', encoding="utf-8"
    )
    (tmp_path / "broken.yaml").write_text("broken: [\n", encoding="utf-8")

    data = json.loads(render_json(_scan(tmp_path)))

    assert JSON_SCHEMA_VERSION == "1.0.0"
    assert data["schema_version"] == "1.0.0"
    assert data["unevaluated_checks"] and data["diagnostics"] and data["findings"]
    keys = _all_keys(data)
    assert keys
    assert all(re.fullmatch(r"[a-z][a-z0-9_]*", key) for key in keys), sorted(
        {key for key in keys if not re.fullmatch(r"[a-z][a-z0-9_]*", key)}
    )


@pytest.mark.parametrize(
    ("path", "expected"),
    [
        ("main.tf", ReportPath("main.tf", True)),
        ("./infra/../main.tf", ReportPath("main.tf", True)),
        ("/repo/infra/main.tf", ReportPath("infra/main.tf", True)),
        ("/repo", ReportPath(".", True)),
        ("../outside/main.tf", ReportPath("/outside/main.tf", False)),
        ("/repo-sibling/main.tf", ReportPath("/repo-sibling/main.tf", False)),
        ("/elsewhere/main.tf", ReportPath("/elsewhere/main.tf", False)),
    ],
)
def test_report_path_is_relative_only_inside_source_root(
    path: str, expected: ReportPath
) -> None:
    assert report_path(Path(path), Path("/repo")) == expected


def test_reports_use_repository_relative_paths_for_absolute_input(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    (tmp_path / "infra").mkdir()
    _write_findings_fixture(tmp_path / "infra")
    monkeypatch.chdir(tmp_path)

    report = _scan(tmp_path / "infra")
    data = json.loads(render_json(report))
    log = json.loads(render_sarif(report))

    assert data["scan"]["root"] == "infra"
    assert [file["path"] for file in data["files"]] == [
        "infra/main.tf",
        "infra/pod.yaml",
    ]
    assert data["findings"][0]["resource"]["path"] == "infra/main.tf"
    for result in log["runs"][0]["results"]:
        artifact = result["locations"][0]["physicalLocation"]["artifactLocation"]
        assert artifact["uriBaseId"] == "%SRCROOT%"
        assert artifact["uri"].startswith("infra/")
    rendered = render_json(report) + render_sarif(report)
    assert tmp_path.as_posix() not in rendered


def test_sarif_paths_outside_source_root_never_use_srcroot(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    outside = tmp_path / "outside"
    inside = tmp_path / "repo"
    outside.mkdir()
    inside.mkdir()
    _write_findings_fixture(outside)
    monkeypatch.chdir(inside)

    log = json.loads(render_sarif(_scan(Path("../outside"))))

    for result in log["runs"][0]["results"]:
        artifact = result["locations"][0]["physicalLocation"]["artifactLocation"]
        assert "uriBaseId" not in artifact
        assert artifact["uri"].startswith("file:///")
        assert ".." not in artifact["uri"]


@pytest.mark.parametrize(
    ("name", "expected"),
    [
        ("a:b.tf", "a%3Ab.tf"),
        ("query?.tf", "query%3F.tf"),
        ("100%.tf", "100%25.tf"),
        ("caf\u00e9.tf", "caf%C3%A9.tf"),
        ("x;y&z=1.tf", "x%3By%26z%3D1.tf"),
    ],
)
def test_sarif_uri_percent_encodes_reserved_characters(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, name: str, expected: str
) -> None:
    (tmp_path / name).write_text(
        'resource "aws_s3_bucket" "logs" { acl = "public-read" }', encoding="utf-8"
    )
    monkeypatch.chdir(tmp_path)

    log = json.loads(render_sarif(_scan(Path("."))))

    artifact = log["runs"][0]["results"][0]["locations"][0]["physicalLocation"][
        "artifactLocation"
    ]
    assert artifact == {"uri": expected, "uriBaseId": "%SRCROOT%"}


SENSITIVE_MARKERS = (
    "SyntheticPassw0rd-Value",
    "synthetic-token-abc123",
    "synthetic-secret-key-name",
    "synthetic-broken-secret",
)


def _write_sensitive_fixture(root: Path) -> None:
    (root / "main.tf").write_text(
        'resource "aws_s3_bucket" "logs" { acl = "public-read" }\n'
        'resource "aws_db_instance" "db" { password = "SyntheticPassw0rd-Value" }\n',
        encoding="utf-8",
    )
    (root / "pod.yaml").write_text(
        "apiVersion: v1\n"
        "kind: Pod\n"
        "metadata:\n"
        "  name: web\n"
        "  annotations:\n"
        "    synthetic-secret-key-name: synthetic-token-abc123\n"
        "spec:\n"
        "  containers:\n"
        "    - name: app\n"
        "      image: nginx:latest\n"
        "      env:\n"
        "        - {name: TOKEN, value: synthetic-token-abc123}\n",
        encoding="utf-8",
    )
    (root / "broken.yaml").write_text(
        "token: synthetic-broken-secret\nbroken: [\n", encoding="utf-8"
    )


def test_machine_reports_omit_sensitive_values(tmp_path: Path) -> None:
    _write_sensitive_fixture(tmp_path)
    report = _scan(tmp_path)

    assert report.findings
    for rendered in (render_json(report), render_sarif(report)):
        for marker in SENSITIVE_MARKERS:
            assert marker not in rendered
