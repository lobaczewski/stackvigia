"""CLI tests for --format and --fail-on."""

import json
from pathlib import Path

import pytest
from typer.testing import CliRunner

from clitext import strip_ansi
from stackvigia.cli import app

runner = CliRunner()


def _fixture(root: Path) -> Path:
    (root / "main.tf").write_text(
        'resource "aws_s3_bucket" "logs" { acl = "public-read" }\n',
        encoding="utf-8",
    )
    (root / "pod.yaml").write_text(
        "apiVersion: v1\n"
        "kind: Pod\n"
        "metadata:\n"
        "  name: web\n"
        "spec:\n"
        "  containers:\n"
        "    - name: app\n"
        "      image: nginx:latest\n"
        "      resources:\n"
        "        limits: {cpu: 1, memory: 1Gi}\n",
        encoding="utf-8",
    )
    return root


def test_scan_help_documents_reporting_options() -> None:
    result = runner.invoke(app, ["scan", "--help"])
    output = strip_ansi(result.output)

    assert result.exit_code == 0
    assert "--format" in output
    assert "--fail-on" in output


@pytest.mark.parametrize(
    ("arguments"),
    [["--format", "xml"], ["--fail-on", "severe"]],
)
def test_invalid_reporting_options_are_usage_errors(
    tmp_path: Path, arguments: list[str]
) -> None:
    result = runner.invoke(app, ["scan", str(tmp_path), *arguments])

    assert result.exit_code == 2


def test_json_format_writes_only_the_report_to_stdout(tmp_path: Path) -> None:
    result = runner.invoke(app, ["scan", str(_fixture(tmp_path)), "--format", "json"])

    assert result.exit_code == 1
    data = json.loads(result.stdout)
    assert data["summary"]["findings"] == 2
    assert "Discovered" not in result.stdout
    assert result.stderr == ""


def test_sarif_format_is_valid_json(tmp_path: Path) -> None:
    result = runner.invoke(app, ["scan", str(_fixture(tmp_path)), "-f", "SARIF"])

    assert result.exit_code == 1
    log = json.loads(result.stdout)
    assert log["version"] == "2.1.0"
    assert len(log["runs"][0]["results"]) == 2


@pytest.mark.parametrize(
    ("threshold", "expected_exit", "below"),
    [
        ("low", 1, 0),
        ("medium", 1, 0),
        ("high", 1, 1),
        ("critical", 0, 2),
        ("none", 0, 2),
    ],
)
def test_fail_on_threshold_controls_finding_exit(
    tmp_path: Path, threshold: str, expected_exit: int, below: int
) -> None:
    result = runner.invoke(
        app, ["scan", str(_fixture(tmp_path)), "--fail-on", threshold]
    )

    assert result.exit_code == expected_exit
    assert "[TF-002]" in result.stderr
    assert "[K8S-004]" in result.stderr
    if below:
        assert (
            f"info[SEVERITY_THRESHOLD] {below} confirmed finding(s) below the "
            f"--fail-on {threshold} threshold"
        ) in result.stderr
    else:
        assert "SEVERITY_THRESHOLD" not in result.stderr


def test_default_text_output_unchanged_without_threshold_note(tmp_path: Path) -> None:
    result = runner.invoke(app, ["scan", str(_fixture(tmp_path))])

    assert result.exit_code == 1
    assert "Discovered 2 supported file(s)." in result.stdout
    assert "SEVERITY_THRESHOLD" not in result.stderr


def test_partial_scan_exit_not_lowered_by_threshold(tmp_path: Path) -> None:
    _fixture(tmp_path)
    (tmp_path / "broken.yaml").write_text("broken: [\n", encoding="utf-8")

    result = runner.invoke(
        app, ["scan", str(tmp_path), "--fail-on", "none", "--format", "json"]
    )

    assert result.exit_code == 4
    assert json.loads(result.stdout)["scan"]["status"] == "partial"


@pytest.mark.parametrize("output_format", ["json", "sarif"])
def test_fatal_error_still_emits_machine_report(
    tmp_path: Path, output_format: str
) -> None:
    result = runner.invoke(
        app, ["scan", str(tmp_path / "missing"), "--format", output_format]
    )

    assert result.exit_code == 3
    assert result.stderr == ""
    rendered = json.loads(result.stdout)
    if output_format == "json":
        assert rendered["scan"]["exit_code"] == 3
        assert rendered["diagnostics"][0]["code"] == "PATH_NOT_FOUND"
    else:
        assert rendered["runs"][0]["invocations"][0]["executionSuccessful"] is False


def test_text_format_fatal_error_writes_nothing_to_stdout(tmp_path: Path) -> None:
    result = runner.invoke(app, ["scan", str(tmp_path / "missing")])

    assert result.exit_code == 3
    assert result.stdout == ""


@pytest.mark.parametrize("output_format", ["json", "sarif"])
def test_machine_formats_write_nothing_to_stderr_on_partial_scans(
    tmp_path: Path, output_format: str
) -> None:
    _fixture(tmp_path)
    (tmp_path / "vars.tf").write_text(
        'resource "aws_s3_bucket" "x" { acl = var.acl }\n', encoding="utf-8"
    )
    (tmp_path / "broken.yaml").write_text("broken: [\n", encoding="utf-8")

    result = runner.invoke(
        app,
        ["scan", str(tmp_path), "--format", output_format, "--fail-on", "critical"],
    )

    assert result.exit_code == 4
    assert result.stderr == ""
    json.loads(result.stdout)


def test_text_format_still_reports_to_stderr(tmp_path: Path) -> None:
    _fixture(tmp_path)
    (tmp_path / "broken.yaml").write_text("broken: [\n", encoding="utf-8")

    result = runner.invoke(app, ["scan", str(tmp_path)])

    assert result.exit_code == 4
    assert "[INVALID_YAML]" in result.stderr
    assert "[TF-002]" in result.stderr
    assert "info[ANALYSIS_SUMMARY]" in result.stderr


def test_all_cli_outputs_omit_sensitive_values(tmp_path: Path) -> None:
    from test_reporting import SENSITIVE_MARKERS, _write_sensitive_fixture

    _write_sensitive_fixture(tmp_path)
    for output_format in ("text", "json", "sarif"):
        result = runner.invoke(app, ["scan", str(tmp_path), "--format", output_format])
        assert result.exit_code == 4
        for marker in SENSITIVE_MARKERS:
            assert marker not in result.stdout
            assert marker not in result.stderr
