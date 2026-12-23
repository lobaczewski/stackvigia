"""Tests for the InfraPilot command-line interface."""

import errno
import os
from pathlib import Path

import pytest
from typer.testing import CliRunner

from clitext import strip_ansi
from infrapilot.cli import app

runner = CliRunner()


def _touch(path: Path) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.touch()
    return path


def _analysis_summary(resources: int, findings: int, unevaluated: int) -> str:
    return (
        f"info[ANALYSIS_SUMMARY] {resources} normalized resource(s); "
        f"{findings} confirmed finding(s); {unevaluated} unevaluated check(s).\n"
    )


def test_root_help_lists_scan_command() -> None:
    result = runner.invoke(app, ["--help"])

    assert result.exit_code == 0
    assert "scan" in result.output


def test_scan_help() -> None:
    result = runner.invoke(app, ["scan", "--help"])
    output = strip_ansi(result.output)

    assert result.exit_code == 0
    assert "Usage:" in output
    assert "PATH" in output
    assert "--help" in output
    assert "not implemented yet" not in output


@pytest.mark.parametrize("arguments", [["scan"], ["scan", "--unknown"]])
def test_scan_usage_errors_exit_two(arguments: list[str]) -> None:
    result = runner.invoke(app, arguments)

    assert result.exit_code == 2


def test_scan_explicit_file(tmp_path: Path) -> None:
    path = _touch(tmp_path / "main.tf")

    result = runner.invoke(app, ["scan", str(path)])

    assert result.exit_code == 0
    assert result.stdout == (
        f"terraform\t{path.as_posix()}\n"
        "Discovered 1 supported file(s).\n"
        "Parsed 1/1 file(s); recognized 0 Kubernetes resource candidate(s); "
        "0 unrelated YAML file(s).\n"
    )
    assert result.stderr == _analysis_summary(0, 0, 0)


def test_scan_directory_output_is_sorted(tmp_path: Path) -> None:
    terraform = _touch(tmp_path / "a.tf")
    yaml = _touch(tmp_path / "nested" / "z.yml")
    _touch(tmp_path / "ignored.tfvars")
    _touch(tmp_path / "ignored.tf.json")
    _touch(tmp_path / "README.md")

    result = runner.invoke(app, ["scan", str(tmp_path)])

    assert result.exit_code == 0
    assert result.stdout == (
        f"terraform\t{terraform.as_posix()}\n"
        f"yaml-candidate\t{yaml.as_posix()}\n"
        "Discovered 2 supported file(s).\n"
        "Parsed 2/2 file(s); recognized 0 Kubernetes resource candidate(s); "
        "1 unrelated YAML file(s).\n"
    )


def test_scan_empty_directory_succeeds(tmp_path: Path) -> None:
    result = runner.invoke(app, ["scan", str(tmp_path)])

    assert result.exit_code == 0
    assert result.stdout == "Discovered 0 supported file(s).\n"
    assert result.stderr == _analysis_summary(0, 0, 0)


def test_scan_explicit_unsupported_file_is_fatal(tmp_path: Path) -> None:
    path = _touch(tmp_path / "main.tf.json")

    result = runner.invoke(app, ["scan", str(path)])

    assert result.exit_code == 3
    assert result.stdout == ""
    assert "error[UNSUPPORTED_FILE_TYPE]" in result.stderr
    assert path.as_posix() in result.stderr


def test_scan_missing_path_is_fatal(tmp_path: Path) -> None:
    path = tmp_path / "missing"

    result = runner.invoke(app, ["scan", str(path)])

    assert result.exit_code == 3
    assert result.stdout == ""
    assert "error[PATH_NOT_FOUND]" in result.stderr
    assert "ANALYSIS_SUMMARY" not in result.stderr


def test_scan_explicit_symlink_is_fatal(tmp_path: Path) -> None:
    target = _touch(tmp_path / "main.tf")
    link = tmp_path / "linked.tf"
    link.symlink_to(target)

    result = runner.invoke(app, ["scan", str(link)])

    assert result.exit_code == 3
    assert result.stdout == ""
    assert "error[SYMLINK_NOT_FOLLOWED]" in result.stderr


def test_scan_intermediate_symlink_is_fatal(tmp_path: Path) -> None:
    target = tmp_path / "actual"
    _touch(target / "main.tf")
    link = tmp_path / "linked"
    link.symlink_to(target, target_is_directory=True)

    result = runner.invoke(app, ["scan", str(link / "main.tf")])

    assert result.exit_code == 3
    assert result.stdout == ""
    assert "error[SYMLINK_NOT_FOLLOWED]" in result.stderr
    assert link.as_posix() in result.stderr


def test_scan_partial_discovery_exits_four(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    path = _touch(tmp_path / "main.tf")
    blocked = tmp_path / "blocked"
    _touch(blocked / "hidden.yaml")
    original_scandir = os.scandir

    def deny_blocked(path: Path) -> object:
        if Path(path) == blocked:
            raise PermissionError(errno.EACCES, os.strerror(errno.EACCES))
        return original_scandir(path)

    monkeypatch.setattr(os, "scandir", deny_blocked)

    result = runner.invoke(app, ["scan", str(tmp_path)])

    assert result.exit_code == 4
    assert result.stdout == (
        f"terraform\t{path.as_posix()}\n"
        "Discovered 1 supported file(s); discovery incomplete.\n"
        "Parsed 1/1 file(s); recognized 0 Kubernetes resource candidate(s); "
        "0 unrelated YAML file(s).\n"
    )
    assert "warning[PERMISSION_DENIED]" in result.stderr
    assert blocked.as_posix() in result.stderr


def test_scan_escapes_filename_control_characters(tmp_path: Path) -> None:
    escape = _touch(tmp_path / "escape\x1b[31m.yml")
    newline = _touch(tmp_path / "line\nbreak.yaml")
    tab = _touch(tmp_path / "tab\tname.tf")

    result = runner.invoke(app, ["scan", str(tmp_path)])

    assert result.exit_code == 0
    assert result.stdout == (
        f"yaml-candidate\t{tmp_path.as_posix()}/escape\\x1b[31m.yml\n"
        f"yaml-candidate\t{tmp_path.as_posix()}/line\\nbreak.yaml\n"
        f"terraform\t{tmp_path.as_posix()}/tab\\tname.tf\n"
        "Discovered 3 supported file(s).\n"
        "Parsed 3/3 file(s); recognized 0 Kubernetes resource candidate(s); "
        "2 unrelated YAML file(s).\n"
    )
    assert escape.name not in result.stdout
    assert newline.name not in result.stdout
    assert tab.name not in result.stdout
    assert "\x1b" not in result.stdout


def test_scan_escapes_diagnostic_paths(tmp_path: Path) -> None:
    path = tmp_path / "missing\n\t\x1b.tf"

    result = runner.invoke(app, ["scan", str(path)])

    assert result.exit_code == 3
    assert "missing\\n\\t\\x1b.tf" in result.stderr
    assert "\x1b" not in result.stderr


def test_scan_parses_kubernetes_and_unrelated_yaml_without_printing_values(
    tmp_path: Path,
) -> None:
    manifest = tmp_path / "manifest.yaml"
    manifest.write_text(
        "apiVersion: apps/v1\n"
        "kind: Deployment\n"
        "metadata:\n"
        "  name: synthetic-web\n"
        "spec:\n"
        "  template:\n"
        "    spec:\n"
        "      containers:\n"
        "        - name: web\n"
        "          image: nginx:stable\n"
        "          resources:\n"
        "            limits:\n"
        "              cpu: 500m\n"
        "              memory: 512Mi\n"
        "          readinessProbe:\n"
        "            httpGet:\n"
        "              path: /ready\n"
        "              port: 8080\n"
        "data:\n"
        "  password: synthetic-cli-sensitive-value\n"
        "---\n"
        "apiVersion: v1\n"
        "kind: ConfigMap\n",
        encoding="utf-8",
    )
    unrelated = tmp_path / "settings.yaml"
    unrelated.write_text("name: synthetic-application\n", encoding="utf-8")

    result = runner.invoke(app, ["scan", str(tmp_path)])

    assert result.exit_code == 0
    assert result.stderr == _analysis_summary(2, 0, 0)
    assert f"yaml-candidate\t{manifest.as_posix()}\n" in result.stdout
    assert f"yaml-candidate\t{unrelated.as_posix()}\n" in result.stdout
    assert (
        "Parsed 2/2 file(s); recognized 2 Kubernetes resource candidate(s); "
        "1 unrelated YAML file(s).\n"
    ) in result.stdout
    assert "synthetic-cli-sensitive-value" not in result.stdout
    assert "password" not in result.stdout


@pytest.mark.parametrize(
    ("filename", "content", "code"),
    [
        (
            "broken.yaml",
            "password: synthetic-yaml-cli-sensitive-value\nbroken: [value\n",
            "INVALID_YAML",
        ),
        (
            "broken.tf",
            'password = "synthetic-tf-cli-sensitive-value"\nbroken = [var.value\n',
            "INVALID_TERRAFORM",
        ),
    ],
)
def test_scan_malformed_file_is_partial_and_never_exposes_source(
    tmp_path: Path, filename: str, content: str, code: str
) -> None:
    path = tmp_path / filename
    path.write_text(content, encoding="utf-8")

    result = runner.invoke(app, ["scan", str(path)])

    assert result.exit_code == 4
    assert f"warning[{code}]" in result.stderr
    assert "Parsed 0/1 file(s)" in result.stdout
    assert "sensitive-value" not in result.stdout
    assert "sensitive-value" not in result.stderr
    assert "password" not in result.stdout
    assert "password" not in result.stderr
    assert "Unexpected" not in result.stderr


@pytest.mark.parametrize(
    ("content", "code"),
    [
        ("value: &anchor [1]\nother: *anchor\n", "YAML_ALIAS_NOT_SUPPORTED"),
        ("value:\n  <<:\n    nested: true\n", "YAML_MERGE_KEY_NOT_SUPPORTED"),
        ("value: 1\nvalue: 2\n", "DUPLICATE_YAML_KEY"),
    ],
)
def test_scan_yaml_feature_and_duplicate_diagnostics(
    tmp_path: Path, content: str, code: str
) -> None:
    path = tmp_path / "invalid.yaml"
    path.write_text(content, encoding="utf-8")

    result = runner.invoke(app, ["scan", str(path)])

    assert result.exit_code == 4
    assert f"warning[{code}]" in result.stderr
    assert "Parsed 0/1 file(s)" in result.stdout


def test_scan_single_kubernetes_discriminator_is_not_a_warning(tmp_path: Path) -> None:
    path = tmp_path / "incomplete.yaml"
    path.write_text("kind: Deployment\nmetadata: []\n", encoding="utf-8")

    result = runner.invoke(app, ["scan", str(path)])

    assert result.exit_code == 0
    assert result.stderr == _analysis_summary(0, 0, 0)
    assert "INVALID_KUBERNETES_RESOURCE" not in result.stderr
    assert "1 unrelated YAML file(s)" in result.stdout


def test_scan_invalid_candidate_with_both_discriminators_is_partial(
    tmp_path: Path,
) -> None:
    path = tmp_path / "invalid-candidate.yaml"
    path.write_text("apiVersion: v1\nkind: ConfigMap\nmetadata: []\n", encoding="utf-8")

    result = runner.invoke(app, ["scan", str(path)])

    assert result.exit_code == 4
    assert "warning[INVALID_KUBERNETES_RESOURCE]" in result.stderr
    assert "(document 1)" in result.stderr
    assert "Parsed 1/1 file(s)" in result.stdout
    assert "0 unrelated YAML file(s)" in result.stdout


def test_scan_continues_when_every_discovered_file_fails(tmp_path: Path) -> None:
    for name in ("a.yaml", "b.yaml"):
        (tmp_path / name).write_text("broken: [yaml\n", encoding="utf-8")

    result = runner.invoke(app, ["scan", str(tmp_path)])

    assert result.exit_code == 4
    assert result.stderr.count("warning[INVALID_YAML]") == 2
    assert "Discovered 2 supported file(s)." in result.stdout
    assert "Parsed 0/2 file(s)" in result.stdout


def test_scan_escapes_parse_diagnostic_paths(tmp_path: Path) -> None:
    path = tmp_path / "broken\n\x1b.yaml"
    path.write_text("broken: [yaml\n", encoding="utf-8")

    result = runner.invoke(app, ["scan", str(path)])

    assert result.exit_code == 4
    assert "broken\\n\\x1b.yaml" in result.stderr
    assert "\x1b" not in result.stderr
    assert "broken\n" not in result.stderr


def test_scan_prohibited_yaml_character_processes_valid_sibling_without_traceback(
    tmp_path: Path,
) -> None:
    malformed = tmp_path / "a-malformed.yaml"
    malformed.write_bytes(b"password: synthetic-nul-sensitive-value\ninvalid: \x00\n")
    valid = tmp_path / "b-valid.yaml"
    valid.write_text("name: synthetic-valid-sibling\n", encoding="utf-8")

    result = runner.invoke(app, ["scan", str(tmp_path)])

    assert result.exit_code == 4
    assert result.stderr.count("warning[INVALID_YAML]") == 1
    assert "Parsed 1/2 file(s)" in result.stdout
    assert "1 unrelated YAML file(s)" in result.stdout
    assert f"yaml-candidate\t{valid.as_posix()}" in result.stdout
    assert "Traceback" not in result.stdout
    assert "Traceback" not in result.stderr
    assert "synthetic-nul-sensitive-value" not in result.stdout
    assert "synthetic-nul-sensitive-value" not in result.stderr
    assert "password" not in result.stdout
    assert "password" not in result.stderr
    assert "unacceptable character" not in result.stderr


def test_scan_findings_exit_one_in_deterministic_order(tmp_path: Path) -> None:
    path = tmp_path / "deployment.yaml"
    sensitive_image = "registry.invalid/synthetic-sensitive-image:latest"
    path.write_text(
        "apiVersion: apps/v1\n"
        "kind: Deployment\n"
        "metadata:\n"
        "  name: synthetic-web\n"
        "  namespace: testing\n"
        "spec:\n"
        "  template:\n"
        "    spec:\n"
        "      containers:\n"
        "        - name: web\n"
        f"          image: {sensitive_image}\n"
        "          securityContext:\n"
        "            privileged: true\n",
        encoding="utf-8",
    )

    result = runner.invoke(app, ["scan", str(path)])

    assert result.exit_code == 1
    assert result.stderr.endswith(_analysis_summary(1, 4, 0))
    positions = [
        result.stderr.index(f"[{rule_id}]")
        for rule_id in ("K8S-001", "K8S-002", "K8S-003", "K8S-004")
    ]
    assert positions == sorted(positions)
    assert "apps/v1 Deployment testing/synthetic-web" in result.stderr
    assert "Subject: spec.template.spec.containers[0]" in result.stderr
    assert "Remediation:" in result.stderr
    assert sensitive_image not in result.stdout
    assert sensitive_image not in result.stderr
    assert "synthetic-sensitive-image" not in result.stderr


def test_scan_unresolved_values_are_informational_not_findings(
    tmp_path: Path,
) -> None:
    path = tmp_path / "main.tf"
    path.write_text(
        'variable "acl" { default = "public-read" }\n'
        'resource "aws_s3_bucket" "logs" { acl = var.acl }\n',
        encoding="utf-8",
    )

    result = runner.invoke(app, ["scan", str(path)])

    assert result.exit_code == 0
    assert "info[STATIC_ANALYSIS_LIMIT] 1 rule evaluation(s)" in result.stderr
    assert result.stderr.endswith(_analysis_summary(1, 0, 1))
    assert "[TF-002]" not in result.stderr
    assert "var.acl" not in result.stderr


def test_scan_preserves_findings_when_another_file_fails_parsing(
    tmp_path: Path,
) -> None:
    (tmp_path / "a.yaml").write_text(
        "apiVersion: v1\n"
        "kind: Pod\n"
        "metadata:\n"
        "  name: synthetic\n"
        "spec:\n"
        "  containers:\n"
        "    - name: app\n"
        "      image: nginx:stable\n"
        "      securityContext:\n"
        "        privileged: true\n",
        encoding="utf-8",
    )
    (tmp_path / "b.yaml").write_text("broken: [\n", encoding="utf-8")

    result = runner.invoke(app, ["scan", str(tmp_path)])

    assert result.exit_code == 4
    assert "warning[INVALID_YAML]" in result.stderr
    assert "[K8S-001]" in result.stderr
    assert "[K8S-002]" in result.stderr
    assert result.stderr.endswith(_analysis_summary(1, 2, 0))
    assert "Parsed 1/2 file(s)" in result.stdout


def test_scan_analyzes_valid_sibling_of_invalid_kubernetes_candidate(
    tmp_path: Path,
) -> None:
    path = tmp_path / "mixed.yaml"
    path.write_text(
        "apiVersion: v1\n"
        "kind: ConfigMap\n"
        "metadata: []\n"
        "---\n"
        "apiVersion: v1\n"
        "kind: Pod\n"
        "metadata:\n"
        "  name: synthetic\n"
        "spec:\n"
        "  containers:\n"
        "    - name: app\n"
        "      image: nginx:stable\n"
        "      resources:\n"
        "        limits:\n"
        "          cpu: 1\n"
        "          memory: 1Gi\n"
        "      securityContext:\n"
        "        privileged: true\n",
        encoding="utf-8",
    )

    result = runner.invoke(app, ["scan", str(path)])

    assert result.exit_code == 4
    assert "warning[INVALID_KUBERNETES_RESOURCE]" in result.stderr
    assert "[K8S-001]" in result.stderr
    assert "(document 2)" in result.stderr
    assert "Parsed 1/1 file(s)" in result.stdout


def test_scan_partial_discovery_takes_precedence_over_findings(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    path = _touch(tmp_path / "main.tf")
    path.write_text(
        'resource "aws_s3_bucket" "logs" { acl = "public-read" }',
        encoding="utf-8",
    )
    blocked = tmp_path / "blocked"
    _touch(blocked / "hidden.yaml")
    original_scandir = os.scandir

    def deny_blocked(path: Path) -> object:
        if Path(path) == blocked:
            raise PermissionError(errno.EACCES, os.strerror(errno.EACCES))
        return original_scandir(path)

    monkeypatch.setattr(os, "scandir", deny_blocked)
    result = runner.invoke(app, ["scan", str(tmp_path)])

    assert result.exit_code == 4
    assert "warning[PERMISSION_DENIED]" in result.stderr
    assert "[TF-002]" in result.stderr
    assert "discovery incomplete" in result.stdout


def test_scan_escapes_finding_paths_and_omits_acl_value(tmp_path: Path) -> None:
    path = tmp_path / "finding\n\x1b.tf"
    path.write_text(
        'resource "aws_s3_bucket" "logs" { acl = "public-read" }',
        encoding="utf-8",
    )

    result = runner.invoke(app, ["scan", str(path)])

    assert result.exit_code == 1
    assert "finding\\n\\x1b.tf" in result.stderr
    assert "finding\n\x1b.tf" not in result.stderr
    assert "public-read" not in result.stderr
