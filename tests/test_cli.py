"""Tests for the InfraPilot command-line interface."""

import errno
import os
from pathlib import Path

import pytest
from typer.testing import CliRunner

from infrapilot.cli import app

runner = CliRunner()


def _touch(path: Path) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.touch()
    return path


def test_root_help_lists_scan_command() -> None:
    result = runner.invoke(app, ["--help"])

    assert result.exit_code == 0
    assert "scan" in result.output


def test_scan_help() -> None:
    result = runner.invoke(app, ["scan", "--help"])

    assert result.exit_code == 0
    assert "Usage:" in result.output
    assert "PATH" in result.output
    assert "--help" in result.output
    assert "not implemented yet" not in result.output


@pytest.mark.parametrize("arguments", [["scan"], ["scan", "--unknown"]])
def test_scan_usage_errors_exit_two(arguments: list[str]) -> None:
    result = runner.invoke(app, arguments)

    assert result.exit_code == 2


def test_scan_explicit_file(tmp_path: Path) -> None:
    path = _touch(tmp_path / "main.tf")

    result = runner.invoke(app, ["scan", str(path)])

    assert result.exit_code == 0
    assert result.stdout == (
        f"terraform\t{path.as_posix()}\nDiscovered 1 supported file(s).\n"
    )
    assert result.stderr == ""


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
    )


def test_scan_empty_directory_succeeds(tmp_path: Path) -> None:
    result = runner.invoke(app, ["scan", str(tmp_path)])

    assert result.exit_code == 0
    assert result.stdout == "Discovered 0 supported file(s).\n"
    assert result.stderr == ""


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
