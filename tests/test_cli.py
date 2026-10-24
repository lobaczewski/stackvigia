"""Tests for the InfraPilot command-line interface."""

from typer.testing import CliRunner

from infrapilot.cli import app

runner = CliRunner()


def test_root_help_lists_scan_command() -> None:
    result = runner.invoke(app, ["--help"])

    assert result.exit_code == 0
    assert "scan" in result.output


def test_scan_help() -> None:
    result = runner.invoke(app, ["scan", "--help"])

    assert result.exit_code == 0
    assert "Usage:" in result.output
    assert "--help" in result.output
    assert "not implemented yet" in result.output
