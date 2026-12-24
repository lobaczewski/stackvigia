"""CLI help regression tests that do not depend on how help is rendered.

ANSI handling is tested with synthetic strings. Help output is only checked for
option names after ``strip_ansi``, whether or not the environment causes the
renderer to add styling, and nothing is asserted about escape codes, token
splitting, colors or line wrapping. Option choices are checked through CLI
behavior, not through their rendered metavar.
"""

import json
import os
import subprocess
import sys
from pathlib import Path

import pytest
from typer.testing import CliRunner

from clitext import strip_ansi
from stackvigia.cli import app

HELP_TOKENS = ("Usage:", "PATH", "--help", "--format", "-f", "--fail-on")
FORMATS = ("text", "json", "sarif")
THRESHOLDS = ("low", "medium", "high", "critical", "none")

# Variables that some renderers use to force or disable terminal styling.
STYLING_VARIABLES = ("GITHUB_ACTIONS", "FORCE_COLOR", "PY_COLORS", "NO_COLOR", "TERM")


# --- synthetic ANSI normalization -------------------------------------------


def test_strip_ansi_joins_a_token_split_by_styling() -> None:
    styled = (
        "\x1b[2m\u2502\x1b[0m \x1b[1;36m-\x1b[0m\x1b[1;36m-format\x1b[0m   "
        "\x1b[1;32m-f\x1b[0m \x1b]8;id=1;https://example.invalid\x1b\\link\x1b]8;;\x1b\\"
    )

    assert "--format" not in styled
    assert strip_ansi(styled) == "\u2502 --format   -f link"


def test_strip_ansi_removes_other_control_sequences() -> None:
    styled = (
        "\x1b[2K\x1b[1G\x1b[38;5;208m--fail\x1b[39m-on\x1b[0m "
        "\x1b]8;;https://example.invalid\x07docs\x1b]8;;\x07"
    )

    assert strip_ansi(styled) == "--fail-on docs"


def test_strip_ansi_does_not_invent_missing_options() -> None:
    styled = "\x1b[1;36m-\x1b[0m\x1b[1;36m-help\x1b[0m  Show this message and exit."

    plain = strip_ansi(styled)

    assert "--help" in plain
    assert "--format" not in plain
    assert "--fail-on" not in plain


def test_strip_ansi_leaves_plain_text_unchanged() -> None:
    plain = "Usage: stackvigia scan [OPTIONS] PATH\n --format -f  --fail-on\n"

    assert strip_ansi(plain) == plain


# --- help output, independent of rendering -----------------------------------


def _help_output(environment: dict[str, str]) -> tuple[int, str]:
    """Run ``scan --help`` through CliRunner in a fresh interpreter.

    Some renderers read styling variables at import time, so each environment
    gets its own process. The caller does not assume styling is or is not used.
    """
    env = {
        key: value
        for key, value in os.environ.items()
        if key not in STYLING_VARIABLES and not key.startswith("_TYPER")
    }
    env.update(environment)
    code = (
        "import json; from typer.testing import CliRunner; "
        "from stackvigia.cli import app; "
        "r = CliRunner().invoke(app, ['scan', '--help']); "
        "print(json.dumps({'code': r.exit_code, 'output': r.output}))"
    )
    completed = subprocess.run(
        [sys.executable, "-c", code],
        env=env,
        capture_output=True,
        text=True,
        check=True,
        timeout=60,
    )
    result = json.loads(completed.stdout)
    return result["code"], result["output"]


@pytest.mark.parametrize(
    "environment",
    [
        {"TERM": "dumb"},
        {"GITHUB_ACTIONS": "true", "TERM": "xterm-256color"},
        {"FORCE_COLOR": "1", "TERM": "xterm-256color"},
        {"NO_COLOR": "1"},
    ],
    ids=["dumb-terminal", "github-actions", "force-color", "no-color"],
)
def test_help_lists_options_in_any_styling_environment(
    environment: dict[str, str],
) -> None:
    code, output = _help_output(environment)
    plain = strip_ansi(output)

    assert code == 0
    for token in HELP_TOKENS:
        assert token in plain, token


# --- option choices, through behavior ----------------------------------------

runner = CliRunner()


@pytest.mark.parametrize("value", [*FORMATS, "SARIF"])
def test_every_documented_format_is_accepted(tmp_path: Path, value: str) -> None:
    result = runner.invoke(app, ["scan", str(tmp_path), "--format", value])

    assert result.exit_code == 0


@pytest.mark.parametrize("value", [*THRESHOLDS, "HIGH"])
def test_every_documented_threshold_is_accepted(tmp_path: Path, value: str) -> None:
    result = runner.invoke(app, ["scan", str(tmp_path), "--fail-on", value])

    assert result.exit_code == 0


@pytest.mark.parametrize(
    "arguments", [["--format", "yaml"], ["-f", "xml"], ["--fail-on", "severe"]]
)
def test_undocumented_choices_are_usage_errors(
    tmp_path: Path, arguments: list[str]
) -> None:
    result = runner.invoke(app, ["scan", str(tmp_path), *arguments])

    assert result.exit_code == 2
