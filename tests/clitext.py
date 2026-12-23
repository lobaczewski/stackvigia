"""Plain-text normalization for CLI output captured in tests.

Typer forces Rich terminal styling when GITHUB_ACTIONS, FORCE_COLOR or
PY_COLORS is set. Rich then styles parts of a token separately, for example
``ESC[1;36m-ESC[0mESC[1;36m-formatESC[0m``, so ``"--format"`` is not a literal
substring of the raw help text. Tests compare against the text a user reads.
"""

import re

# ECMA-48 CSI sequences (colors, styles) and OSC sequences (hyperlinks).
_ANSI_ESCAPE = re.compile(r"\x1b\[[0-?]*[ -/]*[@-~]|\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)")


def strip_ansi(text: str) -> str:
    """Return ``text`` without ANSI escape sequences."""
    return _ANSI_ESCAPE.sub("", text)
