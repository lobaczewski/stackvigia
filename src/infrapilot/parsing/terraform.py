"""Terraform HCL2 parsing without expression evaluation."""

from pathlib import Path

import hcl2

from infrapilot.discovery import DiagnosticSeverity, FileKind
from infrapilot.parsing.models import (
    FileParseResult,
    ParseDiagnostic,
    ParseDiagnosticCode,
    TerraformDocument,
)


def parse_terraform(path: Path, text: str) -> FileParseResult:
    """Parse HCL2 into python-hcl2's unevaluated structural representation."""

    try:
        body = hcl2.loads(text)
    except Exception as error:
        line, column = _error_location(error)
        return FileParseResult(
            path=path,
            kind=FileKind.TERRAFORM,
            succeeded=False,
            diagnostics=(
                ParseDiagnostic(
                    code=ParseDiagnosticCode.INVALID_TERRAFORM,
                    severity=DiagnosticSeverity.WARNING,
                    path=path,
                    message="Invalid or unsupported Terraform HCL2 syntax.",
                    line=line,
                    column=column,
                ),
            ),
        )

    return FileParseResult(
        path=path,
        kind=FileKind.TERRAFORM,
        succeeded=True,
        terraform=TerraformDocument(body=body),
    )


def _error_location(error: Exception) -> tuple[int | None, int | None]:
    """Extract numeric parser locations without retaining exception text."""

    line = getattr(error, "line", None)
    column = getattr(error, "column", None)
    return (
        line if isinstance(line, int) and line > 0 else None,
        column if isinstance(column, int) and column > 0 else None,
    )
