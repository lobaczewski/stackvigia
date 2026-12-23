"""Command-line interface for InfraPilot."""

from pathlib import Path

import typer

from infrapilot.analysis import AnalysisResult, Finding, analyze
from infrapilot.discovery import DiscoveryResult, discover
from infrapilot.parsing import ParseBatchResult, parse_files

app = typer.Typer(
    add_completion=False,
    help="Analyze Terraform and Kubernetes configuration files.",
    no_args_is_help=True,
)


@app.callback()
def main() -> None:
    """Analyze Terraform and Kubernetes configuration files."""


@app.command()
def scan(
    path: Path = typer.Argument(
        ...,
        metavar="PATH",
        help="Terraform/YAML file or directory to discover recursively.",
    ),
) -> None:
    """Discover, parse, and analyze Terraform and YAML candidate files."""
    result = discover(path)
    _print_diagnostics(result)
    if result.has_errors:
        raise typer.Exit(code=3)

    parsed = parse_files(result.files)
    _print_parse_diagnostics(parsed)
    analysis = analyze(parsed)
    _print_analysis(analysis)

    for file in result.files:
        typer.echo(f"{file.kind.value}\t{_escape_terminal_text(file.path.as_posix())}")

    suffix = "; discovery incomplete" if result.is_partial else ""
    typer.echo(f"Discovered {len(result.files)} supported file(s){suffix}.")
    if parsed.files:
        typer.echo(
            f"Parsed {parsed.parsed_count}/{len(parsed.files)} file(s); "
            f"recognized {len(parsed.resources)} Kubernetes resource candidate(s); "
            f"{parsed.unrelated_yaml_count} unrelated YAML file(s)."
        )
    if result.is_partial or parsed.is_partial:
        raise typer.Exit(code=4)
    if analysis.findings:
        raise typer.Exit(code=1)


def _print_diagnostics(result: DiscoveryResult) -> None:
    for diagnostic in result.diagnostics:
        severity = diagnostic.severity.value
        code = diagnostic.code.value
        path = _escape_terminal_text(diagnostic.path.as_posix())
        message = _escape_terminal_text(diagnostic.message)
        typer.echo(f"{severity}[{code}] {path}: {message}", err=True)


def _print_parse_diagnostics(result: ParseBatchResult) -> None:
    for diagnostic in result.diagnostics:
        severity = diagnostic.severity.value
        code = diagnostic.code.value
        location = _escape_terminal_text(diagnostic.path.as_posix())
        if diagnostic.document is not None:
            location += f" (document {diagnostic.document})"
        if diagnostic.line is not None:
            location += f":{diagnostic.line}"
            if diagnostic.column is not None:
                location += f":{diagnostic.column}"
        message = _escape_terminal_text(diagnostic.message)
        typer.echo(f"{severity}[{code}] {location}: {message}", err=True)


def _print_analysis(result: AnalysisResult) -> None:
    if result.unevaluated:
        typer.echo(
            f"info[STATIC_ANALYSIS_LIMIT] {len(result.unevaluated)} rule "
            "evaluation(s) could not be determined statically.",
            err=True,
        )
    for finding in result.findings:
        _print_finding(finding)
    typer.echo(
        f"info[ANALYSIS_SUMMARY] {len(result.resources)} normalized resource(s); "
        f"{len(result.findings)} confirmed finding(s); "
        f"{len(result.unevaluated)} unevaluated check(s).",
        err=True,
    )


def _print_finding(finding: Finding) -> None:
    identity = finding.resource
    location = _escape_terminal_text(identity.source.path.as_posix())
    if identity.source.document is not None:
        location += f" (document {identity.source.document})"
    reference = _resource_reference(finding)
    typer.echo(
        f"{finding.severity.value}[{finding.rule_id}] {location}: "
        f"{_escape_terminal_text(finding.message)} "
        f"Resource: {_escape_terminal_text(reference)}; "
        f"Subject: {_escape_terminal_text(finding.subject)}. "
        f"Remediation: {_escape_terminal_text(finding.remediation)}",
        err=True,
    )


def _resource_reference(finding: Finding) -> str:
    identity = finding.resource
    if identity.address is not None:
        return identity.address

    reference = f"{identity.api_version or ''} {identity.resource_type}".strip()
    if identity.name is not None:
        if identity.namespace is not None:
            reference += f" {identity.namespace}/{identity.name}"
        else:
            reference += f" {identity.name}"
    elif identity.generate_name is not None:
        reference += f" generateName={identity.generate_name}"
    return reference


def _escape_terminal_text(value: str) -> str:
    """Render untrusted text without terminal control characters."""
    escapes = {
        "\\": "\\\\",
        "\t": "\\t",
        "\n": "\\n",
        "\r": "\\r",
        "\b": "\\b",
        "\f": "\\f",
        "\v": "\\v",
    }
    rendered: list[str] = []
    for character in value:
        if character in escapes:
            rendered.append(escapes[character])
        elif character.isprintable():
            rendered.append(character)
        else:
            codepoint = ord(character)
            if codepoint <= 0xFF:
                rendered.append(f"\\x{codepoint:02x}")
            elif codepoint <= 0xFFFF:
                rendered.append(f"\\u{codepoint:04x}")
            else:
                rendered.append(f"\\U{codepoint:08x}")
    return "".join(rendered)
