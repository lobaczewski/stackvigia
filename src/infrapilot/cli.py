"""Command-line interface for InfraPilot."""

from enum import StrEnum
from pathlib import Path

import typer

from infrapilot.analysis import AnalysisResult, Finding, analyze
from infrapilot.discovery import DiscoveryResult, discover
from infrapilot.parsing import ParseBatchResult, parse_files
from infrapilot.reporting import (
    ScanReport,
    SeverityThreshold,
    build_report,
    render_json,
    render_sarif,
)
from infrapilot.reporting.model import resource_reference


class OutputFormat(StrEnum):
    """Report formats written to stdout."""

    TEXT = "text"
    JSON = "json"
    SARIF = "sarif"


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
    output_format: OutputFormat = typer.Option(
        OutputFormat.TEXT,
        "--format",
        "-f",
        case_sensitive=False,
        help=(
            "Report format. 'text' writes diagnostics and findings to stderr "
            "and a summary to stdout; 'json' and 'sarif' write only the report "
            "to stdout and nothing to stderr."
        ),
    ),
    fail_on: SeverityThreshold = typer.Option(
        SeverityThreshold.LOW,
        "--fail-on",
        case_sensitive=False,
        help=(
            "Lowest finding severity that produces exit code 1; 'none' never "
            "fails on findings. Fatal (3) and partial (4) scans are unaffected."
        ),
    ),
) -> None:
    """Discover, parse, and analyze Terraform and YAML candidate files."""
    # In JSON and SARIF mode the report is the only output: every diagnostic,
    # finding and summary is already in it, so no text is written to stderr.
    text_mode = output_format is OutputFormat.TEXT

    result = discover(path)
    if text_mode:
        _print_diagnostics(result)
    if result.has_errors:
        report = build_report(result, None, None, threshold=fail_on)
        _emit_machine_report(report, output_format)
        raise typer.Exit(code=report.exit_code)

    parsed = parse_files(result.files)
    analysis = analyze(parsed)
    report = build_report(result, parsed, analysis, threshold=fail_on)

    if text_mode:
        _print_parse_diagnostics(parsed)
        _print_analysis(analysis)
        _print_threshold(report)
        _print_text_summary(result, parsed)
    else:
        _emit_machine_report(report, output_format)

    if report.exit_code:
        raise typer.Exit(code=report.exit_code)


def _emit_machine_report(report: ScanReport, output_format: OutputFormat) -> None:
    if output_format is OutputFormat.JSON:
        typer.echo(render_json(report), nl=False)
    elif output_format is OutputFormat.SARIF:
        typer.echo(render_sarif(report), nl=False)


def _print_text_summary(result: DiscoveryResult, parsed: ParseBatchResult) -> None:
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


def _print_threshold(report: ScanReport) -> None:
    """Explain findings that do not fail the scan because of --fail-on."""
    below = len(report.findings) - len(report.failing_findings)
    if below:
        typer.echo(
            f"info[SEVERITY_THRESHOLD] {below} confirmed finding(s) below the "
            f"--fail-on {report.threshold.value} threshold do not affect the "
            "exit code.",
            err=True,
        )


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
    return resource_reference(finding.resource)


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
