"""Command-line interface for InfraPilot."""

import typer

app = typer.Typer(
    add_completion=False,
    help="Analyze Terraform and Kubernetes configuration files.",
    no_args_is_help=True,
)


@app.callback()
def main() -> None:
    """Analyze Terraform and Kubernetes configuration files."""


@app.command()
def scan() -> None:
    """Scan configuration files (not implemented yet)."""
    typer.echo("Scanning is not implemented yet.")
