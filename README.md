# InfraPilot

InfraPilot is an original Python CLI intended to analyze Terraform and Kubernetes configuration files.

## Project status

This repository currently contains only the package and CLI bootstrap. The `scan` command is a placeholder: file discovery, parsing, analysis rules, and scan reporting are not implemented yet.

## Requirements

- Python 3.11 or newer

## Development setup

Create and activate a project-local virtual environment, then install the package with its development dependencies:

```sh
python3 -m venv .venv
. .venv/bin/activate
python -m pip install --editable ".[dev]"
```

## CLI

Inspect the available commands and the scan command placeholder:

```sh
infrapilot --help
infrapilot scan --help
```

## Quality checks

```sh
python -m pytest
ruff check .
ruff format --check .
```
