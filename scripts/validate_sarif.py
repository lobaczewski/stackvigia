"""Validate SARIF files offline against the official OASIS SARIF 2.1.0 schema.

Usage: python scripts/validate_sarif.py REPORT.sarif [REPORT.sarif ...]

The schema is third-party material that is not part of this project. It is read
from the absolute path in STACKVIGIA_SARIF_SCHEMA and must match the pinned
SHA-256; this script never downloads it. scripts/fetch_sarif_schema.py prepares
the file. Requires the development-only ``jsonschema`` package. Exits 0 only if
every file is valid.
"""

import argparse
import hashlib
import json
import os
import sys
from pathlib import Path

SCHEMA_ENV = "STACKVIGIA_SARIF_SCHEMA"
SCHEMA_MAX_BYTES = 1024 * 1024
SCHEMA_SHA256 = "c3b4bb2d6093897483348925aaa73af03b3e3f4bd4ca38cef26dcb4212a2682e"


SCHEMA_HELP = (
    "Prepare the official schema once with\n"
    "  python scripts/fetch_sarif_schema.py --output /path/outside/checkout.json\n"
    f"and set {SCHEMA_ENV} to that absolute path. Without network access, copy the "
    "same file from another machine; its SHA-256 must be\n"
    f"  {SCHEMA_SHA256}"
)


def read_schema(schema_path: Path | None = None) -> bytes:
    """Return the verified schema bytes, or raise SystemExit with instructions.

    The path defaults to the STACKVIGIA_SARIF_SCHEMA environment variable.
    """
    if schema_path is None:
        value = os.environ.get(SCHEMA_ENV, "")
        if not value:
            raise SystemExit(f"error: {SCHEMA_ENV} is not set. {SCHEMA_HELP}")
        schema_path = Path(value)
        if not schema_path.is_absolute():
            raise SystemExit(
                f"error: {SCHEMA_ENV} must be an absolute path. {SCHEMA_HELP}"
            )
    if not schema_path.is_file():
        raise SystemExit(
            f"error: SARIF schema not found or not a file: {schema_path}. {SCHEMA_HELP}"
        )
    try:
        with schema_path.open("rb") as handle:
            raw = handle.read(SCHEMA_MAX_BYTES + 1)
    except OSError as error:
        raise SystemExit(
            f"error: cannot read SARIF schema {schema_path}: {error}. {SCHEMA_HELP}"
        ) from error
    digest = hashlib.sha256(raw).hexdigest()
    if digest != SCHEMA_SHA256:
        raise SystemExit(
            f"error: schema hash mismatch for {schema_path}: {digest} "
            f"(expected {SCHEMA_SHA256}). {SCHEMA_HELP}"
        )
    return raw


def load_validator(schema_path: Path | None = None):
    """Return a Draft 4 validator for the pinned schema, or raise SystemExit."""
    import jsonschema  # Development-only dependency; failing to import is fatal.

    schema = json.loads(read_schema(schema_path))
    validator_class = jsonschema.validators.validator_for(schema)
    if validator_class is not jsonschema.Draft4Validator:
        raise SystemExit(f"error: unexpected schema draft: {validator_class.__name__}")
    validator_class.check_schema(schema)
    return validator_class(schema)


def validation_errors(validator, document: object) -> list[str]:
    """Return readable schema errors, sorted by location."""
    errors = sorted(validator.iter_errors(document), key=lambda e: list(e.path))
    return [f"/{'/'.join(map(str, error.path))}: {error.message}" for error in errors]


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("reports", nargs="+", type=Path)
    args = parser.parse_args(argv)

    validator = load_validator()
    failed = False
    for report in args.reports:
        try:
            document = json.loads(report.read_text(encoding="utf-8"))
        except (OSError, ValueError) as error:
            print(f"error: {report}: cannot read JSON: {error}", file=sys.stderr)
            failed = True
            continue
        errors = validation_errors(validator, document)
        results = sum(len(run.get("results", [])) for run in document.get("runs", []))
        if errors:
            failed = True
            print(f"invalid: {report}: {len(errors)} schema error(s)", file=sys.stderr)
            for message in errors:
                print(f"  {message}", file=sys.stderr)
        else:
            print(f"valid: {report}: SARIF 2.1.0, {results} result(s)")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
