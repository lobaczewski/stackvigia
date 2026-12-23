"""Validate SARIF files offline against the vendored OASIS SARIF 2.1.0 schema.

Usage: python scripts/validate_sarif.py REPORT.sarif [REPORT.sarif ...]

The schema is read from tests/schemas/ next to this script's project root and
must match the pinned SHA-256; it is never downloaded. Requires the
development-only ``jsonschema`` package. Exits 0 only if every file is valid.
"""

import argparse
import hashlib
import json
import sys
from pathlib import Path

SCHEMA_PATH = (
    Path(__file__).resolve().parent.parent
    / "tests"
    / "schemas"
    / "sarif-schema-2.1.0.json"
)
SCHEMA_SHA256 = "c3b4bb2d6093897483348925aaa73af03b3e3f4bd4ca38cef26dcb4212a2682e"


def load_validator(schema_path: Path = SCHEMA_PATH):
    """Return a Draft 4 validator for the pinned schema, or raise SystemExit."""
    import jsonschema  # Development-only dependency; failing to import is fatal.

    raw = schema_path.read_bytes()
    digest = hashlib.sha256(raw).hexdigest()
    if digest != SCHEMA_SHA256:
        raise SystemExit(
            f"error: schema hash mismatch for {schema_path}: {digest} "
            f"(expected {SCHEMA_SHA256})"
        )
    schema = json.loads(raw)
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
