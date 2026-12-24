"""Smoke-test an installed StackVigia from outside the source checkout.

Usage: python scripts/smoke_installed.py --python VENV/bin/python --out DIR

Runs the ``stackvigia`` executable that belongs to the given environment from
a temporary working directory, with PYTHONPATH and PYTHONHOME unset. Synthetic,
non-sensitive fixtures are written to that directory. Checks exit codes, the
stdout/stderr policy, JSON fields and SARIF results against the documented
contract, then writes the synthetic SARIF report to DIR/stackvigia-example.sarif
for separate schema validation. Exit codes 1 and 4 from the scanner are
expected results here, not failures of this script.
"""

import argparse
import json
import os
import re
import subprocess
import sys
import tempfile
from pathlib import Path

CHECKOUT = Path(__file__).resolve().parent.parent

# Expected findings for the "findings" fixture, from the rule metadata in
# src/stackvigia/analysis/rules (TF-002 high, K8S-004 medium).
EXPECTED_FINDINGS = [("TF-002", "high"), ("K8S-004", "medium")]
SARIF_LEVELS = {"TF-002": "error", "K8S-004": "warning"}

PUBLIC_BUCKET = 'resource "aws_s3_bucket" "logs" {\n  acl = "public-read"\n}\n'
PRIVATE_BUCKET = 'resource "aws_s3_bucket" "logs" {\n  acl = "private"\n}\n'
LATEST_POD = (
    "apiVersion: v1\n"
    "kind: Pod\n"
    "metadata:\n"
    "  name: web\n"
    "  namespace: demo\n"
    "spec:\n"
    "  containers:\n"
    "    - name: app\n"
    "      image: example.invalid/app:latest\n"
    "      resources:\n"
    "        limits: {cpu: 500m, memory: 256Mi}\n"
)


# ECMA-48 CSI sequences (colors, styles) and OSC sequences (hyperlinks). Rich
# help output is styled when GITHUB_ACTIONS, FORCE_COLOR or PY_COLORS is set,
# and styling can split a token such as "--format" into separate segments.
# Kept in sync with tests/clitext.py; this script must not import from tests.
_ANSI_ESCAPE = re.compile(r"\x1b\[[0-?]*[ -/]*[@-~]|\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)")


def strip_ansi(text: str) -> str:
    """Return ``text`` without ANSI escape sequences."""
    return _ANSI_ESCAPE.sub("", text)


class SmokeFailure(Exception):
    pass


def check(condition: bool, message: str) -> None:
    if not condition:
        raise SmokeFailure(message)


def clean_env() -> dict[str, str]:
    env = {
        key: value
        for key, value in os.environ.items()
        if key not in {"PYTHONPATH", "PYTHONHOME", "PYTHONSTARTUP", "VIRTUAL_ENV"}
    }
    env["PYTHONNOUSERSITE"] = "1"
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    return env


def run(command: list[str], cwd: Path) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        command,
        cwd=cwd,
        env=clean_env(),
        capture_output=True,
        text=True,
        timeout=120,
        check=False,
    )


def write_fixtures(work: Path) -> None:
    (work / "safe").mkdir()
    (work / "safe" / "main.tf").write_text(PRIVATE_BUCKET, encoding="utf-8")
    (work / "findings").mkdir()
    (work / "findings" / "main.tf").write_text(PUBLIC_BUCKET, encoding="utf-8")
    (work / "findings" / "pod.yaml").write_text(LATEST_POD, encoding="utf-8")
    (work / "partial").mkdir()
    (work / "partial" / "main.tf").write_text(PUBLIC_BUCKET, encoding="utf-8")
    (work / "partial" / "broken.yaml").write_text("broken: [\n", encoding="utf-8")


def verify_installation(python: Path, work: Path) -> Path:
    """Check that stackvigia is imported from the environment, not the checkout."""
    probe = run(
        [
            str(python),
            "-c",
            "import json, sys, importlib.metadata as m, stackvigia;"
            "d = m.distribution('stackvigia');"
            "print(json.dumps({'file': stackvigia.__file__, 'prefix': sys.prefix,"
            " 'version': d.version, 'direct_url': d.read_text('direct_url.json')}))",
        ],
        work,
    )
    check(probe.returncode == 0, f"import probe failed: {probe.stderr.strip()}")
    info = json.loads(probe.stdout)
    module = Path(info["file"]).resolve()
    prefix = Path(info["prefix"]).resolve()
    check(module.is_relative_to(prefix), f"stackvigia imported from {module}")
    check(not module.is_relative_to(CHECKOUT), "stackvigia imported from checkout")
    direct_url = json.loads(info["direct_url"] or "{}")
    check(
        not direct_url.get("dir_info", {}).get("editable", False),
        "stackvigia is an editable install",
    )
    pip = run([str(python), "-m", "pip", "check"], work)
    check(pip.returncode == 0, f"pip check failed: {pip.stdout}{pip.stderr}")
    executable = python.parent / ("stackvigia.exe" if os.name == "nt" else "stackvigia")
    check(executable.is_file(), f"console script not found: {executable}")
    print(f"installed: stackvigia {info['version']} at {module.parent}")
    return executable


def scan(cli: Path, work: Path, *args: str) -> subprocess.CompletedProcess[str]:
    return run([str(cli), *args], work)


def expect_exit(result: subprocess.CompletedProcess[str], code: int, label: str):
    check(
        result.returncode == code,
        f"{label}: exit {result.returncode}, expected {code}; "
        f"stderr: {result.stderr.strip()[:500]}",
    )
    print(f"  {label}: exit {code} as expected")


def run_cases(cli: Path, work: Path, out: Path) -> None:
    result = scan(cli, work, "--help")
    expect_exit(result, 0, "--help")
    check("scan" in strip_ansi(result.stdout), "--help does not list the scan command")
    result = scan(cli, work, "scan", "--help")
    expect_exit(result, 0, "scan --help")
    help_text = strip_ansi(result.stdout)
    check("--fail-on" in help_text and "--format" in help_text, "options")

    result = scan(cli, work, "scan", "safe")
    expect_exit(result, 0, "safe scan")
    check("0 confirmed finding(s)" in result.stderr, "safe scan summary")

    result = scan(cli, work, "scan", "findings")
    expect_exit(result, 1, "findings, default --fail-on low")
    for rule_id, severity in EXPECTED_FINDINGS:
        check(f"{severity}[{rule_id}]" in result.stderr, f"text finding {rule_id}")
    check("Discovered 2 supported file(s)." in result.stdout, "text summary")

    for threshold, code in (("high", 1), ("critical", 0), ("none", 0)):
        result = scan(cli, work, "scan", "findings", "--fail-on", threshold)
        expect_exit(result, code, f"findings, --fail-on {threshold}")

    result = scan(cli, work, "scan", "partial", "--fail-on", "low")
    expect_exit(result, 4, "partial scan with a high finding")
    result = scan(cli, work, "scan", "partial", "--fail-on", "none")
    expect_exit(result, 4, "partial scan, --fail-on none")

    result = scan(cli, work, "scan", "missing-path", "--format", "json")
    expect_exit(result, 3, "missing path")
    check(json.loads(result.stdout)["scan"]["status"] == "failed", "fatal JSON")
    check(result.stderr == "", "fatal JSON wrote to stderr")

    result = scan(cli, work, "scan", "findings", "--format", "xml")
    expect_exit(result, 2, "invalid --format")

    result = scan(cli, work, "scan", "findings", "--format", "json")
    expect_exit(result, 1, "JSON report")
    check(result.stderr == "", "JSON mode wrote to stderr")
    report = json.loads(result.stdout)
    check(report["schema_version"] == "1.0.0", "schema_version")
    check(report["scan"]["status"] == "complete", "JSON status")
    check(report["scan"]["exit_code"] == 1, "JSON exit_code")
    check(report["scan"]["root"] == "findings", "JSON root is not relative")
    actual = [(f["rule_id"], f["severity"]) for f in report["findings"]]
    check(actual == EXPECTED_FINDINGS, f"JSON findings {actual}")
    check(
        report["summary"]["findings_by_severity"]
        == {"low": 0, "medium": 1, "high": 1, "critical": 0},
        "JSON severity counts",
    )
    rules = {rule["id"]: rule["severity"] for rule in report["rules"]}
    for rule_id, severity in EXPECTED_FINDINGS:
        check(rules.get(rule_id) == severity, f"rule metadata {rule_id}")
    check("public-read" not in result.stdout, "raw configuration value in JSON")

    result = scan(cli, work, "scan", "partial", "--format", "json", "--fail-on", "none")
    expect_exit(result, 4, "partial JSON report")
    partial = json.loads(result.stdout)
    check(partial["scan"]["status"] == "partial", "partial JSON status")
    check(
        [d["code"] for d in partial["diagnostics"]] == ["INVALID_YAML"],
        "partial JSON diagnostics",
    )

    result = scan(cli, work, "scan", "findings", "--format", "sarif")
    expect_exit(result, 1, "SARIF report")
    check(result.stderr == "", "SARIF mode wrote to stderr")
    sarif = json.loads(result.stdout)
    check(sarif["version"] == "2.1.0", "SARIF version")
    (run_,) = sarif["runs"]
    results = [(r["ruleId"], r["level"]) for r in run_["results"]]
    expected = [(rule_id, SARIF_LEVELS[rule_id]) for rule_id, _ in EXPECTED_FINDINGS]
    check(results == expected, f"SARIF results {results}")
    for item in run_["results"]:
        artifact = item["locations"][0]["physicalLocation"]["artifactLocation"]
        check(artifact.get("uriBaseId") == "%SRCROOT%", "SARIF URI not relative")
        check(artifact["uri"].startswith("findings/"), f"SARIF URI {artifact['uri']}")
    check(str(work) not in result.stdout, "SARIF exposes the temporary path")
    check("public-read" not in result.stdout, "raw configuration value in SARIF")
    for rule in run_["tool"]["driver"]["rules"]:
        check("security-severity" not in rule["properties"], "security-severity")

    out.mkdir(parents=True, exist_ok=True)
    target = out / "stackvigia-example.sarif"
    target.write_text(result.stdout, encoding="utf-8")
    print(f"wrote {target} ({len(run_['results'])} results)")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--python", type=Path, required=True)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args(argv)

    python = args.python.absolute()
    out = args.out.absolute()
    with tempfile.TemporaryDirectory(prefix="stackvigia-smoke-") as temporary:
        work = Path(temporary).resolve()
        if work.is_relative_to(CHECKOUT):
            print("error: temporary directory is inside the checkout", file=sys.stderr)
            return 1
        try:
            cli = verify_installation(python, work)
            write_fixtures(work)
            run_cases(cli, work, out)
        except SmokeFailure as failure:
            print(f"error: {failure}", file=sys.stderr)
            return 1
    print("smoke test passed")
    return 0


if __name__ == "__main__":
    sys.exit(main())
