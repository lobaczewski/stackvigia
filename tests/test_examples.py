"""Regression tests for the synthetic demo examples and their documentation.

The examples under examples/ are inert scanner input. These tests pin the
results the demo documents (findings, severities, exit statuses, report
contents) and keep docs/DEMO.md in step with the real CLI. The content checks
on the example files are simple pattern checks for obviously real data; they
are not a complete secret scanner.
"""

import fnmatch
import importlib.util
import ipaddress
import json
import re
import shlex
from pathlib import Path
from types import ModuleType

import pytest
from typer.testing import CliRunner, Result

from stackvigia.cli import app

ROOT = Path(__file__).resolve().parent.parent
EXAMPLES = ROOT / "examples"
DEMO = ROOT / "docs" / "DEMO.md"

FINDINGS = [
    ("K8S-001", "high"),
    ("K8S-002", "medium"),
    ("K8S-003", "medium"),
    ("K8S-004", "medium"),
    ("TF-002", "high"),
    ("TF-001", "high"),
]
# Raw configuration values from the examples that must never be reported.
RAW_VALUES = (
    "public-read",
    "0.0.0.0/0",
    "192.0.2.0/24",
    "registry.example.invalid",
    "web:latest",
    "web:1.4.2",
    "var.bucket_acl",
    "demo-settings",
    "stackvigia-demo-logs",
)

runner = CliRunner()


def _load_script(name: str) -> ModuleType:
    spec = importlib.util.spec_from_file_location(
        f"stackvigia_{name}", ROOT / "scripts" / f"{name}.py"
    )
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


check_dist = _load_script("check_dist")
validate_sarif = _load_script("validate_sarif")


@pytest.fixture(autouse=True)
def _repository_root(monkeypatch: pytest.MonkeyPatch) -> None:
    # The demo runs from the repository root; report paths are relative to it.
    monkeypatch.chdir(ROOT)


def _scan(*arguments: str) -> Result:
    return runner.invoke(app, ["scan", *arguments])


def _report(*arguments: str) -> dict:
    result = _scan(*arguments, "--format", "json")
    assert result.stderr == ""
    return json.loads(result.stdout)


def _rules(report: dict) -> list[tuple[str, str]]:
    return [(f["rule_id"], f["severity"]) for f in report["findings"]]


# --- outcomes of each example ------------------------------------------------


def test_clean_example_has_no_confirmed_findings() -> None:
    report = _report("examples/clean")

    assert report["scan"]["status"] == "complete"
    assert report["scan"]["exit_code"] == 0
    assert report["findings"] == []
    assert report["unevaluated_checks"] == []
    assert report["diagnostics"] == []
    assert report["summary"]["normalized_resources"] == 4


def test_findings_example_triggers_each_rule_once() -> None:
    report = _report("examples/findings")

    assert _rules(report) == FINDINGS
    assert report["scan"]["status"] == "complete"
    assert report["unevaluated_checks"] == []
    assert report["summary"]["findings_by_severity"] == {
        "low": 0,
        "medium": 3,
        "high": 3,
        "critical": 0,
    }
    registered = {rule["id"] for rule in report["rules"]}
    assert registered == {rule_id for rule_id, _ in FINDINGS}


def test_findings_example_fingerprints_are_pinned() -> None:
    # Code-scanning services match alerts on these values. A change here means
    # the fingerprint computation changed and needs a new key version.
    sarif = json.loads(_scan("examples/findings", "--format", "sarif").stdout)

    assert [r["partialFingerprints"] for r in sarif["runs"][0]["results"]] == [
        {"stackvigiaFinding/v1": digest}
        for digest in (
            "1df5879f73fc43d64c9764dbe57bd012d8bb3833ecb13b815dc5751895a3b39c",
            "9133c381311552b35c1d94e2ae90cbeb747c45b125565c43751450a144646adc",
            "807cb37a96ce4b9c92d916fb0d7083cd91ffa3c4d9a23248081681be559a1c07",
            "4f8221a1e2461674a78296d6d2c81321f3751a1ffbb4faac8d1614c15afd34e2",
            "18f331b221c06a8f01ec0a69d2a459501ce40b5795c02abaffa417697b271c92",
            "3d4fceed3d5331e07eeee4b116624fecd3f85629af615cea5dadc3ef5ff47100",
        )
    ]


@pytest.mark.parametrize(
    ("threshold", "status"),
    [(None, 1), ("low", 1), ("medium", 1), ("high", 1), ("critical", 0), ("none", 0)],
)
def test_threshold_changes_status_not_findings(
    threshold: str | None, status: int
) -> None:
    options = () if threshold is None else ("--fail-on", threshold)

    result = _scan("examples/findings", *options)
    report = _report("examples/findings", *options)

    assert result.exit_code == status
    assert report["scan"]["exit_code"] == status
    assert _rules(report) == FINDINGS
    for rule_id, severity in FINDINGS:
        assert f"{severity}[{rule_id}]" in result.stderr


@pytest.mark.parametrize("threshold", ["low", "high", "none"])
def test_partial_example_exits_four_whatever_the_threshold(threshold: str) -> None:
    result = _scan("examples/partial", "--fail-on", threshold)
    report = _report("examples/partial", "--fail-on", threshold)

    assert result.exit_code == 4
    assert report["scan"]["status"] == "partial"
    assert report["scan"]["exit_code"] == 4
    assert [(d["code"], d["path"]) for d in report["diagnostics"]] == [
        ("INVALID_YAML", "examples/partial/broken.yaml")
    ]
    assert _rules(report) == [("TF-002", "high"), ("TF-001", "high")]


def test_unresolved_example_is_an_unevaluated_check_not_a_finding() -> None:
    result = _scan("examples/unresolved")
    report = _report("examples/unresolved")

    assert result.exit_code == 0
    assert "info[STATIC_ANALYSIS_LIMIT]" in result.stderr
    assert report["findings"] == []
    assert report["diagnostics"] == []
    assert [
        (u["rule_id"], u["reason"], u["subject"]) for u in report["unevaluated_checks"]
    ] == [("TF-002", "unresolved-expression", "acl")]


def test_missing_path_and_usage_error_statuses() -> None:
    assert _scan("examples/does-not-exist").exit_code == 3
    assert _scan("examples/findings", "--fail-on", "severe").exit_code == 2


# --- reports -----------------------------------------------------------------


@pytest.mark.parametrize("output_format", ["text", "json", "sarif"])
@pytest.mark.parametrize("example", ["clean", "findings", "partial", "unresolved"])
def test_reports_contain_no_raw_values_or_absolute_paths(
    example: str, output_format: str
) -> None:
    result = _scan(f"examples/{example}", "--format", output_format)
    output = result.stdout + result.stderr

    for value in RAW_VALUES:
        assert value not in output, value
    assert str(ROOT) not in output


@pytest.mark.parametrize("output_format", ["json", "sarif"])
def test_reports_are_identical_across_runs(output_format: str) -> None:
    first = _scan("examples/findings", "--format", output_format)
    second = _scan("examples/findings", "--format", output_format)

    assert first.exit_code == second.exit_code == 1
    assert first.stdout == second.stdout


def test_sarif_from_the_demo_is_schema_valid_with_relative_uris() -> None:
    result = _scan("examples/findings", "--format", "sarif")
    sarif = json.loads(result.stdout)

    validator = validate_sarif.load_validator()
    assert validate_sarif.validation_errors(validator, sarif) == []
    results = sarif["runs"][0]["results"]
    assert [r["ruleId"] for r in results] == [rule_id for rule_id, _ in FINDINGS]
    assert [r["level"] for r in results] == [
        "error",
        "warning",
        "warning",
        "warning",
        "error",
        "error",
    ]
    locations = {
        (
            r["locations"][0]["physicalLocation"]["artifactLocation"]["uri"],
            r["locations"][0]["physicalLocation"]["artifactLocation"]["uriBaseId"],
        )
        for r in results
    }
    assert locations == {
        ("examples/findings/deployment.yaml", "%SRCROOT%"),
        ("examples/findings/main.tf", "%SRCROOT%"),
    }


def test_sarif_uris_are_relative_to_the_working_directory(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.chdir(EXAMPLES)

    sarif = json.loads(_scan("findings", "--format", "sarif").stdout)

    uris = {
        r["locations"][0]["physicalLocation"]["artifactLocation"]["uri"]
        for r in sarif["runs"][0]["results"]
    }
    assert uris == {"findings/deployment.yaml", "findings/main.tf"}


# --- the documented demo -----------------------------------------------------


def _demo_commands() -> list[tuple[int, list[str]]]:
    """Return (expected status, arguments) for every `expect N stackvigia` line."""
    commands = []
    for line in DEMO.read_text(encoding="utf-8").splitlines():
        if not line.startswith("expect "):
            continue
        tokens = shlex.split(line)
        status, program, arguments = int(tokens[1]), tokens[2], tokens[3:]
        if program != "stackvigia":
            continue
        cut = next(
            (i for i, token in enumerate(arguments) if token.startswith((">", "2>"))),
            len(arguments),
        )
        commands.append((status, arguments[:cut]))
    return commands


def test_demo_documents_every_status() -> None:
    commands = _demo_commands()

    assert len(commands) >= 12
    assert {status for status, _ in commands} == {0, 1, 2, 3, 4}
    demo = DEMO.read_text(encoding="utf-8")
    assert "expect 1 diff -u examples/findings/main.tf examples/clean/main.tf" in demo
    assert "|| true" not in demo


def test_demo_commands_exit_with_the_documented_status() -> None:
    for status, arguments in _demo_commands():
        result = runner.invoke(app, arguments)
        assert result.exit_code == status, arguments


def test_demo_output_excerpts_come_from_real_output() -> None:
    produced: list[str] = []
    for status, arguments in _demo_commands():
        if status in (0, 1, 4) and "--format" not in arguments:
            result = runner.invoke(app, arguments)
            produced += (result.stdout + result.stderr).splitlines()

    documented = []
    in_text_block = False
    for line in DEMO.read_text(encoding="utf-8").splitlines():
        if line.startswith("```"):
            in_text_block = line == "```text"
            continue
        if in_text_block and re.match(
            r"(info|warning|error|high|medium|low|critical)\[|"
            r"(terraform|yaml-candidate)\t|Discovered |Parsed ",
            line,
        ):
            documented.append(line.removesuffix(" ..."))

    assert len(documented) >= 15
    for line in documented:
        assert any(actual.startswith(line) for actual in produced), line


# --- example file content ----------------------------------------------------


def _example_files() -> list[Path]:
    return sorted(
        path for path in EXAMPLES.rglob("*") if path.suffix in {".tf", ".yaml"}
    )


def test_example_files_are_labelled_synthetic() -> None:
    files = _example_files()

    assert len(files) == 7
    for path in files:
        assert path.read_text(encoding="utf-8").startswith(
            "# Synthetic StackVigia demo input."
        ), path


@pytest.mark.parametrize(
    "pattern",
    [
        r"AKIA[0-9A-Z]{16}",  # AWS access key ID shape
        r"(?<![\d.])\d{12}(?![\d.])",  # AWS account ID shape
        r"BEGIN [A-Z ]*PRIVATE KEY",
        r"[\w.+-]+@[\w-]+\.[\w.]+",  # email address
        r"(?i)(password|passwd|secret|token|api[_-]?key)\s*[:=]",
        r"(?i)arn:aws",
        r"(?i)https?://",
    ],
)
def test_example_files_contain_no_obviously_real_data(pattern: str) -> None:
    for path in _example_files():
        assert re.search(pattern, path.read_text(encoding="utf-8")) is None, path


def test_example_addresses_and_hosts_are_reserved() -> None:
    allowed_networks = {
        ipaddress.ip_network("0.0.0.0/0"),
        ipaddress.ip_network("192.0.2.0/24"),
    }
    for path in _example_files():
        text = path.read_text(encoding="utf-8")
        for match in re.findall(r"\b\d{1,3}(?:\.\d{1,3}){3}(?:/\d{1,2})?\b", text):
            assert ipaddress.ip_network(match) in allowed_networks, (path, match)
        for image in re.findall(r"image:\s*(\S+)", text):
            assert image.split("/", 1)[0].endswith(".invalid"), (path, image)


# --- documentation links -----------------------------------------------------

DOCUMENTS = ("README.md", *[f for f in check_dist.DEMO_FILES if f.endswith(".md")])
_LINK = re.compile(r"(?<!!)\[[^\]]*\]\(([^)\s]+)\)")


def _slug(heading: str) -> str:
    """GitHub-style anchor for a Markdown heading."""
    text = re.sub(r"[`*]", "", heading.strip().lower())
    text = re.sub(r"[^\w\- ]", "", text)
    return text.replace(" ", "-")


def _anchors(path: Path) -> set[str]:
    return {
        _slug(line.lstrip("#"))
        for line in path.read_text(encoding="utf-8").splitlines()
        if line.startswith("#")
    }


def _in_sdist(relative: str) -> bool:
    shipped = {
        "README.md",
        check_dist.NOTICE,
        check_dist.SCHEMA,
        *check_dist.SCRIPTS,
        *check_dist.DEMO_FILES,
    }
    if relative in shipped or any(
        fnmatch.fnmatchcase(relative, pattern) for pattern in check_dist.SDIST_ALLOWED
    ):
        return True
    prefix = relative.rstrip("/") + "/"
    return any(name.startswith(prefix) for name in shipped)


def _links() -> list[tuple[str, str]]:
    links = []
    for document in DOCUMENTS:
        text = (ROOT / document).read_text(encoding="utf-8")
        text = re.sub(r"```.*?```", "", text, flags=re.DOTALL)
        links += [(document, target) for target in _LINK.findall(text)]
    return links


def test_documents_contain_relative_links() -> None:
    relative = [t for _, t in _links() if not t.startswith(("http://", "https://"))]
    assert len(relative) >= 20


def test_relative_links_resolve_in_the_checkout_and_the_sdist() -> None:
    for document, target in _links():
        if target.startswith(("http://", "https://")):
            continue
        path_part, _, anchor = target.partition("#")
        source = ROOT / document
        destination = (source.parent / path_part).resolve() if path_part else source
        assert destination.exists(), (document, target)
        relative = destination.relative_to(ROOT).as_posix()
        assert _in_sdist(relative), (document, target)
        if anchor and destination.suffix == ".md":
            assert anchor in _anchors(destination), (document, target)
