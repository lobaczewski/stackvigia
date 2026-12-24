"""Regression tests for the distribution checker and SARIF validator script.
Archives are synthetic and built in memory from the checkout's own files; no
real secrets or transcripts are used."""

import hashlib
import importlib.util
import io
import json
import re
import subprocess
import sys
import tarfile
import tomllib
import zipfile
from pathlib import Path
from types import ModuleType

import pytest

ROOT = Path(__file__).resolve().parent.parent


def _load_script(name: str) -> ModuleType:
    spec = importlib.util.spec_from_file_location(
        f"_stackvigia_{name}", ROOT / "scripts" / f"{name}.py"
    )
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


check_dist = _load_script("check_dist")
validate_sarif = _load_script("validate_sarif")
PROJECT = check_dist.load_project(ROOT)
VERSION = PROJECT.version
DIST_INFO = f"stackvigia-{VERSION}.dist-info"
PREFIX = f"stackvigia-{VERSION}"
PROJECT_DIRECTORIES = ("src", "tests", "scripts", "docs", "examples", "ci", ".github")


def _metadata(
    version: str = VERSION,
    extra: str = "",
    *,
    license_expression: str = "License-Expression: MIT\n",
    metadata_version: str = "2.4",
) -> str:
    requirements = "".join(f"Requires-Dist: {r}\n" for r in PROJECT.dependencies)
    licenses = "".join(f"License-File: {name}\n" for name in PROJECT.license_files)
    return (
        f"Metadata-Version: {metadata_version}\n"
        f"Name: {PROJECT.name}\n"
        f"Version: {version}\n"
        f"Requires-Python: {PROJECT.requires_python}\n"
        f"{license_expression}{licenses}{requirements}{extra}"
    )


def _wheel(
    tmp_path: Path,
    *,
    extra: dict[str, bytes] | None = None,
    drop: set[str] = frozenset(),
    metadata: str | None = None,
    entry_points: str | None = None,
) -> Path:
    path = tmp_path / f"stackvigia-{VERSION}-py3-none-any.whl"
    members: dict[str, bytes] = {
        name: (ROOT / "src" / name).read_bytes() for name in PROJECT.package_files
    }
    members[f"{DIST_INFO}/METADATA"] = (metadata or _metadata()).encode()
    members[f"{DIST_INFO}/WHEEL"] = b"Wheel-Version: 1.0\n"
    scripts = "".join(f"{k} = {v}\n" for k, v in PROJECT.scripts.items())
    members[f"{DIST_INFO}/entry_points.txt"] = (
        entry_points or f"[console_scripts]\n{scripts}"
    ).encode()
    members[f"{DIST_INFO}/RECORD"] = b""
    for name in PROJECT.license_files:
        members[f"{DIST_INFO}/licenses/{name}"] = (ROOT / name).read_bytes()
    members.update(extra or {})
    with zipfile.ZipFile(path, "w") as archive:
        for name, content in members.items():
            if name not in drop:
                archive.writestr(name, content)
    return path


def _sdist_members() -> dict[str, bytes]:
    names = {
        "pyproject.toml",
        "README.md",
        "LICENSE",
        ".gitignore",
        *check_dist.SCRIPTS,
        *check_dist.TOOLING_FILES,
        *check_dist.DEMO_FILES,
        *(f"src/{name}" for name in PROJECT.package_files),
        *PROJECT.test_files,
        *(
            path.relative_to(ROOT).as_posix()
            for path in (ROOT / "tests" / "fixtures").rglob("*")
            if path.is_file()
        ),
    }
    members = {name: (ROOT / name).read_bytes() for name in names}
    members["PKG-INFO"] = _metadata().encode()
    return members


def _sdist(
    tmp_path: Path,
    *,
    extra: dict[str, bytes] | None = None,
    drop: set[str] = frozenset(),
    replace: dict[str, bytes] | None = None,
    raw: list[tarfile.TarInfo] | None = None,
) -> Path:
    path = tmp_path / f"{PREFIX}.tar.gz"
    members = _sdist_members()
    members.update(replace or {})
    members.update(extra or {})
    with tarfile.open(path, "w:gz") as archive:
        for name, content in sorted(members.items()):
            if name in drop:
                continue
            info = tarfile.TarInfo(f"{PREFIX}/{name}")
            info.size = len(content)
            archive.addfile(info, io.BytesIO(content))
        for info in raw or []:
            archive.addfile(info)
    return path


def test_synthetic_distributions_pass(tmp_path: Path) -> None:
    assert check_dist.check_wheel(_wheel(tmp_path), PROJECT) == []
    assert check_dist.check_sdist(_sdist(tmp_path), PROJECT) == []


def test_project_metadata_comes_from_pyproject() -> None:
    assert PROJECT.name == "stackvigia"
    assert PROJECT.scripts == {"stackvigia": "stackvigia.cli:app"}
    assert "stackvigia/cli.py" in PROJECT.package_files
    assert "tests/test_packaging.py" in PROJECT.test_files


@pytest.mark.parametrize(
    ("member", "reason"),
    [
        ("session-ses_synthetic.md", "forbidden component"),
        ("2026-01-01-000000-claude-code-v1.txt", "forbidden component"),
        (".env", "forbidden component"),
        ("stackvigia/__pycache__/cli.cpython-314.pyc", "forbidden component"),
        (".venv/lib/site.py", "forbidden component"),
        ("tests/test_cli.py", "unexpected member"),
        ("schemas/sarif-schema-2.1.0.json", "forbidden component"),
        ("2026-01-01-000000-synthetic-export.txt", "forbidden component"),
        ("docs/DEMO.md", "unexpected member"),
        ("examples/findings/main.tf", "unexpected member"),
        ("stackvigia/examples/main.tf", "unexpected package files"),
        (f"{DIST_INFO}/licenses/tests/schemas/NOTICE.md", "unexpected member"),
        (f"{DIST_INFO}/notes.txt", "unexpected member"),
        (f"{DIST_INFO}/LICENSE", "unexpected member"),
        (f"{DIST_INFO}/licenses/COPYING", "unexpected member"),
        ("other-1.0.dist-info/METADATA", "unexpected member"),
        ("LICENSE", "unexpected member"),
        ("ci/pip-bootstrap.txt", "unexpected member"),
        ("../escape.py", "parent-directory component"),
        ("/etc/synthetic", "absolute path"),
        ("stackvigia\\win.py", "backslash"),
    ],
)
def test_wheel_rejects_unexpected_content(
    tmp_path: Path, member: str, reason: str
) -> None:
    errors = check_dist.check_wheel(
        _wheel(tmp_path, extra={member: b"synthetic placeholder"}), PROJECT
    )
    assert any(reason in error for error in errors), errors


def test_wheel_rejects_missing_package_file(tmp_path: Path) -> None:
    errors = check_dist.check_wheel(
        _wheel(tmp_path, drop={"stackvigia/reporting/sarif.py"}), PROJECT
    )
    assert any("missing package files" in error for error in errors), errors


def test_wheel_rejects_wrong_metadata_and_entry_point(tmp_path: Path) -> None:
    errors = check_dist.check_wheel(
        _wheel(
            tmp_path,
            metadata=_metadata(version="9.9.9", extra="Requires-Dist: requests\n"),
            entry_points="[console_scripts]\nstackvigia = stackvigia.other:app\n",
        ),
        PROJECT,
    )
    assert any("Version is '9.9.9'" in error for error in errors), errors
    assert any("Requires-Dist" in error for error in errors), errors
    assert any("console scripts" in error for error in errors), errors


def test_wheel_rejects_symlink_member(tmp_path: Path) -> None:
    path = _wheel(tmp_path)
    with zipfile.ZipFile(path, "a") as archive:
        info = zipfile.ZipInfo("stackvigia/link.py")
        info.external_attr = (0o120777) << 16
        archive.writestr(info, "cli.py")
    errors = check_dist.check_wheel(path, PROJECT)
    assert any("symbolic link" in error for error in errors), errors


@pytest.mark.parametrize(
    ("member", "reason"),
    [
        ("session-ses_synthetic.md", "forbidden component"),
        ("notes/2026-01-01-000000-claude-code-v1.txt", "forbidden component"),
        (".env.local", "forbidden component"),
        ("tests/__pycache__/test_cli.cpython-314.pyc", "forbidden component"),
        ("dist/stackvigia.whl", "forbidden component"),
        ("credentials.json", "forbidden component"),
        ("tests/fixtures/synthetic.pem", "forbidden component"),
        ("2026-01-01-000000-synthetic-export.txt", "forbidden component"),
        ("tests/schemas/sarif-schema-2.1.0.json", "forbidden component"),
        ("tests/fixtures/SARIF-Schema.json", "forbidden component"),
        ("tests/.sarif-fixture-abc123", "forbidden component"),
        ("tests/schemas/NOTICE.md", "unexpected member"),
        ("tests/schemas/fixture.zip", "unexpected member"),
        ("docs/extra.md", "unexpected member"),
        ("docs/LICENSE", "unexpected member"),
        ("ci/other.txt", "unexpected member"),
        ("docs/DEMO.pt-BR.md", "unexpected member"),
        ("examples/notes.md", "unexpected member"),
        ("examples/findings/extra.tf", "unexpected member"),
        ("examples/secrets/main.tf", "unexpected member"),
        ("tests/sub/test_hidden.py", "unexpected member"),
        ("src/stackvigia/injected.py", "unexpected member"),
    ],
)
def test_sdist_rejects_unexpected_content(
    tmp_path: Path, member: str, reason: str
) -> None:
    errors = check_dist.check_sdist(
        _sdist(tmp_path, extra={member: b"synthetic placeholder"}), PROJECT
    )
    assert any(reason in error for error in errors), errors


@pytest.mark.parametrize("required", [*check_dist.SCRIPTS, *check_dist.TOOLING_FILES])
def test_sdist_requires_scripts_and_tooling(tmp_path: Path, required: str) -> None:
    errors = check_dist.check_sdist(_sdist(tmp_path, drop={required}), PROJECT)
    assert any("missing required files" in e and required in e for e in errors)


def test_archives_reject_the_official_schema_under_any_name(tmp_path: Path) -> None:
    schema = validate_sarif.read_schema()
    wheel = check_dist.check_wheel(
        _wheel(tmp_path, extra={"stackvigia/cli.py": schema}), PROJECT
    )
    sdist = check_dist.check_sdist(
        _sdist(tmp_path, replace={"tests/fixtures/yaml/merge.yaml": schema}), PROJECT
    )

    assert "wheel: 'stackvigia/cli.py': third-party OASIS content" in wheel, wheel
    assert (
        "sdist: 'tests/fixtures/yaml/merge.yaml': third-party OASIS content" in sdist
    ), sdist


def test_archives_reject_every_pinned_third_party_file(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    assert len(check_dist.VENDORED) == 3  # The schema and two former notices.
    assert check_dist.VENDORED[112768] == validate_sarif.SCHEMA_SHA256

    content = b"synthetic stand-in for a former notice"
    digest = hashlib.sha256(content).hexdigest()
    monkeypatch.setitem(check_dist.VENDORED, len(content), digest)
    wheel = _wheel(tmp_path, extra={f"{DIST_INFO}/licenses/NOTICE": content})
    sdist = _sdist(tmp_path, extra={"docs/NOTICE.md": content})

    for errors in (
        check_dist.check_wheel(wheel, PROJECT),
        check_dist.check_sdist(sdist, PROJECT),
    ):
        assert any("third-party OASIS content" in e for e in errors), errors


def test_checkout_contains_no_third_party_oasis_files() -> None:
    copies = [
        path.relative_to(ROOT).as_posix()
        for directory in PROJECT_DIRECTORIES
        for path in (ROOT / directory).rglob("*")
        if path.is_file() and check_dist.is_vendored(path.read_bytes())
    ]
    assert copies == []
    assert not (ROOT / "tests" / "schemas").exists()


def test_sdist_rejects_unsafe_and_special_members(tmp_path: Path) -> None:
    link = tarfile.TarInfo(f"{PREFIX}/src/stackvigia/link.py")
    link.type = tarfile.SYMTYPE
    link.linkname = "/etc/passwd"
    escape = tarfile.TarInfo(f"{PREFIX}/../escape.py")
    outside = tarfile.TarInfo("other-root/README.md")
    errors = check_dist.check_sdist(
        _sdist(tmp_path, raw=[link, escape, outside]), PROJECT
    )
    assert any("non-regular member" in error for error in errors), errors
    assert any("parent-directory component" in error for error in errors), errors
    assert any("outside" in error for error in errors), errors


def test_main_requires_exactly_one_nonempty_archive_each(tmp_path: Path) -> None:
    _wheel(tmp_path)
    (tmp_path / f"{PREFIX}.tar.gz").write_bytes(b"")
    assert check_dist.main([str(tmp_path), "--project-root", str(ROOT)]) == 1


def test_validate_sarif_script_accepts_valid_and_rejects_invalid(
    tmp_path: Path,
) -> None:
    from stackvigia.analysis import AnalysisResult
    from stackvigia.discovery import DiscoveryResult
    from stackvigia.parsing import ParseBatchResult
    from stackvigia.reporting import SeverityThreshold, build_report, render_sarif

    valid = tmp_path / "valid.sarif"
    valid.write_text(
        render_sarif(
            build_report(
                DiscoveryResult(root=Path(".")),
                ParseBatchResult(),
                AnalysisResult(),
                threshold=SeverityThreshold.LOW,
            )
        ),
        encoding="utf-8",
    )
    log = json.loads(valid.read_text(encoding="utf-8"))
    del log["version"]
    invalid = tmp_path / "invalid.sarif"
    invalid.write_text(json.dumps(log), encoding="utf-8")
    script = ROOT / "scripts" / "validate_sarif.py"

    ok = subprocess.run(
        [sys.executable, str(script), str(valid)], capture_output=True, text=True
    )
    bad = subprocess.run(
        [sys.executable, str(script), str(invalid)], capture_output=True, text=True
    )

    assert ok.returncode == 0, ok.stderr
    assert "valid:" in ok.stdout
    assert bad.returncode == 1
    assert "'version' is a required property" in bad.stderr


def test_validate_sarif_refuses_a_schema_with_the_wrong_hash(tmp_path: Path) -> None:
    tampered = tmp_path / "schema.json"
    tampered.write_bytes(validate_sarif.read_schema() + b"\n")

    with pytest.raises(SystemExit, match="schema hash mismatch"):
        validate_sarif.load_validator(tampered)


@pytest.mark.parametrize(
    ("value", "message"),
    [
        (None, "STACKVIGIA_SARIF_SCHEMA is not set"),
        ("", "STACKVIGIA_SARIF_SCHEMA is not set"),
        ("relative.json", "must be an absolute path"),
        ("{tmp}/missing.json", "not found or not a file"),
        ("{tmp}", "not found or not a file"),
        ("{tmp}/wrong.json", "schema hash mismatch"),
    ],
)
def test_validate_sarif_fails_with_instructions_without_the_exact_schema(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, value: str | None, message: str
) -> None:
    (tmp_path / "wrong.json").write_text("{}", encoding="utf-8")
    if value is None:
        monkeypatch.delenv(validate_sarif.SCHEMA_ENV, raising=False)
    else:
        monkeypatch.setenv(
            validate_sarif.SCHEMA_ENV, value.replace("{tmp}", str(tmp_path))
        )

    result = subprocess.run(
        [sys.executable, str(ROOT / "scripts" / "validate_sarif.py"), "any.sarif"],
        capture_output=True,
        text=True,
    )

    assert result.returncode == 1
    assert message in result.stderr
    assert "scripts/fetch_sarif_schema.py --output" in result.stderr
    assert validate_sarif.SCHEMA_SHA256 in result.stderr


def test_validator_script_and_test_pin_the_same_schema_hash() -> None:
    from test_sarif_schema import SCHEMA_SHA256

    assert validate_sarif.SCHEMA_SHA256 == SCHEMA_SHA256
    assert hashlib.sha256(validate_sarif.read_schema()).hexdigest() == SCHEMA_SHA256


def test_smoke_script_strips_ansi_like_the_test_helper() -> None:
    from clitext import _ANSI_ESCAPE, strip_ansi

    smoke = _load_script("smoke_installed")
    styled = "\x1b[1;36m-\x1b[0m\x1b[1;36m-fail\x1b[0m\x1b[1;36m-on\x1b[0m"

    assert smoke._ANSI_ESCAPE.pattern == _ANSI_ESCAPE.pattern
    assert "--fail-on" not in styled
    assert smoke.strip_ansi(styled) == strip_ansi(styled) == "--fail-on"
    assert "--format" not in smoke.strip_ansi(styled)


@pytest.mark.parametrize(
    "required",
    ["docs/DEMO.md", "docs/QUICKSTART.pt-BR.md", "examples/findings/main.tf"],
)
def test_sdist_requires_demo_documents_and_examples(
    tmp_path: Path, required: str
) -> None:
    errors = check_dist.check_sdist(_sdist(tmp_path, drop={required}), PROJECT)
    assert any("missing required files" in e and required in e for e in errors), errors


def test_sdist_rejects_a_modified_example(tmp_path: Path) -> None:
    errors = check_dist.check_sdist(
        _sdist(tmp_path, replace={"examples/clean/main.tf": b"changed"}), PROJECT
    )
    assert any("examples/clean/main.tf" in e and "differs" in e for e in errors), errors


def test_demo_file_list_matches_checkout_and_pyproject() -> None:
    on_disk = {
        path.relative_to(ROOT).as_posix()
        for directory in ("docs", "examples")
        for path in (ROOT / directory).rglob("*")
        if path.is_file() and "__pycache__" not in path.parts
    }
    assert set(check_dist.DEMO_FILES) == on_disk
    assert len(check_dist.DEMO_FILES) == len(set(check_dist.DEMO_FILES))

    pyproject = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    only_include = pyproject["tool"]["hatch"]["build"]["targets"]["sdist"][
        "only-include"
    ]
    listed = [entry for entry in only_include if entry.startswith(("docs", "examples"))]
    assert sorted(listed) == sorted(check_dist.DEMO_FILES)


# --- license files and naming --------------------------------------------------


def test_license_is_mit_for_the_author_without_contact_details() -> None:
    text = (ROOT / "LICENSE").read_text(encoding="utf-8")

    assert text.startswith(
        "MIT License\n\nCopyright (c) 2026 Alexandre Garcia\n\n"
        "Permission is hereby granted, free of charge,"
    )
    assert 'THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY' in text
    assert "@" not in text


def test_pyproject_declares_the_mit_expression_and_license_file() -> None:
    pyproject = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))

    assert PROJECT.license_expression == "MIT"
    assert PROJECT.license_files == ("LICENSE",)
    assert not any(
        classifier.startswith("License ::")
        for classifier in pyproject["project"].get("classifiers", ())
    )


def test_wheel_requires_an_unmodified_license(tmp_path: Path) -> None:
    member = f"{DIST_INFO}/licenses/LICENSE"

    missing = check_dist.check_wheel(_wheel(tmp_path, drop={member}), PROJECT)
    changed = check_dist.check_wheel(
        _wheel(tmp_path, extra={member: b"changed"}), PROJECT
    )

    assert any("missing" in e and member in e for e in missing), missing
    assert any("differs" in e and member in e for e in changed), changed


def test_sdist_requires_an_unmodified_license(tmp_path: Path) -> None:
    missing = check_dist.check_sdist(_sdist(tmp_path, drop={"LICENSE"}), PROJECT)
    changed = check_dist.check_sdist(
        _sdist(tmp_path, replace={"LICENSE": b"changed"}), PROJECT
    )

    assert any("missing required files" in e and "LICENSE" in e for e in missing)
    assert any("LICENSE differs" in e for e in changed), changed


@pytest.mark.parametrize(
    ("changes", "reason"),
    [
        ({"license_expression": ""}, "License-Expression is []"),
        (
            {"license_expression": "License-Expression: Apache-2.0\n"},
            "License-Expression is ['Apache-2.0']",
        ),
        (
            {"extra": "License-Expression: MIT\n"},
            "License-Expression is ['MIT', 'MIT']",
        ),
        ({"metadata_version": "2.3"}, "Metadata-Version '2.3'"),
        ({"extra": "License: MIT\n"}, "deprecated License field"),
        (
            {"extra": "Classifier: License :: OSI Approved :: MIT License\n"},
            "deprecated license classifier",
        ),
    ],
)
def test_archives_reject_missing_wrong_or_contradictory_license_metadata(
    tmp_path: Path, changes: dict[str, str], reason: str
) -> None:
    metadata = _metadata(**changes)
    wheel = check_dist.check_wheel(_wheel(tmp_path, metadata=metadata), PROJECT)
    sdist = check_dist.check_sdist(
        _sdist(tmp_path, replace={"PKG-INFO": metadata.encode()}), PROJECT
    )

    assert any(reason in e for e in wheel), wheel
    assert any(reason in e for e in sdist), sdist


@pytest.mark.parametrize("line", ["", 'license = {text = "MIT"}\n'])
def test_checker_rejects_a_pyproject_without_a_license_expression(
    tmp_path: Path, line: str
) -> None:
    text = (ROOT / "pyproject.toml").read_text(encoding="utf-8")
    assert text.count('license = "MIT"\n') == 1
    (tmp_path / "pyproject.toml").write_text(
        text.replace('license = "MIT"\n', line), encoding="utf-8"
    )
    project = check_dist.load_project(tmp_path)

    errors = check_dist.check_metadata(
        _metadata(license_expression=""), project, "wheel"
    )

    assert any("declares no SPDX license expression" in e for e in errors), errors


def test_pip_bootstrap_pins_one_version_by_full_hash() -> None:
    lines = (ROOT / "ci" / "pip-bootstrap.txt").read_text(encoding="utf-8").splitlines()
    requirement = " ".join(
        line.removesuffix("\\").strip()
        for line in lines
        if line.strip() and not line.startswith("#")
    )

    assert re.fullmatch(r"pip==\d+(\.\d+)+ +--hash=sha256:[0-9a-f]{64}", requirement), (
        requirement
    )


def test_wheel_rejects_undeclared_license_file_metadata(tmp_path: Path) -> None:
    metadata = _metadata(extra="License-File: OTHER\n")
    errors = check_dist.check_wheel(_wheel(tmp_path, metadata=metadata), PROJECT)
    assert any("License-File" in error for error in errors), errors


def test_project_files_use_only_the_current_name() -> None:
    former = "infra" + "pilot"  # Split so this file does not match itself.
    paths = [ROOT / "README.md", ROOT / "LICENSE", ROOT / "pyproject.toml"]
    for directory in PROJECT_DIRECTORIES:
        paths += (
            path
            for path in (ROOT / directory).rglob("*")
            if path.is_file() and "__pycache__" not in path.parts
        )

    stale = [
        path.relative_to(ROOT).as_posix()
        for path in paths
        if former in path.relative_to(ROOT).as_posix().lower()
        or former in path.read_text(encoding="utf-8").lower()
    ]
    assert stale == []
