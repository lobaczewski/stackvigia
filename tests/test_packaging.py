"""Regression tests for the distribution checker, SARIF validator script and
the vendored schema notice. Archives are synthetic and built in memory from
the checkout's own files; no real secrets or transcripts are used."""

import hashlib
import importlib.util
import io
import json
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
        f"_infrapilot_{name}", ROOT / "scripts" / f"{name}.py"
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
DIST_INFO = f"infrapilot-{VERSION}.dist-info"
PREFIX = f"infrapilot-{VERSION}"


def _metadata(version: str = VERSION, extra: str = "") -> str:
    requirements = "".join(f"Requires-Dist: {r}\n" for r in PROJECT.dependencies)
    return (
        "Metadata-Version: 2.4\n"
        f"Name: {PROJECT.name}\n"
        f"Version: {version}\n"
        f"Requires-Python: {PROJECT.requires_python}\n"
        f"{requirements}{extra}"
    )


def _wheel(
    tmp_path: Path,
    *,
    extra: dict[str, bytes] | None = None,
    drop: set[str] = frozenset(),
    metadata: str | None = None,
    entry_points: str | None = None,
) -> Path:
    path = tmp_path / f"infrapilot-{VERSION}-py3-none-any.whl"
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
        ".gitignore",
        check_dist.SCHEMA,
        check_dist.NOTICE,
        *check_dist.SCRIPTS,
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
    assert PROJECT.name == "infrapilot"
    assert PROJECT.scripts == {"infrapilot": "infrapilot.cli:app"}
    assert "infrapilot/cli.py" in PROJECT.package_files
    assert "tests/test_packaging.py" in PROJECT.test_files


@pytest.mark.parametrize(
    ("member", "reason"),
    [
        ("session-ses_synthetic.md", "forbidden component"),
        ("2026-01-01-000000-claude-code-v1.txt", "forbidden component"),
        (".env", "forbidden component"),
        ("infrapilot/__pycache__/cli.cpython-314.pyc", "forbidden component"),
        (".venv/lib/site.py", "forbidden component"),
        ("tests/test_cli.py", "unexpected member"),
        ("schemas/sarif-schema-2.1.0.json", "unexpected member"),
        ("docs/DEMO.md", "unexpected member"),
        ("examples/findings/main.tf", "unexpected member"),
        ("infrapilot/examples/main.tf", "unexpected package files"),
        ("../escape.py", "parent-directory component"),
        ("/etc/synthetic", "absolute path"),
        ("infrapilot\\win.py", "backslash"),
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
        _wheel(tmp_path, drop={"infrapilot/reporting/sarif.py"}), PROJECT
    )
    assert any("missing package files" in error for error in errors), errors


def test_wheel_rejects_wrong_metadata_and_entry_point(tmp_path: Path) -> None:
    errors = check_dist.check_wheel(
        _wheel(
            tmp_path,
            metadata=_metadata(version="9.9.9", extra="Requires-Dist: requests\n"),
            entry_points="[console_scripts]\ninfrapilot = infrapilot.other:app\n",
        ),
        PROJECT,
    )
    assert any("Version is '9.9.9'" in error for error in errors), errors
    assert any("Requires-Dist" in error for error in errors), errors
    assert any("console scripts" in error for error in errors), errors


def test_wheel_rejects_symlink_member(tmp_path: Path) -> None:
    path = _wheel(tmp_path)
    with zipfile.ZipFile(path, "a") as archive:
        info = zipfile.ZipInfo("infrapilot/link.py")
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
        ("dist/infrapilot.whl", "forbidden component"),
        ("credentials.json", "forbidden component"),
        ("tests/fixtures/synthetic.pem", "forbidden component"),
        ("docs/extra.md", "unexpected member"),
        ("docs/DEMO.pt-BR.md", "unexpected member"),
        ("examples/notes.md", "unexpected member"),
        ("examples/findings/extra.tf", "unexpected member"),
        ("examples/secrets/main.tf", "unexpected member"),
        ("tests/sub/test_hidden.py", "unexpected member"),
        ("src/infrapilot/injected.py", "unexpected member"),
    ],
)
def test_sdist_rejects_unexpected_content(
    tmp_path: Path, member: str, reason: str
) -> None:
    errors = check_dist.check_sdist(
        _sdist(tmp_path, extra={member: b"synthetic placeholder"}), PROJECT
    )
    assert any(reason in error for error in errors), errors


@pytest.mark.parametrize(
    "required", [check_dist.SCHEMA, check_dist.NOTICE, "scripts/validate_sarif.py"]
)
def test_sdist_requires_schema_notice_and_scripts(
    tmp_path: Path, required: str
) -> None:
    errors = check_dist.check_sdist(_sdist(tmp_path, drop={required}), PROJECT)
    assert any("missing required files" in e and required in e for e in errors)


def test_sdist_rejects_modified_schema_or_notice(tmp_path: Path) -> None:
    errors = check_dist.check_sdist(
        _sdist(
            tmp_path,
            replace={check_dist.SCHEMA: b"{}", check_dist.NOTICE: b"changed"},
        ),
        PROJECT,
    )
    assert any(check_dist.SCHEMA in e and "differs" in e for e in errors), errors
    assert any(check_dist.NOTICE in e and "differs" in e for e in errors), errors


def test_sdist_rejects_unsafe_and_special_members(tmp_path: Path) -> None:
    link = tarfile.TarInfo(f"{PREFIX}/src/infrapilot/link.py")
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
    from infrapilot.analysis import AnalysisResult
    from infrapilot.discovery import DiscoveryResult
    from infrapilot.parsing import ParseBatchResult
    from infrapilot.reporting import SeverityThreshold, build_report, render_sarif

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
    tampered.write_bytes(validate_sarif.SCHEMA_PATH.read_bytes() + b"\n")

    with pytest.raises(SystemExit, match="schema hash mismatch"):
        validate_sarif.load_validator(tampered)


def test_validator_script_and_test_pin_the_same_schema_hash() -> None:
    from test_sarif_schema import SCHEMA_SHA256

    assert validate_sarif.SCHEMA_SHA256 == SCHEMA_SHA256
    assert (
        hashlib.sha256(validate_sarif.SCHEMA_PATH.read_bytes()).hexdigest()
        == SCHEMA_SHA256
    )


def test_notice_reproduces_the_full_oasis_notices() -> None:
    notice = (ROOT / check_dist.NOTICE).read_text(encoding="utf-8")

    for passage in (
        "Copyright © OASIS Open 2023. All Rights Reserved.",
        "provided that the above copyright notice and this section are included "
        "on all such copies and derivative works.",
        "The limited permissions granted above are perpetual and will not be "
        "revoked by OASIS or its successors or assigns.",
        "OASIS DISCLAIMS ALL WARRANTIES",
        "[OASIS requests that any OASIS Party",
        "[OASIS invites any party to contact the OASIS TC Administrator",
        "[OASIS takes no position regarding the validity or scope",
        "Please see https://www.oasis-open.org/policies-guidelines/trademark/",
        "https://github.com/oasis-tcs/sarif-spec/issues/583",
        validate_sarif.SCHEMA_SHA256,
    ):
        assert passage in notice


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
