"""Tests for deterministic file discovery and classification."""

import builtins
import errno
import os
from pathlib import Path

import pytest

from infrapilot.discovery import (
    DEFAULT_EXCLUDED_DIRECTORIES,
    Diagnostic,
    DiagnosticCode,
    DiagnosticSeverity,
    DiscoveryResult,
    FileKind,
    discover,
)


def _touch(path: Path) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.touch()
    return path


def _diagnostic(result: DiscoveryResult) -> Diagnostic:
    assert len(result.diagnostics) == 1
    return result.diagnostics[0]


@pytest.mark.parametrize(
    ("filename", "kind"),
    [
        ("main.tf", FileKind.TERRAFORM),
        ("deployment.yaml", FileKind.YAML_CANDIDATE),
        ("deployment.yml", FileKind.YAML_CANDIDATE),
    ],
)
def test_explicit_supported_file(filename: str, kind: FileKind, tmp_path: Path) -> None:
    path = _touch(tmp_path / filename)

    result = discover(path)

    assert result.files[0].path == path
    assert result.files[0].kind == kind
    assert result.diagnostics == ()


@pytest.mark.parametrize(
    "filename", ["main.tfvars", "main.tf.json", "README.md", "MAIN.TF"]
)
def test_explicit_unsupported_file(filename: str, tmp_path: Path) -> None:
    path = _touch(tmp_path / filename)

    result = discover(path)

    diagnostic = _diagnostic(result)
    assert result.files == ()
    assert diagnostic.code is DiagnosticCode.UNSUPPORTED_FILE_TYPE
    assert diagnostic.severity is DiagnosticSeverity.ERROR
    assert result.has_errors


def test_recursive_discovery_classifies_and_sorts_supported_files(
    tmp_path: Path,
) -> None:
    expected = [
        _touch(tmp_path / "a.tf"),
        _touch(tmp_path / "nested" / "b.yaml"),
        _touch(tmp_path / "nested" / "deeper" / "c.yml"),
        _touch(tmp_path / "z.tf"),
    ]
    for unsupported in [
        "ignored.txt",
        "ignored.tfvars",
        "ignored.tf.json",
        "ignored.yaml.j2",
        "ignored.TF",
        "extensionless",
    ]:
        _touch(tmp_path / unsupported)

    result = discover(tmp_path)

    assert [file.path for file in result.files] == expected
    assert [file.kind for file in result.files] == [
        FileKind.TERRAFORM,
        FileKind.YAML_CANDIDATE,
        FileKind.YAML_CANDIDATE,
        FileKind.TERRAFORM,
    ]
    assert result.diagnostics == ()


def test_discovery_does_not_open_or_parse_configuration_files(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    path = _touch(tmp_path / "invalid.yaml")
    path.write_text("not: [valid YAML", encoding="utf-8")

    def fail_open(*args: object, **kwargs: object) -> None:
        raise AssertionError("Discovery must not open configuration files")

    monkeypatch.setattr(builtins, "open", fail_open)

    result = discover(tmp_path)

    assert [file.path for file in result.files] == [path]
    assert result.files[0].kind is FileKind.YAML_CANDIDATE


def test_excluded_directories_are_pruned_at_every_depth(tmp_path: Path) -> None:
    visible = _touch(tmp_path / "visible.tf")
    also_visible = _touch(tmp_path / ".terraform.d" / "visible.yaml")
    for directory in DEFAULT_EXCLUDED_DIRECTORIES:
        _touch(tmp_path / directory / "ignored.tf")
        _touch(tmp_path / "nested" / directory / "ignored.yml")

    result = discover(tmp_path)

    assert [file.path for file in result.files] == sorted(
        [visible, also_visible], key=lambda path: path.as_posix()
    )
    assert result.diagnostics == ()


def test_explicitly_selected_excluded_directory_is_scanned(tmp_path: Path) -> None:
    root = tmp_path / ".terraform"
    path = _touch(root / "main.tf")

    result = discover(root)

    assert [file.path for file in result.files] == [path]
    assert result.diagnostics == ()


def test_nested_file_and_directory_symlinks_are_skipped(tmp_path: Path) -> None:
    root = tmp_path / "root"
    outside = tmp_path / "outside"
    visible = _touch(root / "main.tf")
    external_file = _touch(outside / "external.tf")
    _touch(outside / "nested" / "external.yaml")
    (root / "linked.tf").symlink_to(external_file)
    (root / "linked-directory").symlink_to(outside, target_is_directory=True)

    result = discover(root)

    assert [file.path for file in result.files] == [visible]
    assert result.diagnostics == ()


@pytest.mark.parametrize("target_kind", ["file", "directory"])
def test_explicit_symlink_is_rejected(target_kind: str, tmp_path: Path) -> None:
    if target_kind == "file":
        target = _touch(tmp_path / "target.tf")
    else:
        target = tmp_path / "target"
        target.mkdir()
    link = tmp_path / "input"
    link.symlink_to(target, target_is_directory=target_kind == "directory")

    result = discover(link)

    diagnostic = _diagnostic(result)
    assert result.files == ()
    assert diagnostic.code is DiagnosticCode.SYMLINK_NOT_FOLLOWED
    assert diagnostic.severity is DiagnosticSeverity.ERROR
    assert diagnostic.path == link


def test_symlink_in_intermediate_input_component_is_rejected(
    tmp_path: Path,
) -> None:
    target = tmp_path / "actual"
    _touch(target / "nested" / "main.tf")
    link = tmp_path / "linked"
    link.symlink_to(target, target_is_directory=True)

    result = discover(link / "nested" / "main.tf")

    diagnostic = _diagnostic(result)
    assert result.files == ()
    assert diagnostic.code is DiagnosticCode.SYMLINK_NOT_FOLLOWED
    assert diagnostic.path == link


def test_missing_path_returns_structured_error(tmp_path: Path) -> None:
    path = tmp_path / "missing"

    result = discover(path)

    diagnostic = _diagnostic(result)
    assert result.files == ()
    assert diagnostic.code is DiagnosticCode.PATH_NOT_FOUND
    assert diagnostic.severity is DiagnosticSeverity.ERROR
    assert diagnostic.path == path


def test_special_file_returns_structured_error(tmp_path: Path) -> None:
    if not hasattr(os, "mkfifo"):
        pytest.skip("FIFO files are not supported on this platform")
    path = tmp_path / "pipe"
    os.mkfifo(path)

    result = discover(path)

    diagnostic = _diagnostic(result)
    assert diagnostic.code is DiagnosticCode.UNSUPPORTED_PATH_TYPE
    assert diagnostic.severity is DiagnosticSeverity.ERROR


def test_unreadable_root_directory_is_fatal(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    original_scandir = os.scandir

    def deny_root(path: Path) -> object:
        if Path(path) == tmp_path:
            raise PermissionError(errno.EACCES, os.strerror(errno.EACCES))
        return original_scandir(path)

    monkeypatch.setattr(os, "scandir", deny_root)

    result = discover(tmp_path)

    diagnostic = _diagnostic(result)
    assert diagnostic.code is DiagnosticCode.PERMISSION_DENIED
    assert diagnostic.severity is DiagnosticSeverity.ERROR
    assert result.has_errors
    assert not result.is_partial


def test_unreadable_nested_directory_returns_partial_results(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    visible = _touch(tmp_path / "main.tf")
    blocked = tmp_path / "blocked"
    _touch(blocked / "hidden.yaml")
    original_scandir = os.scandir

    def deny_blocked(path: Path) -> object:
        if Path(path) == blocked:
            raise PermissionError(errno.EACCES, os.strerror(errno.EACCES))
        return original_scandir(path)

    monkeypatch.setattr(os, "scandir", deny_blocked)

    result = discover(tmp_path)

    diagnostic = _diagnostic(result)
    assert [file.path for file in result.files] == [visible]
    assert diagnostic.code is DiagnosticCode.PERMISSION_DENIED
    assert diagnostic.severity is DiagnosticSeverity.WARNING
    assert diagnostic.path == blocked
    assert result.is_partial
    assert not result.has_errors


def test_nested_filesystem_error_returns_partial_results(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    blocked = tmp_path / "broken"
    blocked.mkdir()
    original_scandir = os.scandir

    def fail_broken(path: Path) -> object:
        if Path(path) == blocked:
            raise OSError(errno.EIO, os.strerror(errno.EIO))
        return original_scandir(path)

    monkeypatch.setattr(os, "scandir", fail_broken)

    result = discover(tmp_path)

    diagnostic = _diagnostic(result)
    assert diagnostic.code is DiagnosticCode.FILESYSTEM_ERROR
    assert diagnostic.severity is DiagnosticSeverity.WARNING
    assert result.is_partial


def test_result_and_diagnostic_order_is_deterministic(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    expected = [
        _touch(tmp_path / "z.tf"),
        _touch(tmp_path / "a.yaml"),
        _touch(tmp_path / "middle" / "b.yml"),
    ]
    blocked = [tmp_path / "z-blocked", tmp_path / "a-blocked"]
    for directory in blocked:
        directory.mkdir()
    original_scandir = os.scandir

    def deny_blocked(path: Path) -> object:
        if Path(path) in blocked:
            raise PermissionError(errno.EACCES, os.strerror(errno.EACCES))
        return original_scandir(path)

    monkeypatch.setattr(os, "scandir", deny_blocked)

    first = discover(tmp_path)
    second = discover(tmp_path)

    assert first == second
    assert [file.path for file in first.files] == sorted(
        expected, key=lambda path: path.as_posix()
    )
    assert [diagnostic.path for diagnostic in first.diagnostics] == sorted(
        blocked, key=lambda path: path.as_posix()
    )


def test_empty_directory_is_complete_and_empty(tmp_path: Path) -> None:
    result = discover(tmp_path)

    assert result.files == ()
    assert result.diagnostics == ()
    assert not result.has_errors
    assert not result.is_partial
