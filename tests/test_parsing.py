"""Tests for safe file access and independent batch parsing."""

import os
import socket
import subprocess
from pathlib import Path

import pytest

from stackvigia.discovery import DiscoveredFile, FileKind
from stackvigia.parsing import (
    ParseDiagnosticCode,
    ParseLimits,
    parse_file,
    parse_files,
)

FIXTURES = Path(__file__).parent / "fixtures"


def _discovered(path: Path, kind: FileKind | None = None) -> DiscoveredFile:
    if kind is None:
        kind = FileKind.TERRAFORM if path.suffix == ".tf" else FileKind.YAML_CANDIDATE
    return DiscoveredFile(path=path, kind=kind)


def test_batch_continues_after_individual_file_failure(tmp_path: Path) -> None:
    valid = tmp_path / "a.tf"
    valid.write_text("locals { image = var.image }\n", encoding="utf-8")
    malformed = tmp_path / "b.yaml"
    malformed.write_text("broken: [yaml\n", encoding="utf-8")
    unrelated = tmp_path / "c.yaml"
    unrelated.write_text("name: synthetic\n", encoding="utf-8")

    result = parse_files([_discovered(path) for path in (unrelated, malformed, valid)])

    assert [file.path for file in result.files] == [valid, malformed, unrelated]
    assert result.parsed_count == 2
    assert result.is_partial
    assert len(result.diagnostics) == 1
    assert result.diagnostics[0].code is ParseDiagnosticCode.INVALID_YAML
    assert result.files[0].terraform is not None
    assert result.files[2].succeeded


def test_repeated_and_shuffled_batch_results_are_deterministic(tmp_path: Path) -> None:
    terraform = tmp_path / "main.tf"
    terraform.write_text("locals { value = var.value }\n", encoding="utf-8")
    yaml = tmp_path / "other.yaml"
    yaml.write_text("name: synthetic\n", encoding="utf-8")
    files = [_discovered(terraform), _discovered(yaml)]

    first = parse_files(files)
    second = parse_files(reversed(files))

    assert first == second
    assert first.diagnostics == second.diagnostics


def test_invalid_utf8_is_graceful(tmp_path: Path) -> None:
    path = tmp_path / "invalid.yaml"
    path.write_bytes(b"name: \xff\n")

    result = parse_file(_discovered(path))

    assert not result.succeeded
    assert result.diagnostics[0].code is ParseDiagnosticCode.INVALID_ENCODING


def test_utf8_bom_is_accepted(tmp_path: Path) -> None:
    path = tmp_path / "bom.yaml"
    path.write_bytes(b"\xef\xbb\xbfname: synthetic\n")

    result = parse_file(_discovered(path))

    assert result.succeeded
    assert result.yaml_documents[0].value == {"name": "synthetic"}


def test_oversized_file_is_rejected_before_parsing(tmp_path: Path) -> None:
    path = tmp_path / "large.tf"
    path.write_bytes(b"12345")

    result = parse_file(_discovered(path), limits=ParseLimits(max_file_bytes=4))

    assert not result.succeeded
    assert result.diagnostics[0].code is ParseDiagnosticCode.FILE_TOO_LARGE


def test_read_detects_growth_beyond_limit(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    path = tmp_path / "growing.tf"
    path.write_bytes(b"12345")
    original_fstat = os.fstat

    def zero_size(descriptor: int) -> os.stat_result:
        fields = list(original_fstat(descriptor))
        fields[6] = 0
        return os.stat_result(fields)

    monkeypatch.setattr("stackvigia.parsing.service.os.fstat", zero_size)

    result = parse_file(_discovered(path), limits=ParseLimits(max_file_bytes=4))

    assert not result.succeeded
    assert result.diagnostics[0].code is ParseDiagnosticCode.FILE_TOO_LARGE


def test_missing_file_returns_structured_warning(tmp_path: Path) -> None:
    result = parse_file(_discovered(tmp_path / "missing.tf"))

    assert not result.succeeded
    assert result.diagnostics[0].code is ParseDiagnosticCode.PATH_NOT_FOUND


def test_unreadable_file_returns_structured_warning(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    path = tmp_path / "blocked.tf"
    path.touch()
    original_open = os.open

    def deny(target: str | Path, flags: int) -> int:
        if Path(target) == path:
            raise PermissionError()
        return original_open(target, flags)

    monkeypatch.setattr("stackvigia.parsing.service.os.open", deny)

    result = parse_file(_discovered(path))

    assert not result.succeeded
    assert result.diagnostics[0].code is ParseDiagnosticCode.PERMISSION_DENIED


def test_explicit_symlink_is_rejected_at_parse_time(tmp_path: Path) -> None:
    target = tmp_path / "target.tf"
    target.touch()
    link = tmp_path / "linked.tf"
    link.symlink_to(target)

    result = parse_file(_discovered(link))

    assert not result.succeeded
    assert result.diagnostics[0].code is ParseDiagnosticCode.SYMLINK_NOT_FOLLOWED
    assert result.diagnostics[0].path == link


def test_intermediate_symlink_is_rechecked_at_parse_time(tmp_path: Path) -> None:
    actual = tmp_path / "actual"
    actual.mkdir()
    path = actual / "main.tf"
    path.touch()
    link = tmp_path / "linked"
    link.symlink_to(actual, target_is_directory=True)

    result = parse_file(_discovered(link / "main.tf"))

    assert not result.succeeded
    assert result.diagnostics[0].code is ParseDiagnosticCode.SYMLINK_NOT_FOLLOWED
    assert result.diagnostics[0].path == link


def test_nonregular_file_is_rejected_before_open(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    if not hasattr(os, "mkfifo"):
        pytest.skip("FIFO files are not supported on this platform")
    path = tmp_path / "pipe.tf"
    os.mkfifo(path)

    def fail_open(*args: object, **kwargs: object) -> None:
        raise AssertionError("A path rejected by lstat must not be opened")

    monkeypatch.setattr("stackvigia.parsing.service.os.open", fail_open)

    result = parse_file(_discovered(path))

    assert not result.succeeded
    assert result.diagnostics[0].code is ParseDiagnosticCode.UNSUPPORTED_PATH_TYPE


def test_open_uses_nofollow_and_nonblock_where_supported(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    path = tmp_path / "main.tf"
    path.touch()
    original_open = os.open
    captured_flags: list[int] = []

    def capture(target: str | Path, flags: int) -> int:
        captured_flags.append(flags)
        return original_open(target, flags)

    monkeypatch.setattr("stackvigia.parsing.service.os.open", capture)

    result = parse_file(_discovered(path))

    assert result.succeeded
    assert len(captured_flags) == 1
    if hasattr(os, "O_NOFOLLOW"):
        assert captured_flags[0] & os.O_NOFOLLOW
    if hasattr(os, "O_NONBLOCK"):
        assert captured_flags[0] & os.O_NONBLOCK


def test_file_identity_change_during_open_is_rejected(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    path = tmp_path / "main.tf"
    path.touch()
    original_fstat = os.fstat

    def changed_identity(descriptor: int) -> os.stat_result:
        fields = list(original_fstat(descriptor))
        fields[1] += 1
        return os.stat_result(fields)

    monkeypatch.setattr("stackvigia.parsing.service.os.fstat", changed_identity)

    result = parse_file(_discovered(path))

    assert not result.succeeded
    assert result.diagnostics[0].code is ParseDiagnosticCode.FILESYSTEM_ERROR


def test_parsing_does_not_use_network_or_subprocesses(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def fail(*args: object, **kwargs: object) -> None:
        raise AssertionError("External execution or network access is forbidden")

    monkeypatch.setattr(socket, "create_connection", fail)
    monkeypatch.setattr(subprocess, "run", fail)
    monkeypatch.setattr(subprocess, "Popen", fail)
    terraform = FIXTURES / "terraform" / "valid.tf"
    kubernetes = FIXTURES / "kubernetes" / "valid.yaml"

    result = parse_files([_discovered(terraform), _discovered(kubernetes)])

    assert result.parsed_count == 2
    assert not result.is_partial
    assert len(result.resources) == 2
