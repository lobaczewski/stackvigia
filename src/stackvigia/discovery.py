"""Deterministic, suffix-based configuration file discovery."""

import os
import stat
from dataclasses import dataclass
from enum import StrEnum
from pathlib import Path
from typing import Final

DEFAULT_EXCLUDED_DIRECTORIES: Final = frozenset(
    {".git", ".terraform", ".venv", "node_modules"}
)


class FileKind(StrEnum):
    """Configuration file kinds recognized without reading file contents."""

    TERRAFORM = "terraform"
    YAML_CANDIDATE = "yaml-candidate"


class DiagnosticSeverity(StrEnum):
    """Severity of a discovery diagnostic."""

    WARNING = "warning"
    ERROR = "error"


class DiagnosticCode(StrEnum):
    """Stable codes for discovery failures."""

    PATH_NOT_FOUND = "PATH_NOT_FOUND"
    PERMISSION_DENIED = "PERMISSION_DENIED"
    UNSUPPORTED_FILE_TYPE = "UNSUPPORTED_FILE_TYPE"
    UNSUPPORTED_PATH_TYPE = "UNSUPPORTED_PATH_TYPE"
    SYMLINK_NOT_FOLLOWED = "SYMLINK_NOT_FOLLOWED"
    FILESYSTEM_ERROR = "FILESYSTEM_ERROR"


@dataclass(frozen=True, slots=True)
class DiscoveredFile:
    """A supported regular file discovered on disk."""

    path: Path
    kind: FileKind


@dataclass(frozen=True, slots=True)
class Diagnostic:
    """A structured filesystem or input diagnostic."""

    code: DiagnosticCode
    severity: DiagnosticSeverity
    path: Path
    message: str


@dataclass(frozen=True, slots=True)
class DiscoveryResult:
    """Immutable discovery output, sorted by path for deterministic consumers."""

    root: Path
    files: tuple[DiscoveredFile, ...] = ()
    diagnostics: tuple[Diagnostic, ...] = ()

    @property
    def has_errors(self) -> bool:
        """Return whether discovery encountered a fatal input error."""
        return any(
            diagnostic.severity is DiagnosticSeverity.ERROR
            for diagnostic in self.diagnostics
        )

    @property
    def is_partial(self) -> bool:
        """Return whether recoverable warnings make the result incomplete."""
        return any(
            diagnostic.severity is DiagnosticSeverity.WARNING
            for diagnostic in self.diagnostics
        )


def discover(path: str | Path) -> DiscoveryResult:
    """Discover supported files without opening them or following symlinks."""
    root = Path(path)
    root_stat, diagnostic = _check_input_path(root)
    if diagnostic is not None:
        return DiscoveryResult(root=root, diagnostics=(diagnostic,))
    assert root_stat is not None

    if stat.S_ISLNK(root_stat.st_mode):
        return DiscoveryResult(
            root=root,
            diagnostics=(_symlink_diagnostic(root),),
        )
    if stat.S_ISREG(root_stat.st_mode):
        return _discover_explicit_file(root)
    if not stat.S_ISDIR(root_stat.st_mode):
        return DiscoveryResult(
            root=root,
            diagnostics=(
                Diagnostic(
                    code=DiagnosticCode.UNSUPPORTED_PATH_TYPE,
                    severity=DiagnosticSeverity.ERROR,
                    path=root,
                    message="Expected a regular file or directory.",
                ),
            ),
        )

    return _discover_directory(root)


def _check_input_path(
    path: Path,
) -> tuple[os.stat_result | None, Diagnostic | None]:
    """Check each supplied path component so intermediate symlinks are rejected."""
    current = Path(path.anchor) if path.anchor else Path()
    components = path.parts[1:] if path.anchor else path.parts
    if not components:
        components = (path,)
        current = Path()

    path_stat: os.stat_result | None = None
    for component in components:
        current /= component
        try:
            path_stat = current.lstat()
        except OSError as error:
            return None, _filesystem_diagnostic(
                current, error, DiagnosticSeverity.ERROR
            )
        if stat.S_ISLNK(path_stat.st_mode):
            return None, _symlink_diagnostic(current)

    return path_stat, None


def _symlink_diagnostic(path: Path) -> Diagnostic:
    return Diagnostic(
        code=DiagnosticCode.SYMLINK_NOT_FOLLOWED,
        severity=DiagnosticSeverity.ERROR,
        path=path,
        message="Symbolic links in input paths are not followed.",
    )


def _discover_explicit_file(path: Path) -> DiscoveryResult:
    kind = _classify(path)
    if kind is not None:
        return DiscoveryResult(root=path, files=(DiscoveredFile(path, kind),))

    return DiscoveryResult(
        root=path,
        diagnostics=(
            Diagnostic(
                code=DiagnosticCode.UNSUPPORTED_FILE_TYPE,
                severity=DiagnosticSeverity.ERROR,
                path=path,
                message="Unsupported file type; expected .tf, .yaml, or .yml.",
            ),
        ),
    )


def _discover_directory(root: Path) -> DiscoveryResult:
    files: list[DiscoveredFile] = []
    diagnostics: list[Diagnostic] = []
    pending = [root]

    while pending:
        directory = pending.pop()
        try:
            with os.scandir(directory) as entries:
                children = sorted(entries, key=lambda entry: entry.name)
        except OSError as error:
            severity = (
                DiagnosticSeverity.ERROR
                if directory == root
                else DiagnosticSeverity.WARNING
            )
            diagnostics.append(_filesystem_diagnostic(directory, error, severity))
            if severity is DiagnosticSeverity.ERROR:
                break
            continue

        for entry in children:
            path = Path(entry.path)
            try:
                if entry.is_symlink():
                    continue
                if entry.is_dir(follow_symlinks=False):
                    if entry.name not in DEFAULT_EXCLUDED_DIRECTORIES:
                        pending.append(path)
                elif entry.is_file(follow_symlinks=False):
                    kind = _classify(path)
                    if kind is not None:
                        files.append(DiscoveredFile(path, kind))
            except OSError as error:
                diagnostics.append(
                    _filesystem_diagnostic(path, error, DiagnosticSeverity.WARNING)
                )

    files.sort(key=lambda file: file.path.as_posix())
    diagnostics.sort(
        key=lambda diagnostic: (
            diagnostic.path.as_posix(),
            diagnostic.code.value,
            diagnostic.message,
        )
    )
    if any(
        diagnostic.severity is DiagnosticSeverity.ERROR for diagnostic in diagnostics
    ):
        files.clear()

    return DiscoveryResult(
        root=root,
        files=tuple(files),
        diagnostics=tuple(diagnostics),
    )


def _classify(path: Path) -> FileKind | None:
    if path.suffix == ".tf":
        return FileKind.TERRAFORM
    if path.suffix in {".yaml", ".yml"}:
        return FileKind.YAML_CANDIDATE
    return None


def _filesystem_diagnostic(
    path: Path, error: OSError, severity: DiagnosticSeverity
) -> Diagnostic:
    if isinstance(error, PermissionError):
        code = DiagnosticCode.PERMISSION_DENIED
    elif isinstance(error, FileNotFoundError):
        code = DiagnosticCode.PATH_NOT_FOUND
    else:
        code = DiagnosticCode.FILESYSTEM_ERROR

    return Diagnostic(
        code=code,
        severity=severity,
        path=path,
        message=error.strerror or "Filesystem operation failed.",
    )
