"""Safe file reading and deterministic parsing orchestration."""

import errno
import os
import stat
from collections.abc import Iterable
from pathlib import Path

from stackvigia.discovery import (
    DiagnosticSeverity,
    DiscoveredFile,
    FileKind,
)
from stackvigia.parsing.models import (
    DEFAULT_PARSE_LIMITS,
    FileParseResult,
    ParseBatchResult,
    ParseDiagnostic,
    ParseDiagnosticCode,
    ParseLimits,
)
from stackvigia.parsing.terraform import parse_terraform
from stackvigia.parsing.yaml import parse_yaml

_READ_CHUNK_BYTES = 64 * 1024


def parse_file(
    file: DiscoveredFile,
    *,
    limits: ParseLimits = DEFAULT_PARSE_LIMITS,
) -> FileParseResult:
    """Read and parse one discovered file without following symbolic links."""

    content, diagnostic = _read_file(file.path, limits.max_file_bytes)
    if diagnostic is not None:
        return FileParseResult(
            path=file.path,
            kind=file.kind,
            succeeded=False,
            diagnostics=(diagnostic,),
        )
    assert content is not None

    try:
        text = content.decode("utf-8-sig")
    except UnicodeDecodeError:
        return FileParseResult(
            path=file.path,
            kind=file.kind,
            succeeded=False,
            diagnostics=(
                ParseDiagnostic(
                    code=ParseDiagnosticCode.INVALID_ENCODING,
                    severity=DiagnosticSeverity.WARNING,
                    path=file.path,
                    message="Configuration files must contain valid UTF-8.",
                ),
            ),
        )

    if file.kind is FileKind.TERRAFORM:
        return parse_terraform(file.path, text)
    return parse_yaml(file.path, text, limits)


def parse_files(
    files: Iterable[DiscoveredFile],
    *,
    limits: ParseLimits = DEFAULT_PARSE_LIMITS,
) -> ParseBatchResult:
    """Parse every file independently and return lexically ordered results."""

    ordered_files = sorted(
        files, key=lambda file: (file.path.as_posix(), file.kind.value)
    )
    return ParseBatchResult(
        files=tuple(parse_file(file, limits=limits) for file in ordered_files)
    )


def _read_file(
    path: Path, max_bytes: int
) -> tuple[bytes | None, ParseDiagnostic | None]:
    path_stat, diagnostic = _check_path_components(path)
    if diagnostic is not None:
        return None, diagnostic
    assert path_stat is not None

    flags = os.O_RDONLY | getattr(os, "O_BINARY", 0)
    flags |= getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    try:
        descriptor = os.open(path, flags)
    except OSError as error:
        if error.errno == errno.ELOOP:
            return None, _symlink_diagnostic(path)
        return None, _filesystem_diagnostic(path, error)

    try:
        try:
            opened_stat = os.fstat(descriptor)
        except OSError as error:
            return None, _filesystem_diagnostic(path, error)

        if not stat.S_ISREG(opened_stat.st_mode):
            return None, ParseDiagnostic(
                code=ParseDiagnosticCode.UNSUPPORTED_PATH_TYPE,
                severity=DiagnosticSeverity.WARNING,
                path=path,
                message="Expected a regular configuration file.",
            )
        if (opened_stat.st_dev, opened_stat.st_ino) != (
            path_stat.st_dev,
            path_stat.st_ino,
        ):
            return None, ParseDiagnostic(
                code=ParseDiagnosticCode.FILESYSTEM_ERROR,
                severity=DiagnosticSeverity.WARNING,
                path=path,
                message="File changed while it was being opened.",
            )
        if opened_stat.st_size > max_bytes:
            return None, _file_too_large_diagnostic(path)

        chunks: list[bytes] = []
        bytes_read = 0
        try:
            while bytes_read <= max_bytes:
                chunk = os.read(
                    descriptor,
                    min(_READ_CHUNK_BYTES, max_bytes + 1 - bytes_read),
                )
                if not chunk:
                    break
                chunks.append(chunk)
                bytes_read += len(chunk)
        except OSError as error:
            return None, _filesystem_diagnostic(path, error)
    finally:
        try:
            os.close(descriptor)
        except OSError:
            pass

    if bytes_read > max_bytes:
        return None, _file_too_large_diagnostic(path)
    return b"".join(chunks), None


def _check_path_components(
    path: Path,
) -> tuple[os.stat_result | None, ParseDiagnostic | None]:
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
            return None, _filesystem_diagnostic(current, error)
        if stat.S_ISLNK(path_stat.st_mode):
            return None, _symlink_diagnostic(current)
    if path_stat is not None and not stat.S_ISREG(path_stat.st_mode):
        return None, ParseDiagnostic(
            code=ParseDiagnosticCode.UNSUPPORTED_PATH_TYPE,
            severity=DiagnosticSeverity.WARNING,
            path=path,
            message="Expected a regular configuration file.",
        )
    return path_stat, None


def _symlink_diagnostic(path: Path) -> ParseDiagnostic:
    return ParseDiagnostic(
        code=ParseDiagnosticCode.SYMLINK_NOT_FOLLOWED,
        severity=DiagnosticSeverity.WARNING,
        path=path,
        message="Symbolic links in configuration paths are not followed.",
    )


def _filesystem_diagnostic(path: Path, error: OSError) -> ParseDiagnostic:
    if isinstance(error, PermissionError):
        code = ParseDiagnosticCode.PERMISSION_DENIED
        message = "Permission denied while reading the configuration file."
    elif isinstance(error, FileNotFoundError):
        code = ParseDiagnosticCode.PATH_NOT_FOUND
        message = "Configuration file no longer exists."
    else:
        code = ParseDiagnosticCode.FILESYSTEM_ERROR
        message = "Filesystem operation failed while reading the configuration file."
    return ParseDiagnostic(
        code=code,
        severity=DiagnosticSeverity.WARNING,
        path=path,
        message=message,
    )


def _file_too_large_diagnostic(path: Path) -> ParseDiagnostic:
    return ParseDiagnostic(
        code=ParseDiagnosticCode.FILE_TOO_LARGE,
        severity=DiagnosticSeverity.WARNING,
        path=path,
        message="Configuration file exceeds the configured size limit.",
    )
