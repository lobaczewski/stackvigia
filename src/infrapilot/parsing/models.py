"""Typed results and diagnostics produced by configuration parsing."""

from dataclasses import dataclass
from enum import StrEnum
from pathlib import Path
from typing import Any, Final

from infrapilot.discovery import DiagnosticSeverity, FileKind


class ParseDiagnosticCode(StrEnum):
    """Stable codes for recoverable parsing failures."""

    PATH_NOT_FOUND = "PATH_NOT_FOUND"
    PERMISSION_DENIED = "PERMISSION_DENIED"
    FILESYSTEM_ERROR = "FILESYSTEM_ERROR"
    SYMLINK_NOT_FOLLOWED = "SYMLINK_NOT_FOLLOWED"
    UNSUPPORTED_PATH_TYPE = "UNSUPPORTED_PATH_TYPE"
    FILE_TOO_LARGE = "FILE_TOO_LARGE"
    INVALID_ENCODING = "INVALID_ENCODING"
    INVALID_TERRAFORM = "INVALID_TERRAFORM"
    INVALID_YAML = "INVALID_YAML"
    DUPLICATE_YAML_KEY = "DUPLICATE_YAML_KEY"
    YAML_ALIAS_NOT_SUPPORTED = "YAML_ALIAS_NOT_SUPPORTED"
    YAML_MERGE_KEY_NOT_SUPPORTED = "YAML_MERGE_KEY_NOT_SUPPORTED"
    YAML_LIMIT_EXCEEDED = "YAML_LIMIT_EXCEEDED"
    INVALID_KUBERNETES_RESOURCE = "INVALID_KUBERNETES_RESOURCE"


@dataclass(frozen=True, slots=True)
class ParseLimits:
    """Resource limits applied independently to each discovered file."""

    max_file_bytes: int = 1024 * 1024
    max_yaml_documents: int = 100
    max_yaml_nodes: int = 100_000
    max_yaml_depth: int = 100

    def __post_init__(self) -> None:
        for name in (
            "max_file_bytes",
            "max_yaml_documents",
            "max_yaml_nodes",
            "max_yaml_depth",
        ):
            if getattr(self, name) < 1:
                raise ValueError(f"{name} must be greater than zero.")


DEFAULT_PARSE_LIMITS: Final = ParseLimits()


@dataclass(frozen=True, slots=True)
class ParseDiagnostic:
    """A sanitized parsing diagnostic with an optional source location."""

    code: ParseDiagnosticCode
    severity: DiagnosticSeverity
    path: Path
    message: str
    document: int | None = None
    line: int | None = None
    column: int | None = None


@dataclass(frozen=True, slots=True)
class TerraformDocument:
    """Unevaluated Terraform configuration returned by python-hcl2."""

    body: dict[str, Any]


@dataclass(frozen=True, slots=True)
class KubernetesResource:
    """A structurally recognized Kubernetes resource candidate."""

    path: Path
    document: int
    api_version: str
    kind: str
    name: str | None
    namespace: str | None
    body: dict[str, Any]


@dataclass(frozen=True, slots=True)
class YamlDocument:
    """A non-empty YAML document and its optional Kubernetes candidate."""

    index: int
    value: Any
    resource: KubernetesResource | None = None


@dataclass(frozen=True, slots=True)
class FileParseResult:
    """The complete parsing outcome for one discovered file."""

    path: Path
    kind: FileKind
    succeeded: bool
    terraform: TerraformDocument | None = None
    yaml_documents: tuple[YamlDocument, ...] = ()
    diagnostics: tuple[ParseDiagnostic, ...] = ()

    @property
    def resources(self) -> tuple[KubernetesResource, ...]:
        return tuple(
            document.resource
            for document in self.yaml_documents
            if document.resource is not None
        )


@dataclass(frozen=True, slots=True)
class ParseBatchResult:
    """Deterministically ordered parsing outcomes for a collection of files."""

    files: tuple[FileParseResult, ...] = ()

    @property
    def diagnostics(self) -> tuple[ParseDiagnostic, ...]:
        diagnostics = [
            diagnostic for file in self.files for diagnostic in file.diagnostics
        ]
        diagnostics.sort(key=diagnostic_sort_key)
        return tuple(diagnostics)

    @property
    def resources(self) -> tuple[KubernetesResource, ...]:
        return tuple(resource for file in self.files for resource in file.resources)

    @property
    def parsed_count(self) -> int:
        return sum(file.succeeded for file in self.files)

    @property
    def unrelated_yaml_count(self) -> int:
        return sum(
            file.kind is FileKind.YAML_CANDIDATE
            and file.succeeded
            and not file.resources
            and not file.diagnostics
            for file in self.files
        )

    @property
    def is_partial(self) -> bool:
        return any(file.diagnostics for file in self.files)


def diagnostic_sort_key(
    diagnostic: ParseDiagnostic,
) -> tuple[str, int, int, int, str, str]:
    """Return a total ordering that does not depend on parser exception text."""

    return (
        diagnostic.path.as_posix(),
        diagnostic.document or 0,
        diagnostic.line or 0,
        diagnostic.column or 0,
        diagnostic.code.value,
        diagnostic.message,
    )
