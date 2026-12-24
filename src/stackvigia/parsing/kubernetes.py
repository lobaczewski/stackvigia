"""Conservative structural recognition of Kubernetes resource candidates."""

from pathlib import Path
from typing import Any

from stackvigia.discovery import DiagnosticSeverity
from stackvigia.parsing.models import (
    KubernetesResource,
    ParseDiagnostic,
    ParseDiagnosticCode,
)


def recognize_kubernetes_document(
    path: Path, index: int, value: Any
) -> tuple[KubernetesResource | None, ParseDiagnostic | None]:
    """Recognize a resource only when both Kubernetes discriminators exist."""

    if not isinstance(value, dict) or not {"apiVersion", "kind"}.issubset(value):
        return None, None

    api_version = value["apiVersion"]
    kind = value["kind"]
    metadata = value.get("metadata")
    if (
        not isinstance(api_version, str)
        or not api_version.strip()
        or not isinstance(kind, str)
        or not kind.strip()
        or ("metadata" in value and not isinstance(metadata, dict))
        or not _valid_metadata_fields(metadata)
    ):
        return None, ParseDiagnostic(
            code=ParseDiagnosticCode.INVALID_KUBERNETES_RESOURCE,
            severity=DiagnosticSeverity.WARNING,
            path=path,
            message="Invalid Kubernetes resource candidate.",
            document=index,
        )

    metadata = metadata or {}
    return KubernetesResource(
        path=path,
        document=index,
        api_version=api_version,
        kind=kind,
        name=metadata.get("name"),
        namespace=metadata.get("namespace"),
        body=value,
    ), None


def _valid_metadata_fields(metadata: Any) -> bool:
    if metadata is None:
        return True
    if not isinstance(metadata, dict):
        return False
    return all(
        isinstance(metadata[field], str)
        for field in ("name", "namespace", "generateName")
        if field in metadata
    )
