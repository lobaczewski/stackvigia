"""Normalize successful parser output without evaluating configuration."""

from collections.abc import Mapping
from typing import Any

from stackvigia.analysis.models import (
    NormalizedResource,
    Platform,
    ResourceIdentity,
    SourceLocation,
    resource_sort_key,
)
from stackvigia.analysis.values import AttributeView
from stackvigia.parsing import FileParseResult, ParseBatchResult


def normalize_resources(parsed: ParseBatchResult) -> tuple[NormalizedResource, ...]:
    """Return normalized resources from every successfully parsed input file."""

    resources: list[NormalizedResource] = []
    for file in parsed.files:
        if not file.succeeded:
            continue
        if file.terraform is not None:
            resources.extend(_normalize_terraform(file))
        resources.extend(_normalize_kubernetes(file))
    return tuple(sorted(resources, key=resource_sort_key))


def _normalize_terraform(file: FileParseResult) -> list[NormalizedResource]:
    assert file.terraform is not None
    blocks = file.terraform.body.get("resource", [])
    if not isinstance(blocks, list):
        return []

    resources: list[NormalizedResource] = []
    for occurrence, block in enumerate(blocks):
        if not isinstance(block, Mapping):
            continue
        for resource_type, named_resources in block.items():
            if not isinstance(resource_type, str) or not isinstance(
                named_resources, Mapping
            ):
                continue
            for name, body in named_resources.items():
                if not isinstance(name, str) or not isinstance(body, Mapping):
                    continue
                resources.append(
                    _terraform_resource(
                        file,
                        occurrence,
                        resource_type,
                        name,
                        body,
                    )
                )
    return resources


def _terraform_resource(
    file: FileParseResult,
    occurrence: int,
    resource_type: str,
    name: str,
    body: Mapping[str, Any],
) -> NormalizedResource:
    return NormalizedResource(
        identity=ResourceIdentity(
            platform=Platform.TERRAFORM,
            source=SourceLocation(path=file.path, occurrence=occurrence),
            resource_type=resource_type,
            address=f"{resource_type}.{name}",
        ),
        attributes=AttributeView(body),
    )


def _normalize_kubernetes(file: FileParseResult) -> list[NormalizedResource]:
    resources: list[NormalizedResource] = []
    for resource in file.resources:
        metadata = resource.body.get("metadata", {})
        generate_name = (
            metadata.get("generateName") if isinstance(metadata, Mapping) else None
        )
        resources.append(
            NormalizedResource(
                identity=ResourceIdentity(
                    platform=Platform.KUBERNETES,
                    source=SourceLocation(
                        path=resource.path,
                        document=resource.document,
                    ),
                    resource_type=resource.kind,
                    api_version=resource.api_version,
                    namespace=resource.namespace,
                    name=resource.name,
                    generate_name=generate_name,
                ),
                attributes=AttributeView(resource.body),
            )
        )
    return resources
