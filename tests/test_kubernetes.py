"""Tests for conservative Kubernetes candidate recognition."""

from pathlib import Path
from typing import Any

import pytest

from infrapilot.parsing.kubernetes import recognize_kubernetes_document
from infrapilot.parsing.models import DEFAULT_PARSE_LIMITS, ParseDiagnosticCode
from infrapilot.parsing.yaml import parse_yaml

FIXTURES = Path(__file__).parent / "fixtures" / "kubernetes"


def test_multi_document_kubernetes_manifests_are_recognized() -> None:
    path = FIXTURES / "valid.yaml"

    result = parse_yaml(path, path.read_text(encoding="utf-8"), DEFAULT_PARSE_LIMITS)

    assert result.succeeded
    assert result.diagnostics == ()
    assert len(result.resources) == 2
    deployment, config_map = result.resources
    assert (deployment.api_version, deployment.kind) == ("apps/v1", "Deployment")
    assert deployment.name == "synthetic-web"
    assert deployment.namespace == "development"
    assert deployment.document == 1
    assert (config_map.api_version, config_map.kind) == ("v1", "ConfigMap")
    assert config_map.name is None
    assert config_map.body["metadata"]["generateName"] == "synthetic-settings-"
    assert config_map.document == 2


@pytest.mark.parametrize(
    "value",
    [
        {"apiVersion": "v1"},
        {"kind": "Deployment"},
        {"kind": "Deployment", "metadata": []},
        {"apiVersion": "v1", "metadata": "not-a-mapping"},
    ],
)
def test_single_discriminator_is_conservatively_unrelated(
    value: dict[str, Any],
) -> None:
    resource, diagnostic = recognize_kubernetes_document(
        Path("incomplete.yaml"), 1, value
    )

    assert resource is None
    assert diagnostic is None


def test_single_discriminator_fixture_does_not_warn() -> None:
    path = FIXTURES / "incomplete.yaml"

    result = parse_yaml(path, path.read_text(encoding="utf-8"), DEFAULT_PARSE_LIMITS)

    assert result.succeeded
    assert result.resources == ()
    assert result.diagnostics == ()


@pytest.mark.parametrize(
    "value",
    [
        {"apiVersion": 1, "kind": "ConfigMap"},
        {"apiVersion": " ", "kind": "ConfigMap"},
        {"apiVersion": "v1", "kind": ""},
        {"apiVersion": "v1", "kind": "ConfigMap", "metadata": []},
        {"apiVersion": "v1", "kind": "ConfigMap", "metadata": None},
        {"apiVersion": "v1", "kind": "ConfigMap", "metadata": {"name": 1}},
        {
            "apiVersion": "v1",
            "kind": "ConfigMap",
            "metadata": {"namespace": None},
        },
        {
            "apiVersion": "v1",
            "kind": "ConfigMap",
            "metadata": {"generateName": False},
        },
    ],
)
def test_invalid_both_discriminator_candidates_warn(value: dict[str, Any]) -> None:
    resource, diagnostic = recognize_kubernetes_document(Path("invalid.yaml"), 7, value)

    assert resource is None
    assert diagnostic is not None
    assert diagnostic.code is ParseDiagnosticCode.INVALID_KUBERNETES_RESOURCE
    assert diagnostic.document == 7
    assert diagnostic.line is None


def test_invalid_candidate_does_not_discard_other_valid_documents() -> None:
    path = FIXTURES / "invalid_candidate.yaml"
    text = path.read_text(encoding="utf-8") + "---\napiVersion: v1\nkind: Namespace\n"

    result = parse_yaml(path, text, DEFAULT_PARSE_LIMITS)

    assert result.succeeded
    assert len(result.yaml_documents) == 2
    assert len(result.resources) == 1
    assert result.resources[0].kind == "Namespace"
    assert len(result.diagnostics) == 1
    assert result.diagnostics[0].document == 1
    assert "synthetic-kubernetes-sensitive-value" not in str(result.diagnostics)


def test_spec_and_metadata_are_not_required_for_candidate_recognition() -> None:
    resource, diagnostic = recognize_kubernetes_document(
        Path("custom.yaml"), 1, {"apiVersion": "example.io/v1", "kind": "Synthetic"}
    )

    assert diagnostic is None
    assert resource is not None
    assert resource.kind == "Synthetic"
    assert resource.name is None


def test_list_is_not_expanded_during_phase_three() -> None:
    value = {
        "apiVersion": "v1",
        "kind": "List",
        "items": [{"apiVersion": "v1", "kind": "ConfigMap"}],
    }

    resource, diagnostic = recognize_kubernetes_document(Path("list.yaml"), 1, value)

    assert diagnostic is None
    assert resource is not None
    assert resource.kind == "List"
    assert resource.body["items"] == value["items"]


@pytest.mark.parametrize(
    "value", [None, "text", 42, ["apiVersion", "v1"], {"name": "app"}]
)
def test_unrelated_document_shapes_do_not_warn(value: Any) -> None:
    assert recognize_kubernetes_document(Path("other.yaml"), 1, value) == (None, None)
