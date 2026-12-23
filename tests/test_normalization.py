"""Tests for source-backed normalized resources and static values."""

from pathlib import Path

import pytest

from infrapilot.analysis import ValueState, normalize_resources
from infrapilot.analysis.values import AttributeView, is_unresolved_expression
from infrapilot.parsing import (
    DEFAULT_PARSE_LIMITS,
    ParseBatchResult,
    ParseDiagnosticCode,
)
from infrapilot.parsing.terraform import parse_terraform
from infrapilot.parsing.yaml import parse_yaml


def _terraform(text: str, name: str = "main.tf") -> ParseBatchResult:
    return ParseBatchResult(files=(parse_terraform(Path(name), text),))


def _yaml(text: str, name: str = "resources.yaml") -> ParseBatchResult:
    return ParseBatchResult(files=(parse_yaml(Path(name), text, DEFAULT_PARSE_LIMITS),))


def test_terraform_normalizes_resource_addresses_and_static_values() -> None:
    parsed = _terraform(
        """
variable "acl" { default = "public-read" }
locals { unused = true }
output "unused" { value = var.acl }
resource "aws_s3_bucket" "logs" {
  acl = var.acl
}
resource "aws_security_group" "web" {}
"""
    )

    resources = normalize_resources(parsed)

    assert [resource.identity.address for resource in resources] == [
        "aws_s3_bucket.logs",
        "aws_security_group.web",
    ]
    assert resources[0].identity.source.path == Path("main.tf")
    assert resources[0].identity.source.occurrence == 0
    acl = resources[0].attributes.at("acl", terraform=True)
    assert acl is not None
    assert acl.state is ValueState.UNRESOLVED
    assert acl.value is None


def test_kubernetes_preserves_document_index_and_generate_name() -> None:
    parsed = _yaml(
        "---\n"
        "# Empty document\n"
        "---\n"
        "apiVersion: v1\n"
        "kind: ConfigMap\n"
        "metadata:\n"
        "  generateName: synthetic-settings-\n"
    )

    resources = normalize_resources(parsed)

    assert len(resources) == 1
    identity = resources[0].identity
    assert identity.source.document == 2
    assert identity.api_version == "v1"
    assert identity.resource_type == "ConfigMap"
    assert identity.name is None
    assert identity.generate_name == "synthetic-settings-"


def test_failed_parse_and_unrelated_yaml_do_not_normalize() -> None:
    malformed = parse_yaml(
        Path("broken.yaml"),
        "apiVersion: v1\nkind: ConfigMap\n---\nbroken: [\n",
        DEFAULT_PARSE_LIMITS,
    )
    unrelated = parse_yaml(
        Path("settings.yaml"), "name: synthetic\n", DEFAULT_PARSE_LIMITS
    )

    resources = normalize_resources(ParseBatchResult(files=(malformed, unrelated)))

    assert resources == ()
    assert malformed.diagnostics[0].code is ParseDiagnosticCode.INVALID_YAML


def test_invalid_candidate_does_not_hide_valid_sibling() -> None:
    parsed = _yaml(
        "apiVersion: v1\n"
        "kind: ConfigMap\n"
        "metadata: []\n"
        "---\n"
        "apiVersion: v1\n"
        "kind: Namespace\n"
        "metadata:\n"
        "  name: synthetic\n"
    )

    resources = normalize_resources(parsed)

    assert [resource.identity.resource_type for resource in resources] == ["Namespace"]
    assert resources[0].identity.source.document == 2
    assert parsed.files[0].diagnostics[0].document == 1


def test_normalization_is_deterministic_across_file_order() -> None:
    first = parse_terraform(
        Path("b.tf"), 'resource "aws_s3_bucket" "b" { acl = "private" }'
    )
    second = parse_yaml(
        Path("a.yaml"),
        "apiVersion: v1\nkind: Namespace\n",
        DEFAULT_PARSE_LIMITS,
    )

    forward = normalize_resources(ParseBatchResult(files=(first, second)))
    reverse = normalize_resources(ParseBatchResult(files=(second, first)))

    assert [resource.identity for resource in forward] == [
        resource.identity for resource in reverse
    ]


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        ("${var.value}", True),
        ("prefix-${local.value}", True),
        ("%{for item in var.items}", True),
        ("$${literal}", False),
        ("%%{literal}", False),
        ("plain-string", False),
        (42, False),
    ],
)
def test_terraform_expression_classification(value: object, expected: bool) -> None:
    assert is_unresolved_expression(value) is expected


def test_attribute_view_distinguishes_absence_null_and_unsupported_paths() -> None:
    view = AttributeView({"present": None, "nested": {"value": "${var.value}"}})

    missing = view.at("missing")
    present = view.at("present")
    unresolved = view.at("nested", "value", terraform=True)
    assert missing is not None and missing.state is ValueState.MISSING
    assert present is not None and present.state is ValueState.CONCRETE
    assert present.value is None
    assert unresolved is not None and unresolved.state is ValueState.UNRESOLVED
    assert view.at("present", "child") is None
