"""Tests for unevaluated Terraform HCL2 parsing."""

from pathlib import Path

from infrapilot.parsing.models import ParseDiagnosticCode
from infrapilot.parsing.terraform import parse_terraform

FIXTURES = Path(__file__).parent / "fixtures" / "terraform"


def test_valid_terraform_preserves_expressions_and_dynamic_blocks() -> None:
    path = FIXTURES / "valid.tf"

    result = parse_terraform(path, path.read_text(encoding="utf-8"))

    assert result.succeeded
    assert result.diagnostics == ()
    assert result.terraform is not None
    body = result.terraform.body
    resource = body["resource"][0]["example"]["web"]
    assert resource["image"] == "${local.image}"
    assert resource["count"] == "${local.enabled ? 1 : 0}"
    assert resource["user_data"] == '${file("user-data.sh")}'
    assert "dynamic" in resource
    assert "${var.settings}" in repr(resource["dynamic"])
    assert body["locals"][0]["instances"] == "${[for name in var.names : upper(name)]}"
    assert body["output"][0]["resource_id"]["value"] == "${example.web.id}"


def test_empty_terraform_is_a_valid_empty_configuration() -> None:
    result = parse_terraform(Path("empty.tf"), "# Empty configuration\n")

    assert result.succeeded
    assert result.terraform is not None
    assert result.terraform.body == {}


def test_malformed_terraform_has_sanitized_diagnostic() -> None:
    path = FIXTURES / "malformed.tf"

    result = parse_terraform(path, path.read_text(encoding="utf-8"))

    assert not result.succeeded
    assert result.terraform is None
    assert len(result.diagnostics) == 1
    diagnostic = result.diagnostics[0]
    assert diagnostic.code is ParseDiagnosticCode.INVALID_TERRAFORM
    assert diagnostic.line is not None
    rendered = str(result.diagnostics)
    assert "synthetic-terraform-sensitive-value" not in rendered
    assert "password" not in rendered
    assert "Unexpected token" not in rendered
