"""Synthetic Terraform security-rule tests with unresolved expressions."""

from pathlib import Path

import pytest

from infrapilot.analysis import (
    AnalysisResult,
    FindingSeverity,
    Rule,
    RuleRegistry,
    UnevaluatedReason,
    analyze,
)
from infrapilot.analysis.rules.terraform import (
    PublicS3AclRule,
    UnrestrictedSshIngressRule,
)
from infrapilot.parsing import ParseBatchResult
from infrapilot.parsing.terraform import parse_terraform


def _analyze(source: str, rule: Rule) -> AnalysisResult:
    parsed_file = parse_terraform(Path("main.tf"), source)
    assert parsed_file.succeeded, parsed_file.diagnostics
    return analyze(
        ParseBatchResult(files=(parsed_file,)), registry=RuleRegistry((rule,))
    )


@pytest.mark.parametrize(
    "source",
    [
        """
resource "aws_security_group" "web" {
  ingress {
    from_port = 22
    to_port = 22
    protocol = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }
}
""",
        """
resource "aws_security_group" "web" {
  ingress {
    from_port = 20
    to_port = 25
    protocol = "tcp"
    ipv6_cidr_blocks = ["::/0"]
  }
}
""",
        """
resource "aws_security_group" "web" {
  ingress {
    protocol = "-1"
    cidr_blocks = ["192.0.2.10/32", "0.0.0.0/0"]
  }
}
""",
        """
resource "aws_security_group_rule" "ssh" {
  type = "ingress"
  from_port = 22
  to_port = 22
  protocol = "tcp"
  cidr_blocks = ["0.0.0.0/0"]
}
""",
        """
resource "aws_security_group_rule" "ssh" {
  type = "ingress"
  from_port = 22
  to_port = 22
  protocol = "tcp"
  ipv6_cidr_blocks = ["0:0:0:0:0:0:0:0/0"]
}
""",
        """
resource "aws_vpc_security_group_ingress_rule" "ssh" {
  ip_protocol = "tcp"
  from_port = 22
  to_port = 22
  cidr_ipv4 = "0.0.0.0/0"
}
""",
        """
resource "aws_vpc_security_group_ingress_rule" "all" {
  ip_protocol = "-1"
  cidr_ipv6 = "::/0"
}
""",
    ],
)
def test_unrestricted_ssh_ingress_is_detected(source: str) -> None:
    result = _analyze(source, UnrestrictedSshIngressRule())

    assert len(result.findings) == 1
    finding = result.findings[0]
    assert finding.rule_id == "TF-001"
    assert finding.severity is FindingSeverity.HIGH
    assert finding.resource.source.path == Path("main.tf")
    assert result.unevaluated == ()


@pytest.mark.parametrize(
    "source",
    [
        """
resource "aws_security_group" "web" {
  ingress {
    from_port = 22
    to_port = 22
    protocol = "tcp"
    cidr_blocks = ["192.0.2.0/24"]
  }
}
""",
        """
resource "aws_security_group" "web" {
  ingress {
    from_port = 2222
    to_port = 2222
    protocol = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }
}
""",
        """
resource "aws_security_group" "web" {
  ingress {
    from_port = 22
    to_port = 22
    protocol = "udp"
    cidr_blocks = ["0.0.0.0/0"]
  }
}
""",
        """
resource "aws_security_group_rule" "ssh" {
  type = "egress"
  from_port = 22
  to_port = 22
  protocol = "tcp"
  cidr_blocks = ["0.0.0.0/0"]
}
""",
        """
resource "aws_security_group_rule" "ssh" {
  type = "ingress"
  from_port = 22
  to_port = 22
  protocol = "tcp"
  source_security_group_id = "sg-12345"
}
""",
        """
resource "aws_vpc_security_group_ingress_rule" "ssh" {
  ip_protocol = "tcp"
  from_port = 22
  to_port = 22
  cidr_ipv4 = "192.0.2.0/24"
}
""",
    ],
)
def test_non_public_or_non_ssh_ingress_does_not_find(source: str) -> None:
    result = _analyze(source, UnrestrictedSshIngressRule())

    assert result.findings == ()
    assert result.unevaluated == ()


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("cidr_blocks", '["0.0.0.1/0"]'),
        ("ipv6_cidr_blocks", '["::1/0"]'),
        ("cidr_blocks", '["::/0"]'),
        ("ipv6_cidr_blocks", '["0.0.0.0/0"]'),
        ("cidr_blocks", '["not-a-cidr"]'),
        ("ipv6_cidr_blocks", '["::/129"]'),
    ],
)
def test_invalid_or_wrong_family_inline_cidrs_are_unevaluated(
    field: str, value: str
) -> None:
    source = f"""
resource "aws_security_group" "web" {{
  ingress {{
    from_port = 22
    to_port = 22
    protocol = "tcp"
    {field} = {value}
  }}
}}
"""

    result = _analyze(source, UnrestrictedSshIngressRule())

    assert result.findings == ()
    assert len(result.unevaluated) == 1
    assert result.unevaluated[0].reason is UnevaluatedReason.UNSUPPORTED_SHAPE
    assert field in result.unevaluated[0].subject


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("cidr_ipv4", "0.0.0.1/0"),
        ("cidr_ipv6", "::1/0"),
        ("cidr_ipv4", "::/0"),
        ("cidr_ipv6", "0.0.0.0/0"),
    ],
)
def test_invalid_or_wrong_family_vpc_cidrs_are_unevaluated(
    field: str, value: str
) -> None:
    source = f"""
resource "aws_vpc_security_group_ingress_rule" "ssh" {{
  ip_protocol = "tcp"
  from_port = 22
  to_port = 22
  {field} = "{value}"
}}
"""

    result = _analyze(source, UnrestrictedSshIngressRule())

    assert result.findings == ()
    assert len(result.unevaluated) == 1
    assert result.unevaluated[0].reason is UnevaluatedReason.UNSUPPORTED_SHAPE
    assert result.unevaluated[0].subject.endswith(field)


@pytest.mark.parametrize(
    ("from_port", "to_port"),
    [(-1, 22), (22, 65536), (23, 22), (65536, 65537)],
)
def test_invalid_tcp_port_ranges_are_unevaluated(from_port: int, to_port: int) -> None:
    source = f"""
resource "aws_security_group" "web" {{
  ingress {{
    from_port = {from_port}
    to_port = {to_port}
    protocol = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }}
}}
"""

    result = _analyze(source, UnrestrictedSshIngressRule())

    assert result.findings == ()
    assert result.unevaluated
    assert all(
        check.reason is UnevaluatedReason.UNSUPPORTED_SHAPE
        for check in result.unevaluated
    )


def test_valid_boundary_tcp_port_range_still_finds() -> None:
    source = """
resource "aws_security_group" "web" {
  ingress {
    from_port = 0
    to_port = 65535
    protocol = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }
}
"""

    result = _analyze(source, UnrestrictedSshIngressRule())

    assert len(result.findings) == 1
    assert result.unevaluated == ()


@pytest.mark.parametrize(
    ("attributes", "subject", "reason"),
    [
        (
            "protocol = var.protocol\nfrom_port = 22\nto_port = 22\n"
            'cidr_blocks = ["0.0.0.0/0"]',
            "protocol",
            UnevaluatedReason.UNRESOLVED_EXPRESSION,
        ),
        (
            'protocol = "tcp"\nfrom_port = var.port\nto_port = 22\n'
            'cidr_blocks = ["0.0.0.0/0"]',
            "from_port",
            UnevaluatedReason.UNRESOLVED_EXPRESSION,
        ),
        (
            'protocol = "tcp"\nfrom_port = 22\nto_port = 22\ncidr_blocks = var.cidrs',
            "cidr_blocks",
            UnevaluatedReason.UNRESOLVED_EXPRESSION,
        ),
        (
            'protocol = "tcp"\nfrom_port = 22\nto_port = 22\n'
            'cidr_blocks = ["${var.cidrs}"]',
            "cidr_blocks[0]",
            UnevaluatedReason.UNRESOLVED_EXPRESSION,
        ),
    ],
)
def test_unresolved_ssh_values_are_not_findings(
    attributes: str, subject: str, reason: UnevaluatedReason
) -> None:
    source = f"""
resource "aws_security_group" "web" {{
  ingress {{
    {attributes}
  }}
}}
"""

    result = _analyze(source, UnrestrictedSshIngressRule())

    assert result.findings == ()
    assert len(result.unevaluated) == 1
    assert subject in result.unevaluated[0].subject
    assert result.unevaluated[0].reason is reason


def test_dynamic_ingress_is_unevaluated_even_with_literal_content() -> None:
    source = """
resource "aws_security_group" "web" {
  dynamic "ingress" {
    for_each = var.ingress
    content {
      from_port = 22
      to_port = 22
      protocol = "tcp"
      cidr_blocks = ["0.0.0.0/0"]
    }
  }
}
"""

    result = _analyze(source, UnrestrictedSshIngressRule())

    assert result.findings == ()
    assert len(result.unevaluated) == 1
    assert result.unevaluated[0].reason is UnevaluatedReason.DYNAMIC_BLOCK


def test_concrete_ingress_finding_survives_dynamic_sibling() -> None:
    source = """
resource "aws_security_group" "web" {
  ingress {
    from_port = 22
    to_port = 22
    protocol = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }
  dynamic "ingress" {
    for_each = var.ingress
    content {
      from_port = 22
      to_port = 22
      protocol = "tcp"
      cidr_blocks = ["0.0.0.0/0"]
    }
  }
}
"""

    result = _analyze(source, UnrestrictedSshIngressRule())

    assert len(result.findings) == 1
    assert len(result.unevaluated) == 1


def test_only_violating_inline_block_finds() -> None:
    source = """
resource "aws_security_group" "web" {
  ingress {
    from_port = 443
    to_port = 443
    protocol = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }
  ingress {
    from_port = 22
    to_port = 22
    protocol = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }
}
"""

    result = _analyze(source, UnrestrictedSshIngressRule())

    assert len(result.findings) == 1
    assert result.findings[0].subject == "ingress[1]"


@pytest.mark.parametrize("resource_type", ["aws_s3_bucket", "aws_s3_bucket_acl"])
@pytest.mark.parametrize("acl", ["public-read", "public-read-write"])
def test_public_s3_canned_acls_are_detected(resource_type: str, acl: str) -> None:
    result = _analyze(
        f'resource "{resource_type}" "logs" {{ acl = "{acl}" }}',
        PublicS3AclRule(),
    )

    assert len(result.findings) == 1
    finding = result.findings[0]
    assert finding.rule_id == "TF-002"
    assert finding.severity is FindingSeverity.HIGH
    assert finding.resource.address == f"{resource_type}.logs"
    assert finding.subject == "acl"
    assert acl not in str(finding)
    assert result.unevaluated == ()


@pytest.mark.parametrize("body", ['acl = "private"', "acl = null", ""])
def test_non_public_or_absent_s3_acl_does_not_find(body: str) -> None:
    result = _analyze(
        f'resource "aws_s3_bucket" "logs" {{ {body} }}', PublicS3AclRule()
    )

    assert result.findings == ()
    assert result.unevaluated == ()


def test_unresolved_s3_acl_is_not_evaluated_from_variable_default() -> None:
    source = """
variable "synthetic_sensitive_acl" {
  default = "public-read"
}
resource "aws_s3_bucket" "logs" {
  acl = var.synthetic_sensitive_acl
}
"""

    result = _analyze(source, PublicS3AclRule())

    assert result.findings == ()
    assert len(result.unevaluated) == 1
    assert result.unevaluated[0].reason is UnevaluatedReason.UNRESOLVED_EXPRESSION
    assert "synthetic_sensitive_acl" not in str(result.unevaluated)


def test_grant_based_s3_acl_is_explicitly_unevaluated() -> None:
    source = """
resource "aws_s3_bucket_acl" "logs" {
  access_control_policy {}
}
"""

    result = _analyze(source, PublicS3AclRule())

    assert result.findings == ()
    assert len(result.unevaluated) == 1
    assert result.unevaluated[0].subject == "access_control_policy"


def test_malformed_s3_acl_is_unevaluated() -> None:
    result = _analyze(
        'resource "aws_s3_bucket" "logs" { acl = ["public-read"] }',
        PublicS3AclRule(),
    )

    assert result.findings == ()
    assert result.unevaluated[0].reason is UnevaluatedReason.UNSUPPORTED_SHAPE
