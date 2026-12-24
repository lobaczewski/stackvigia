"""Tests for deterministic rule registration and execution."""

import copy
import subprocess
from pathlib import Path

import pytest

from stackvigia.analysis import (
    Finding,
    FindingSeverity,
    RuleMetadata,
    RuleOutcome,
    RuleRegistry,
    analyze,
)
from stackvigia.parsing import ParseBatchResult
from stackvigia.parsing.terraform import parse_terraform


class _SyntheticRule:
    def __init__(self, rule_id: str, message: str) -> None:
        self.metadata = RuleMetadata(
            id=rule_id,
            title=rule_id,
            severity=FindingSeverity.LOW,
            remediation="Synthetic remediation.",
        )
        self.message = message

    def applies_to(self, resource: object) -> bool:
        return True

    def evaluate(self, resource: object) -> RuleOutcome:
        identity = resource.identity  # type: ignore[attr-defined]
        return RuleOutcome(
            findings=(
                Finding(
                    rule_id=self.metadata.id,
                    severity=self.metadata.severity,
                    resource=identity,
                    subject="synthetic",
                    message=self.message,
                    remediation=self.metadata.remediation,
                ),
            )
        )


def test_duplicate_rule_ids_are_rejected() -> None:
    with pytest.raises(ValueError, match="identifiers must be unique"):
        RuleRegistry((_SyntheticRule("SYN-001", "a"), _SyntheticRule("SYN-001", "b")))


def test_findings_are_deterministic_across_rule_order() -> None:
    parsed = ParseBatchResult(
        files=(parse_terraform(Path("main.tf"), 'resource "example" "web" {}'),)
    )
    first = _SyntheticRule("SYN-001", "First.")
    second = _SyntheticRule("SYN-002", "Second.")

    forward = analyze(parsed, registry=RuleRegistry((first, second)))
    reverse = analyze(parsed, registry=RuleRegistry((second, first)))

    assert forward.findings == reverse.findings
    assert [finding.rule_id for finding in forward.findings] == [
        "SYN-001",
        "SYN-002",
    ]


def test_analysis_does_not_mutate_parser_bodies() -> None:
    parsed = ParseBatchResult(
        files=(
            parse_terraform(
                Path("main.tf"),
                """
resource "aws_s3_bucket" "logs" {
  acl = "public-read"
  tags = { synthetic = "unchanged" }
}
""",
            ),
        )
    )
    before = copy.deepcopy(parsed.files[0].terraform.body)  # type: ignore[union-attr]

    analyze(parsed)

    assert parsed.files[0].terraform is not None
    assert parsed.files[0].terraform.body == before


def test_analysis_uses_no_network_or_subprocesses(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def forbidden(*args: object, **kwargs: object) -> None:
        raise AssertionError("External access is forbidden during analysis")

    monkeypatch.setattr("socket.create_connection", forbidden)
    monkeypatch.setattr(subprocess, "run", forbidden)
    monkeypatch.setattr(subprocess, "Popen", forbidden)
    parsed = ParseBatchResult(
        files=(
            parse_terraform(
                Path("main.tf"),
                'resource "aws_s3_bucket" "logs" { acl = "public-read" }',
            ),
        )
    )

    result = analyze(parsed)

    assert [finding.rule_id for finding in result.findings] == ["TF-002"]
