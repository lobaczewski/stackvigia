"""Pure, deterministic rule registration and execution."""

from collections.abc import Iterable
from typing import Protocol

from infrapilot.analysis.models import (
    AnalysisResult,
    Finding,
    NormalizedResource,
    RuleMetadata,
    RuleOutcome,
    UnevaluatedCheck,
    finding_sort_key,
    unevaluated_sort_key,
)
from infrapilot.analysis.normalization import normalize_resources
from infrapilot.parsing import ParseBatchResult


class Rule(Protocol):
    """Interface implemented by stateless static-analysis rules."""

    metadata: RuleMetadata

    def applies_to(self, resource: NormalizedResource) -> bool:
        """Return whether this rule has semantics for the resource."""

    def evaluate(self, resource: NormalizedResource) -> RuleOutcome:
        """Evaluate one resource without I/O or mutation."""


class RuleRegistry:
    """An immutable collection of rules with unique, stable identifiers."""

    __slots__ = ("_rules",)

    def __init__(self, rules: Iterable[Rule]) -> None:
        ordered_rules = tuple(sorted(rules, key=lambda rule: rule.metadata.id))
        identifiers = [rule.metadata.id for rule in ordered_rules]
        if len(identifiers) != len(set(identifiers)):
            raise ValueError("Rule identifiers must be unique.")
        self._rules = ordered_rules

    @property
    def rules(self) -> tuple[Rule, ...]:
        return self._rules


def analyze(
    parsed: ParseBatchResult, *, registry: RuleRegistry | None = None
) -> AnalysisResult:
    """Normalize and analyze parser output without changing parse diagnostics."""

    if registry is None:
        from infrapilot.analysis.rules import DEFAULT_RULE_REGISTRY

        registry = DEFAULT_RULE_REGISTRY

    resources = normalize_resources(parsed)
    findings: list[Finding] = []
    unevaluated: list[UnevaluatedCheck] = []
    for resource in resources:
        for rule in registry.rules:
            if not rule.applies_to(resource):
                continue
            outcome = rule.evaluate(resource)
            findings.extend(outcome.findings)
            unevaluated.extend(outcome.unevaluated)

    return AnalysisResult(
        resources=resources,
        findings=tuple(sorted(findings, key=finding_sort_key)),
        unevaluated=tuple(sorted(unevaluated, key=unevaluated_sort_key)),
    )
