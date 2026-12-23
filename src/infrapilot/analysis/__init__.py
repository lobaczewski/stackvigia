"""Public normalized-resource and static-analysis interfaces."""

from infrapilot.analysis.engine import Rule, RuleRegistry, analyze
from infrapilot.analysis.models import (
    AnalysisResult,
    Finding,
    FindingSeverity,
    NormalizedResource,
    Platform,
    ResourceIdentity,
    RuleMetadata,
    RuleOutcome,
    SourceLocation,
    UnevaluatedCheck,
    UnevaluatedReason,
)
from infrapilot.analysis.normalization import normalize_resources
from infrapilot.analysis.values import AttributeView, StaticValue, ValueState

__all__ = [
    "AnalysisResult",
    "AttributeView",
    "Finding",
    "FindingSeverity",
    "NormalizedResource",
    "Platform",
    "ResourceIdentity",
    "Rule",
    "RuleMetadata",
    "RuleOutcome",
    "RuleRegistry",
    "SourceLocation",
    "StaticValue",
    "UnevaluatedCheck",
    "UnevaluatedReason",
    "ValueState",
    "analyze",
    "normalize_resources",
]
