"""Public normalized-resource and static-analysis interfaces."""

from stackvigia.analysis.engine import Rule, RuleRegistry, analyze
from stackvigia.analysis.models import (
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
from stackvigia.analysis.normalization import normalize_resources
from stackvigia.analysis.values import AttributeView, StaticValue, ValueState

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
