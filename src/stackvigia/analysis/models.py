"""Typed normalized resources and static-analysis results."""

from dataclasses import dataclass
from enum import StrEnum
from pathlib import Path

from stackvigia.analysis.values import AttributeView


class Platform(StrEnum):
    """Configuration platforms supported by the normalized model."""

    TERRAFORM = "terraform"
    KUBERNETES = "kubernetes"


class FindingSeverity(StrEnum):
    """Severity assigned to a confirmed rule finding."""

    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class UnevaluatedReason(StrEnum):
    """Reasons why a rule cannot make a static determination."""

    UNRESOLVED_EXPRESSION = "unresolved-expression"
    UNSUPPORTED_SHAPE = "unsupported-shape"
    DYNAMIC_BLOCK = "dynamic-block"


@dataclass(frozen=True, slots=True)
class SourceLocation:
    """Source-backed location without requiring parser line metadata."""

    path: Path
    document: int | None = None
    occurrence: int = 0


@dataclass(frozen=True, slots=True)
class ResourceIdentity:
    """A logical resource identity qualified by its source location."""

    platform: Platform
    source: SourceLocation
    resource_type: str
    address: str | None = None
    api_version: str | None = None
    namespace: str | None = None
    name: str | None = None
    generate_name: str | None = None


@dataclass(frozen=True, slots=True)
class NormalizedResource:
    """A source-qualified resource with read-only static attribute access."""

    identity: ResourceIdentity
    attributes: AttributeView


@dataclass(frozen=True, slots=True)
class RuleMetadata:
    """Stable metadata shared by all findings from one rule."""

    id: str
    title: str
    severity: FindingSeverity
    remediation: str


@dataclass(frozen=True, slots=True)
class Finding:
    """A confirmed, declaration-only security finding."""

    rule_id: str
    severity: FindingSeverity
    resource: ResourceIdentity
    subject: str
    message: str
    remediation: str


@dataclass(frozen=True, slots=True)
class UnevaluatedCheck:
    """A rule evaluation that could not be determined statically."""

    rule_id: str
    resource: ResourceIdentity
    subject: str
    reason: UnevaluatedReason


@dataclass(frozen=True, slots=True)
class RuleOutcome:
    """Findings and coverage limits produced by one rule evaluation."""

    findings: tuple[Finding, ...] = ()
    unevaluated: tuple[UnevaluatedCheck, ...] = ()


@dataclass(frozen=True, slots=True)
class AnalysisResult:
    """Deterministically ordered static-analysis output."""

    resources: tuple[NormalizedResource, ...] = ()
    findings: tuple[Finding, ...] = ()
    unevaluated: tuple[UnevaluatedCheck, ...] = ()


def resource_sort_key(resource: NormalizedResource) -> tuple[str | int, ...]:
    """Return a total source-backed ordering for normalized resources."""

    identity = resource.identity
    source = identity.source
    return (
        source.path.as_posix(),
        source.document or 0,
        source.occurrence,
        identity.platform.value,
        identity.resource_type,
        identity.address or "",
        identity.api_version or "",
        identity.namespace or "",
        identity.name or "",
        identity.generate_name or "",
    )


def finding_sort_key(finding: Finding) -> tuple[str | int, ...]:
    """Return a total ordering independent of rule registration order."""

    identity = finding.resource
    source = identity.source
    return (
        source.path.as_posix(),
        source.document or 0,
        source.occurrence,
        identity.platform.value,
        identity.resource_type,
        identity.address or "",
        identity.api_version or "",
        identity.namespace or "",
        identity.name or "",
        identity.generate_name or "",
        finding.subject,
        finding.rule_id,
        finding.message,
        finding.remediation,
    )


def unevaluated_sort_key(check: UnevaluatedCheck) -> tuple[str | int, ...]:
    """Return a deterministic ordering for static-analysis coverage limits."""

    identity = check.resource
    source = identity.source
    return (
        source.path.as_posix(),
        source.document or 0,
        source.occurrence,
        identity.platform.value,
        identity.resource_type,
        identity.address or "",
        check.subject,
        check.rule_id,
        check.reason.value,
    )
