"""A format-independent snapshot of one scan for report renderers."""

import os
from dataclasses import dataclass, field
from enum import StrEnum
from importlib.metadata import PackageNotFoundError, version
from pathlib import Path, PurePosixPath

from infrapilot.analysis import AnalysisResult, Finding, ResourceIdentity
from infrapilot.analysis.engine import RuleRegistry
from infrapilot.discovery import DiscoveryResult
from infrapilot.parsing import ParseBatchResult
from infrapilot.reporting.thresholds import (
    SeverityThreshold,
    findings_at_or_above,
    scan_exit_code,
)

TOOL_NAME = "infrapilot"


class ScanStatus(StrEnum):
    """Completeness of a scan."""

    COMPLETE = "complete"
    PARTIAL = "partial"
    FAILED = "failed"


@dataclass(frozen=True, slots=True)
class ScanReport:
    """Everything a report renderer needs; parsing and analysis may be absent."""

    discovery: DiscoveryResult
    parsed: ParseBatchResult | None
    analysis: AnalysisResult | None
    registry: RuleRegistry
    threshold: SeverityThreshold
    tool_version: str
    source_root: Path = field(default_factory=lambda: Path(os.getcwd()))

    @property
    def status(self) -> ScanStatus:
        if self.discovery.has_errors:
            return ScanStatus.FAILED
        if self.discovery.is_partial or (
            self.parsed is not None and self.parsed.is_partial
        ):
            return ScanStatus.PARTIAL
        return ScanStatus.COMPLETE

    @property
    def findings(self) -> tuple[Finding, ...]:
        return () if self.analysis is None else self.analysis.findings

    @property
    def failing_findings(self) -> tuple[Finding, ...]:
        return findings_at_or_above(self.findings, self.threshold)

    @property
    def exit_code(self) -> int:
        status = self.status
        return scan_exit_code(
            fatal=status is ScanStatus.FAILED,
            partial=status is ScanStatus.PARTIAL,
            findings=self.findings,
            threshold=self.threshold,
        )


def build_report(
    discovery: DiscoveryResult,
    parsed: ParseBatchResult | None,
    analysis: AnalysisResult | None,
    *,
    threshold: SeverityThreshold,
    registry: RuleRegistry | None = None,
    source_root: Path | None = None,
) -> ScanReport:
    """Create a report snapshot using the default rule registry if none is given."""
    if registry is None:
        from infrapilot.analysis.rules import DEFAULT_RULE_REGISTRY

        registry = DEFAULT_RULE_REGISTRY
    return ScanReport(
        discovery=discovery,
        parsed=parsed,
        analysis=analysis,
        registry=registry,
        threshold=threshold,
        tool_version=tool_version(),
        source_root=Path(os.getcwd()) if source_root is None else source_root,
    )


@dataclass(frozen=True, slots=True)
class ReportPath:
    """A scanned path as written to machine-readable reports."""

    posix: str
    is_relative: bool


def report_path(path: Path, source_root: Path) -> ReportPath:
    """Return ``path`` relative to ``source_root`` when it lies inside it.

    Normalization is lexical: no filesystem access and no symlink resolution
    (discovery already rejects symlinked input components). Paths outside the
    source root, including ``..`` escapes, are reported as absolute paths.
    """
    absolute = os.path.abspath(source_root / path)
    try:
        relative = PurePosixPath(
            Path(os.path.relpath(absolute, os.path.abspath(source_root))).as_posix()
        )
    except ValueError:  # Different drives on Windows.
        return ReportPath(Path(absolute).as_posix(), False)
    if relative.parts[:1] == (os.pardir,):
        return ReportPath(Path(absolute).as_posix(), False)
    return ReportPath(relative.as_posix(), True)


def tool_version() -> str:
    """Return the installed package version, or ``0.0.0`` when not installed."""
    try:
        return version(TOOL_NAME)
    except PackageNotFoundError:
        return "0.0.0"


def resource_reference(identity: ResourceIdentity) -> str:
    """Return a human-readable logical resource reference."""
    if identity.address is not None:
        return identity.address

    reference = f"{identity.api_version or ''} {identity.resource_type}".strip()
    if identity.name is not None:
        if identity.namespace is not None:
            reference += f" {identity.namespace}/{identity.name}"
        else:
            reference += f" {identity.name}"
    elif identity.generate_name is not None:
        reference += f" generateName={identity.generate_name}"
    return reference
