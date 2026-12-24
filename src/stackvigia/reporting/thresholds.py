"""Severity thresholds and the scan exit-code policy."""

from collections.abc import Iterable
from enum import StrEnum
from typing import Final

from stackvigia.analysis import Finding, FindingSeverity

SEVERITY_RANK: Final = {
    FindingSeverity.LOW: 1,
    FindingSeverity.MEDIUM: 2,
    FindingSeverity.HIGH: 3,
    FindingSeverity.CRITICAL: 4,
}

EXIT_CLEAN: Final = 0
EXIT_FINDINGS: Final = 1
EXIT_FATAL: Final = 3
EXIT_PARTIAL: Final = 4


class SeverityThreshold(StrEnum):
    """Minimum finding severity that makes a complete scan fail."""

    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"
    NONE = "none"

    @property
    def minimum_rank(self) -> int | None:
        """Return the lowest failing severity rank, or ``None`` to never fail."""
        if self is SeverityThreshold.NONE:
            return None
        return SEVERITY_RANK[FindingSeverity(self.value)]


def findings_at_or_above(
    findings: Iterable[Finding], threshold: SeverityThreshold
) -> tuple[Finding, ...]:
    """Return the findings whose severity meets or exceeds the threshold."""
    minimum = threshold.minimum_rank
    if minimum is None:
        return ()
    return tuple(
        finding for finding in findings if SEVERITY_RANK[finding.severity] >= minimum
    )


def scan_exit_code(
    *,
    fatal: bool,
    partial: bool,
    findings: Iterable[Finding],
    threshold: SeverityThreshold,
) -> int:
    """Apply the exit-code precedence: fatal, partial, threshold, clean."""
    if fatal:
        return EXIT_FATAL
    if partial:
        return EXIT_PARTIAL
    if findings_at_or_above(findings, threshold):
        return EXIT_FINDINGS
    return EXIT_CLEAN
