"""Explicit registry for the built-in static-analysis rules."""

from infrapilot.analysis.engine import RuleRegistry
from infrapilot.analysis.rules.kubernetes import (
    LatestImageTagRule,
    MissingReadinessProbesRule,
    MissingResourceLimitsRule,
    PrivilegedContainersRule,
)
from infrapilot.analysis.rules.terraform import (
    PublicS3AclRule,
    UnrestrictedSshIngressRule,
)

DEFAULT_RULE_REGISTRY = RuleRegistry(
    (
        PrivilegedContainersRule(),
        MissingResourceLimitsRule(),
        MissingReadinessProbesRule(),
        LatestImageTagRule(),
        UnrestrictedSshIngressRule(),
        PublicS3AclRule(),
    )
)

__all__ = ["DEFAULT_RULE_REGISTRY"]
