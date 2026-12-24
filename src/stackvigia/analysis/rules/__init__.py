"""Explicit registry for the built-in static-analysis rules."""

from stackvigia.analysis.engine import RuleRegistry
from stackvigia.analysis.rules.kubernetes import (
    LatestImageTagRule,
    MissingReadinessProbesRule,
    MissingResourceLimitsRule,
    PrivilegedContainersRule,
)
from stackvigia.analysis.rules.terraform import (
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
