"""Literal-only Terraform security rules."""

import ipaddress
from collections.abc import Mapping
from dataclasses import dataclass
from typing import ClassVar

from stackvigia.analysis.models import (
    Finding,
    FindingSeverity,
    NormalizedResource,
    Platform,
    RuleMetadata,
    RuleOutcome,
    UnevaluatedCheck,
    UnevaluatedReason,
)
from stackvigia.analysis.values import (
    AttributeView,
    StaticValue,
    ValueState,
    is_unresolved_expression,
)


@dataclass(frozen=True, slots=True)
class _Issue:
    subject: str
    reason: UnevaluatedReason


@dataclass(frozen=True, slots=True)
class _Evaluation:
    matches: bool = False
    issues: tuple[_Issue, ...] = ()


class UnrestrictedSshIngressRule:
    metadata: ClassVar = RuleMetadata(
        id="TF-001",
        title="Unrestricted SSH security-group ingress",
        severity=FindingSeverity.HIGH,
        remediation="Restrict SSH ingress to trusted sources.",
    )
    _resource_types: ClassVar = {
        "aws_security_group",
        "aws_security_group_rule",
        "aws_vpc_security_group_ingress_rule",
    }

    def applies_to(self, resource: NormalizedResource) -> bool:
        return (
            resource.identity.platform is Platform.TERRAFORM
            and resource.identity.resource_type in self._resource_types
        )

    def evaluate(self, resource: NormalizedResource) -> RuleOutcome:
        resource_type = resource.identity.resource_type
        if resource_type == "aws_security_group":
            return self._evaluate_security_group(resource)
        if resource_type == "aws_security_group_rule":
            return self._evaluate_standalone_rule(resource)
        evaluation = _evaluate_vpc_rule(resource.attributes, "rule")
        return _outcome(
            self.metadata,
            resource,
            "rule",
            evaluation,
        )

    def _evaluate_security_group(self, resource: NormalizedResource) -> RuleOutcome:
        findings: list[Finding] = []
        unevaluated: list[UnevaluatedCheck] = []
        ingress = resource.attributes.at("ingress", terraform=True)
        if ingress is None:
            unevaluated.append(_unknown(self.metadata, resource, "ingress"))
        elif ingress.state is ValueState.UNRESOLVED:
            unevaluated.append(
                _unknown(
                    self.metadata,
                    resource,
                    "ingress",
                    UnevaluatedReason.UNRESOLVED_EXPRESSION,
                )
            )
        elif not _is_absent(ingress):
            if not isinstance(ingress.value, list):
                unevaluated.append(_unknown(self.metadata, resource, "ingress"))
            else:
                for index, block in enumerate(ingress.value):
                    subject = f"ingress[{index}]"
                    if not isinstance(block, Mapping):
                        unevaluated.append(_unknown(self.metadata, resource, subject))
                        continue
                    evaluation = _evaluate_legacy_rule(AttributeView(block), subject)
                    outcome = _outcome(self.metadata, resource, subject, evaluation)
                    findings.extend(outcome.findings)
                    unevaluated.extend(outcome.unevaluated)

        dynamic = resource.attributes.at("dynamic", terraform=True)
        if dynamic is not None and isinstance(dynamic.value, list):
            for index, block in enumerate(dynamic.value):
                if isinstance(block, Mapping) and "ingress" in block:
                    unevaluated.append(
                        _unknown(
                            self.metadata,
                            resource,
                            f"dynamic[{index}].ingress",
                            UnevaluatedReason.DYNAMIC_BLOCK,
                        )
                    )
        return RuleOutcome(tuple(findings), tuple(unevaluated))

    def _evaluate_standalone_rule(self, resource: NormalizedResource) -> RuleOutcome:
        rule_type = resource.attributes.at("type", terraform=True)
        if rule_type is None or _is_absent(rule_type):
            return RuleOutcome(
                unevaluated=(_unknown(self.metadata, resource, "rule.type"),)
            )
        if rule_type.state is ValueState.UNRESOLVED:
            return RuleOutcome(
                unevaluated=(
                    _unknown(
                        self.metadata,
                        resource,
                        "rule.type",
                        UnevaluatedReason.UNRESOLVED_EXPRESSION,
                    ),
                )
            )
        if not isinstance(rule_type.value, str):
            return RuleOutcome(
                unevaluated=(_unknown(self.metadata, resource, "rule.type"),)
            )
        if rule_type.value != "ingress":
            return RuleOutcome()
        evaluation = _evaluate_legacy_rule(resource.attributes, "rule")
        return _outcome(self.metadata, resource, "rule", evaluation)


class PublicS3AclRule:
    metadata: ClassVar = RuleMetadata(
        id="TF-002",
        title="Explicitly public AWS S3 ACL configuration",
        severity=FindingSeverity.HIGH,
        remediation=(
            "Remove the public canned ACL and grant access through "
            "least-privilege policies."
        ),
    )
    _public_acls: ClassVar = frozenset({"public-read", "public-read-write"})

    def applies_to(self, resource: NormalizedResource) -> bool:
        return (
            resource.identity.platform is Platform.TERRAFORM
            and resource.identity.resource_type
            in {"aws_s3_bucket", "aws_s3_bucket_acl"}
        )

    def evaluate(self, resource: NormalizedResource) -> RuleOutcome:
        acl = resource.attributes.at("acl", terraform=True)
        if acl is None:
            return RuleOutcome(unevaluated=(_unknown(self.metadata, resource, "acl"),))
        if acl.state is ValueState.UNRESOLVED:
            return RuleOutcome(
                unevaluated=(
                    _unknown(
                        self.metadata,
                        resource,
                        "acl",
                        UnevaluatedReason.UNRESOLVED_EXPRESSION,
                    ),
                )
            )
        if _is_absent(acl):
            if self._has_access_control_policy(resource):
                return RuleOutcome(
                    unevaluated=(
                        _unknown(self.metadata, resource, "access_control_policy"),
                    )
                )
            return RuleOutcome()
        if not isinstance(acl.value, str):
            return RuleOutcome(unevaluated=(_unknown(self.metadata, resource, "acl"),))
        if acl.value not in self._public_acls:
            return RuleOutcome()
        return RuleOutcome(
            findings=(
                _finding(
                    self.metadata,
                    resource,
                    "acl",
                    "S3 configuration explicitly declares a public canned ACL.",
                ),
            )
        )

    def _has_access_control_policy(self, resource: NormalizedResource) -> bool:
        if resource.identity.resource_type != "aws_s3_bucket_acl":
            return False
        policy = resource.attributes.at("access_control_policy", terraform=True)
        return policy is not None and policy.state is not ValueState.MISSING


def _evaluate_legacy_rule(attributes: AttributeView, subject: str) -> _Evaluation:
    protocol, issues = _protocol(attributes, "protocol", subject)
    if protocol is None:
        return _Evaluation(issues=issues)
    if protocol not in {"tcp", "-1"}:
        return _Evaluation()
    if protocol == "tcp":
        allows_ssh, port_issues = _ports_allow_ssh(attributes, subject)
        issues += port_issues
        if not allows_ssh:
            return _Evaluation(issues=issues)
    cidr_match, cidr_issues = _legacy_cidrs(attributes, subject)
    return _Evaluation(cidr_match, issues + cidr_issues)


def _evaluate_vpc_rule(attributes: AttributeView, subject: str) -> _Evaluation:
    protocol, issues = _protocol(attributes, "ip_protocol", subject)
    if protocol is None:
        return _Evaluation(issues=issues)
    if protocol not in {"tcp", "-1"}:
        return _Evaluation()
    if protocol == "tcp":
        allows_ssh, port_issues = _ports_allow_ssh(attributes, subject)
        issues += port_issues
        if not allows_ssh:
            return _Evaluation(issues=issues)
    cidr_match, cidr_issues = _vpc_cidrs(attributes, subject)
    return _Evaluation(cidr_match, issues + cidr_issues)


def _protocol(
    attributes: AttributeView, key: str, subject: str
) -> tuple[str | None, tuple[_Issue, ...]]:
    field = f"{subject}.{key}"
    value = attributes.at(key, terraform=True)
    if value is None or _is_absent(value):
        return None, (_Issue(field, UnevaluatedReason.UNSUPPORTED_SHAPE),)
    if value.state is ValueState.UNRESOLVED:
        return None, (_Issue(field, UnevaluatedReason.UNRESOLVED_EXPRESSION),)
    if not isinstance(value.value, str):
        return None, (_Issue(field, UnevaluatedReason.UNSUPPORTED_SHAPE),)
    return value.value, ()


def _ports_allow_ssh(
    attributes: AttributeView, subject: str
) -> tuple[bool, tuple[_Issue, ...]]:
    ports: list[int] = []
    issues: list[_Issue] = []
    for key in ("from_port", "to_port"):
        field = f"{subject}.{key}"
        value = attributes.at(key, terraform=True)
        if value is None or _is_absent(value):
            issues.append(_Issue(field, UnevaluatedReason.UNSUPPORTED_SHAPE))
        elif value.state is ValueState.UNRESOLVED:
            issues.append(_Issue(field, UnevaluatedReason.UNRESOLVED_EXPRESSION))
        elif not isinstance(value.value, int) or isinstance(value.value, bool):
            issues.append(_Issue(field, UnevaluatedReason.UNSUPPORTED_SHAPE))
        else:
            ports.append(value.value)
    if issues:
        return False, tuple(issues)
    from_port, to_port = ports
    range_issues = tuple(
        _Issue(f"{subject}.{key}", UnevaluatedReason.UNSUPPORTED_SHAPE)
        for key, port in zip(("from_port", "to_port"), ports, strict=True)
        if not 0 <= port <= 65535
    )
    if range_issues:
        return False, range_issues
    if from_port > to_port:
        return False, (
            _Issue(f"{subject}.from_port", UnevaluatedReason.UNSUPPORTED_SHAPE),
        )
    return from_port <= 22 <= to_port, ()


def _legacy_cidrs(
    attributes: AttributeView, subject: str
) -> tuple[bool, tuple[_Issue, ...]]:
    matches = False
    issues: list[_Issue] = []
    for field_name, version in (("cidr_blocks", 4), ("ipv6_cidr_blocks", 6)):
        field = f"{subject}.{field_name}"
        value = attributes.at(field_name, terraform=True)
        if value is None:
            issues.append(_Issue(field, UnevaluatedReason.UNSUPPORTED_SHAPE))
            continue
        if _is_absent(value):
            continue
        if value.state is ValueState.UNRESOLVED:
            issues.append(_Issue(field, UnevaluatedReason.UNRESOLVED_EXPRESSION))
            continue
        if not isinstance(value.value, list):
            issues.append(_Issue(field, UnevaluatedReason.UNSUPPORTED_SHAPE))
            continue
        for index, item in enumerate(value.value):
            item_subject = f"{field}[{index}]"
            if is_unresolved_expression(item):
                issues.append(
                    _Issue(item_subject, UnevaluatedReason.UNRESOLVED_EXPRESSION)
                )
                continue
            if not isinstance(item, str):
                issues.append(_Issue(item_subject, UnevaluatedReason.UNSUPPORTED_SHAPE))
                continue
            unrestricted = _is_unrestricted_cidr(item, version)
            if unrestricted is None:
                issues.append(_Issue(item_subject, UnevaluatedReason.UNSUPPORTED_SHAPE))
            elif unrestricted:
                matches = True
    return matches, tuple(issues)


def _vpc_cidrs(
    attributes: AttributeView, subject: str
) -> tuple[bool, tuple[_Issue, ...]]:
    matches = False
    issues: list[_Issue] = []
    for field_name, version in (("cidr_ipv4", 4), ("cidr_ipv6", 6)):
        field = f"{subject}.{field_name}"
        value = attributes.at(field_name, terraform=True)
        if value is None:
            issues.append(_Issue(field, UnevaluatedReason.UNSUPPORTED_SHAPE))
        elif _is_absent(value):
            continue
        elif value.state is ValueState.UNRESOLVED:
            issues.append(_Issue(field, UnevaluatedReason.UNRESOLVED_EXPRESSION))
        elif not isinstance(value.value, str):
            issues.append(_Issue(field, UnevaluatedReason.UNSUPPORTED_SHAPE))
        else:
            unrestricted = _is_unrestricted_cidr(value.value, version)
            if unrestricted is None:
                issues.append(_Issue(field, UnevaluatedReason.UNSUPPORTED_SHAPE))
            elif unrestricted:
                matches = True
    return matches, tuple(issues)


def _is_unrestricted_cidr(value: str, version: int) -> bool | None:
    try:
        network = ipaddress.ip_network(value, strict=True)
    except ValueError:
        return None
    if network.version != version:
        return None
    return network.prefixlen == 0


def _is_absent(value: StaticValue) -> bool:
    return value.state is ValueState.MISSING or (
        value.state is ValueState.CONCRETE and value.value is None
    )


def _outcome(
    metadata: RuleMetadata,
    resource: NormalizedResource,
    subject: str,
    evaluation: _Evaluation,
) -> RuleOutcome:
    findings = ()
    if evaluation.matches:
        findings = (
            _finding(
                metadata,
                resource,
                subject,
                "Security group ingress declares SSH access from an unrestricted CIDR.",
            ),
        )
    unevaluated = tuple(
        _unknown(metadata, resource, issue.subject, issue.reason)
        for issue in evaluation.issues
    )
    return RuleOutcome(findings, unevaluated)


def _finding(
    metadata: RuleMetadata,
    resource: NormalizedResource,
    subject: str,
    message: str,
) -> Finding:
    return Finding(
        rule_id=metadata.id,
        severity=metadata.severity,
        resource=resource.identity,
        subject=subject,
        message=message,
        remediation=metadata.remediation,
    )


def _unknown(
    metadata: RuleMetadata,
    resource: NormalizedResource,
    subject: str,
    reason: UnevaluatedReason = UnevaluatedReason.UNSUPPORTED_SHAPE,
) -> UnevaluatedCheck:
    return UnevaluatedCheck(metadata.id, resource.identity, subject, reason)
