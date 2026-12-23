"""Conservative Kubernetes workload security rules."""

from collections.abc import Mapping
from dataclasses import dataclass
from typing import ClassVar

from infrapilot.analysis.models import (
    Finding,
    FindingSeverity,
    NormalizedResource,
    Platform,
    RuleMetadata,
    RuleOutcome,
    UnevaluatedCheck,
    UnevaluatedReason,
)
from infrapilot.analysis.values import AttributeView, StaticValue, ValueState


@dataclass(frozen=True, slots=True)
class _Container:
    subject: str
    attributes: AttributeView


@dataclass(frozen=True, slots=True)
class _WorkloadInspection:
    containers: tuple[_Container, ...]
    unsupported: tuple[str, ...]


_POD_SPEC_PATHS = {
    ("v1", "Pod"): ("spec",),
    ("apps/v1", "Deployment"): ("spec", "template", "spec"),
    ("apps/v1", "StatefulSet"): ("spec", "template", "spec"),
    ("apps/v1", "DaemonSet"): ("spec", "template", "spec"),
    ("apps/v1", "ReplicaSet"): ("spec", "template", "spec"),
    ("batch/v1", "Job"): ("spec", "template", "spec"),
    ("batch/v1", "CronJob"): (
        "spec",
        "jobTemplate",
        "spec",
        "template",
        "spec",
    ),
    ("v1", "ReplicationController"): ("spec", "template", "spec"),
}


class PrivilegedContainersRule:
    metadata: ClassVar = RuleMetadata(
        id="K8S-001",
        title="Explicitly privileged containers",
        severity=FindingSeverity.HIGH,
        remediation=(
            "Remove privileged mode or set securityContext.privileged to false."
        ),
    )

    def applies_to(self, resource: NormalizedResource) -> bool:
        return _is_supported_workload(resource)

    def evaluate(self, resource: NormalizedResource) -> RuleOutcome:
        inspection = _inspect_workload(resource, include_init=True)
        assert inspection is not None
        findings: list[Finding] = []
        unevaluated = list(_unsupported(self.metadata, resource, inspection))
        for container in inspection.containers:
            subject = f"{container.subject}.securityContext.privileged"
            value = container.attributes.at("securityContext", "privileged")
            if value is None:
                unevaluated.append(_unknown(self.metadata, resource, subject))
            elif value.state is ValueState.UNRESOLVED:
                unevaluated.append(
                    _unknown(
                        self.metadata,
                        resource,
                        subject,
                        UnevaluatedReason.UNRESOLVED_EXPRESSION,
                    )
                )
            elif value.state is ValueState.CONCRETE:
                if value.value is True:
                    findings.append(
                        _finding(
                            self.metadata,
                            resource,
                            container.subject,
                            "Container explicitly enables privileged mode.",
                        )
                    )
                elif value.value is not False and value.value is not None:
                    unevaluated.append(_unknown(self.metadata, resource, subject))
        return _outcome(findings, unevaluated)


class MissingResourceLimitsRule:
    metadata: ClassVar = RuleMetadata(
        id="K8S-002",
        title="Missing CPU or memory resource limits",
        severity=FindingSeverity.MEDIUM,
        remediation=(
            "Declare appropriate resources.limits.cpu and "
            "resources.limits.memory values."
        ),
    )

    def applies_to(self, resource: NormalizedResource) -> bool:
        return _is_supported_workload(resource)

    def evaluate(self, resource: NormalizedResource) -> RuleOutcome:
        inspection = _inspect_workload(resource, include_init=True)
        assert inspection is not None
        findings: list[Finding] = []
        unevaluated = list(_unsupported(self.metadata, resource, inspection))
        for container in inspection.containers:
            self._evaluate_container(resource, container, findings, unevaluated)
        return _outcome(findings, unevaluated)

    def _evaluate_container(
        self,
        resource: NormalizedResource,
        container: _Container,
        findings: list[Finding],
        unevaluated: list[UnevaluatedCheck],
    ) -> None:
        resources = container.attributes.at("resources")
        resources_subject = f"{container.subject}.resources"
        if resources is None:
            unevaluated.append(_unknown(self.metadata, resource, resources_subject))
            return
        if _is_absent(resources):
            self._add_missing(resource, container, findings, ("cpu", "memory"))
            return
        if not _is_mapping(resources):
            unevaluated.append(_unknown(self.metadata, resource, resources_subject))
            return

        limits = AttributeView(resources.value).at("limits")
        limits_subject = f"{resources_subject}.limits"
        if limits is None:
            unevaluated.append(_unknown(self.metadata, resource, limits_subject))
            return
        if _is_absent(limits):
            self._add_missing(resource, container, findings, ("cpu", "memory"))
            return
        if not _is_mapping(limits):
            unevaluated.append(_unknown(self.metadata, resource, limits_subject))
            return

        limits_view = AttributeView(limits.value)
        missing: list[str] = []
        for name in ("cpu", "memory"):
            subject = f"{limits_subject}.{name}"
            value = limits_view.at(name)
            if value is None:
                unevaluated.append(_unknown(self.metadata, resource, subject))
            elif _is_absent(value):
                missing.append(name)
            elif value.state is ValueState.UNRESOLVED:
                unevaluated.append(
                    _unknown(
                        self.metadata,
                        resource,
                        subject,
                        UnevaluatedReason.UNRESOLVED_EXPRESSION,
                    )
                )
            elif not _is_quantity_scalar(value.value):
                unevaluated.append(_unknown(self.metadata, resource, subject))
        if missing:
            self._add_missing(resource, container, findings, tuple(missing))

    def _add_missing(
        self,
        resource: NormalizedResource,
        container: _Container,
        findings: list[Finding],
        missing: tuple[str, ...],
    ) -> None:
        if missing == ("cpu", "memory"):
            message = "Container does not declare CPU or memory resource limits."
        else:
            message = f"Container does not declare a {missing[0]} resource limit."
        findings.append(_finding(self.metadata, resource, container.subject, message))


class MissingReadinessProbesRule:
    metadata: ClassVar = RuleMetadata(
        id="K8S-003",
        title="Missing readiness probes in Deployment application containers",
        severity=FindingSeverity.MEDIUM,
        remediation="Add a readinessProbe appropriate for each application container.",
    )

    def applies_to(self, resource: NormalizedResource) -> bool:
        identity = resource.identity
        return (
            identity.platform is Platform.KUBERNETES
            and identity.api_version == "apps/v1"
            and identity.resource_type == "Deployment"
        )

    def evaluate(self, resource: NormalizedResource) -> RuleOutcome:
        inspection = _inspect_workload(resource, include_init=False)
        assert inspection is not None
        findings: list[Finding] = []
        unevaluated = list(_unsupported(self.metadata, resource, inspection))
        for container in inspection.containers:
            subject = f"{container.subject}.readinessProbe"
            probe = container.attributes.at("readinessProbe")
            if probe is None:
                unevaluated.append(_unknown(self.metadata, resource, subject))
            elif _is_absent(probe):
                findings.append(
                    _finding(
                        self.metadata,
                        resource,
                        container.subject,
                        "Application container does not declare a readiness probe.",
                    )
                )
            elif probe.state is ValueState.UNRESOLVED:
                unevaluated.append(
                    _unknown(
                        self.metadata,
                        resource,
                        subject,
                        UnevaluatedReason.UNRESOLVED_EXPRESSION,
                    )
                )
            elif not isinstance(probe.value, Mapping) or not probe.value:
                unevaluated.append(_unknown(self.metadata, resource, subject))
        return _outcome(findings, unevaluated)


class LatestImageTagRule:
    metadata: ClassVar = RuleMetadata(
        id="K8S-004",
        title="Container images explicitly using the latest tag",
        severity=FindingSeverity.MEDIUM,
        remediation="Pin container images to a specific version tag or digest.",
    )

    def applies_to(self, resource: NormalizedResource) -> bool:
        return _is_supported_workload(resource)

    def evaluate(self, resource: NormalizedResource) -> RuleOutcome:
        inspection = _inspect_workload(resource, include_init=True)
        assert inspection is not None
        findings: list[Finding] = []
        unevaluated = list(_unsupported(self.metadata, resource, inspection))
        for container in inspection.containers:
            subject = f"{container.subject}.image"
            image = container.attributes.at("image")
            if image is None:
                unevaluated.append(_unknown(self.metadata, resource, subject))
            elif image.state is ValueState.MISSING:
                continue
            elif image.state is ValueState.UNRESOLVED:
                unevaluated.append(
                    _unknown(
                        self.metadata,
                        resource,
                        subject,
                        UnevaluatedReason.UNRESOLVED_EXPRESSION,
                    )
                )
            elif not isinstance(image.value, str):
                unevaluated.append(_unknown(self.metadata, resource, subject))
            else:
                latest = _explicit_latest_tag(image.value)
                if latest is None:
                    unevaluated.append(_unknown(self.metadata, resource, subject))
                elif latest:
                    findings.append(
                        _finding(
                            self.metadata,
                            resource,
                            container.subject,
                            "Container image explicitly uses the latest tag.",
                        )
                    )
        return _outcome(findings, unevaluated)


def _is_supported_workload(resource: NormalizedResource) -> bool:
    identity = resource.identity
    return (
        identity.platform is Platform.KUBERNETES
        and (identity.api_version, identity.resource_type) in _POD_SPEC_PATHS
    )


def _inspect_workload(
    resource: NormalizedResource, *, include_init: bool
) -> _WorkloadInspection | None:
    identity = resource.identity
    pod_path = _POD_SPEC_PATHS.get((identity.api_version, identity.resource_type))
    if pod_path is None:
        return None

    pod_spec = resource.attributes.at(*pod_path)
    pod_subject = ".".join(pod_path)
    if pod_spec is None or not _is_mapping(pod_spec):
        return _WorkloadInspection((), (pod_subject,))

    containers: list[_Container] = []
    unsupported: list[str] = []
    fields = ["containers"]
    if include_init:
        fields.append("initContainers")
    pod_view = AttributeView(pod_spec.value)
    for field in fields:
        value = pod_view.at(field)
        subject = f"{pod_subject}.{field}"
        required = field == "containers"
        if value is not None and value.state is ValueState.MISSING:
            if required:
                unsupported.append(subject)
            continue
        if value is None or not isinstance(value.value, list):
            unsupported.append(subject)
            continue
        if not value.value:
            if required:
                unsupported.append(subject)
            continue
        for index, container in enumerate(value.value):
            container_subject = f"{subject}[{index}]"
            if not isinstance(container, Mapping):
                unsupported.append(container_subject)
                continue
            containers.append(_Container(container_subject, AttributeView(container)))
    return _WorkloadInspection(tuple(containers), tuple(unsupported))


def _is_absent(value: StaticValue) -> bool:
    return value.state is ValueState.MISSING or (
        value.state is ValueState.CONCRETE and value.value is None
    )


def _is_mapping(value: StaticValue) -> bool:
    return value.state is ValueState.CONCRETE and isinstance(value.value, Mapping)


def _is_quantity_scalar(value: object) -> bool:
    return isinstance(value, str | int | float) and not isinstance(value, bool)


def _explicit_latest_tag(image: str) -> bool | None:
    if not image or image != image.strip():
        return None
    if "@" in image:
        return False
    final_component = image.rsplit("/", 1)[-1]
    separator_count = final_component.count(":")
    if separator_count == 0:
        return False
    if separator_count != 1:
        return None
    repository, tag = final_component.rsplit(":", 1)
    if not repository or not tag:
        return None
    return tag == "latest"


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


def _unsupported(
    metadata: RuleMetadata,
    resource: NormalizedResource,
    inspection: _WorkloadInspection,
) -> tuple[UnevaluatedCheck, ...]:
    return tuple(
        _unknown(metadata, resource, subject) for subject in inspection.unsupported
    )


def _outcome(
    findings: list[Finding], unevaluated: list[UnevaluatedCheck]
) -> RuleOutcome:
    return RuleOutcome(tuple(findings), tuple(unevaluated))
