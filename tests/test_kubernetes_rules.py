"""Synthetic positive, negative, edge, and malformed Kubernetes rule cases."""

from pathlib import Path
from typing import Any

import pytest
import yaml

from infrapilot.analysis import (
    AnalysisResult,
    FindingSeverity,
    Rule,
    RuleRegistry,
    UnevaluatedReason,
    analyze,
)
from infrapilot.analysis.rules.kubernetes import (
    LatestImageTagRule,
    MissingReadinessProbesRule,
    MissingResourceLimitsRule,
    PrivilegedContainersRule,
)
from infrapilot.parsing import DEFAULT_PARSE_LIMITS, ParseBatchResult
from infrapilot.parsing.yaml import parse_yaml

_WORKLOAD_KINDS = [
    ("v1", "Pod"),
    ("apps/v1", "Deployment"),
    ("apps/v1", "StatefulSet"),
    ("apps/v1", "DaemonSet"),
    ("apps/v1", "ReplicaSet"),
    ("batch/v1", "Job"),
    ("batch/v1", "CronJob"),
    ("v1", "ReplicationController"),
]


def _workload(
    containers: Any,
    *,
    api_version: str = "apps/v1",
    kind: str = "Deployment",
    init_containers: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    pod_spec: dict[str, Any] = {"containers": containers}
    if init_containers is not None:
        pod_spec["initContainers"] = init_containers
    resource: dict[str, Any] = {
        "apiVersion": api_version,
        "kind": kind,
        "metadata": {"name": "synthetic", "namespace": "testing"},
    }
    if kind == "Pod":
        resource["spec"] = pod_spec
    elif kind == "CronJob":
        resource["spec"] = {"jobTemplate": {"spec": {"template": {"spec": pod_spec}}}}
    else:
        resource["spec"] = {"template": {"spec": pod_spec}}
    return resource


def _analyze(resource: dict[str, Any], rule: Rule) -> AnalysisResult:
    path = Path("workload.yaml")
    parsed_file = parse_yaml(
        path,
        yaml.safe_dump(resource, sort_keys=False),
        DEFAULT_PARSE_LIMITS,
    )
    assert parsed_file.succeeded
    assert not parsed_file.diagnostics
    return analyze(
        ParseBatchResult(files=(parsed_file,)), registry=RuleRegistry((rule,))
    )


@pytest.mark.parametrize(("api_version", "kind"), _WORKLOAD_KINDS)
def test_privileged_containers_are_detected_in_supported_workloads(
    api_version: str, kind: str
) -> None:
    resource = _workload(
        [{"name": "app", "securityContext": {"privileged": True}}],
        api_version=api_version,
        kind=kind,
    )

    result = _analyze(resource, PrivilegedContainersRule())

    assert len(result.findings) == 1
    finding = result.findings[0]
    assert finding.rule_id == "K8S-001"
    assert finding.severity is FindingSeverity.HIGH
    assert finding.resource.source.path == Path("workload.yaml")
    assert finding.resource.source.document == 1
    assert finding.subject.endswith("containers[0]")
    assert result.unevaluated == ()


@pytest.mark.parametrize("security_context", [None, {}, {"privileged": False}])
def test_non_privileged_containers_do_not_find(
    security_context: dict[str, Any] | None,
) -> None:
    container: dict[str, Any] = {"name": "app"}
    if security_context is not None:
        container["securityContext"] = security_context

    result = _analyze(_workload([container]), PrivilegedContainersRule())

    assert result.findings == ()
    assert result.unevaluated == ()


def test_privileged_init_container_is_detected() -> None:
    resource = _workload(
        [{"name": "app"}],
        init_containers=[{"name": "setup", "securityContext": {"privileged": True}}],
    )

    result = _analyze(resource, PrivilegedContainersRule())

    assert result.findings[0].subject.endswith("initContainers[0]")


def test_non_boolean_privileged_value_is_unevaluated() -> None:
    resource = _workload([{"name": "app", "securityContext": {"privileged": "true"}}])

    result = _analyze(resource, PrivilegedContainersRule())

    assert result.findings == ()
    assert result.unevaluated[0].reason is UnevaluatedReason.UNSUPPORTED_SHAPE


@pytest.mark.parametrize(
    "rule",
    [
        PrivilegedContainersRule(),
        MissingResourceLimitsRule(),
        MissingReadinessProbesRule(),
        LatestImageTagRule(),
    ],
)
@pytest.mark.parametrize("containers", [None, [], "not-a-list", {}])
def test_empty_or_malformed_required_container_lists_are_unevaluated(
    containers: object, rule: Rule
) -> None:
    result = _analyze(_workload(containers), rule)

    assert result.findings == ()
    assert len(result.unevaluated) == 1
    assert result.unevaluated[0].subject.endswith(".containers")
    assert result.unevaluated[0].reason is UnevaluatedReason.UNSUPPORTED_SHAPE


@pytest.mark.parametrize(
    "rule",
    [
        PrivilegedContainersRule(),
        MissingResourceLimitsRule(),
        MissingReadinessProbesRule(),
        LatestImageTagRule(),
    ],
)
def test_missing_required_container_list_is_unevaluated(rule: Rule) -> None:
    resource = _workload([])
    del resource["spec"]["template"]["spec"]["containers"]

    result = _analyze(resource, rule)

    assert result.findings == ()
    assert len(result.unevaluated) == 1
    assert result.unevaluated[0].subject.endswith(".containers")


@pytest.mark.parametrize("init_containers", [None, []])
def test_missing_or_empty_optional_init_containers_do_not_warn(
    init_containers: list[dict[str, Any]] | None,
) -> None:
    resource = _workload(
        [{"name": "app", "securityContext": {"privileged": False}}],
        init_containers=init_containers,
    )

    result = _analyze(resource, PrivilegedContainersRule())

    assert result.findings == ()
    assert result.unevaluated == ()


@pytest.mark.parametrize("init_containers", [None, {}, "not-a-list"])
def test_malformed_present_optional_init_containers_are_unevaluated(
    init_containers: object,
) -> None:
    resource = _workload([{"name": "app"}])
    resource["spec"]["template"]["spec"]["initContainers"] = init_containers

    result = _analyze(resource, PrivilegedContainersRule())

    assert result.findings == ()
    assert len(result.unevaluated) == 1
    assert result.unevaluated[0].subject.endswith(".initContainers")


@pytest.mark.parametrize(
    ("resources", "missing_name"),
    [
        (None, "cpu"),
        ({}, "cpu"),
        ({"limits": {}}, "cpu"),
        ({"limits": {"cpu": "1"}}, "memory"),
        ({"limits": {"memory": "1Gi"}}, "cpu"),
    ],
)
def test_missing_resource_limits_are_detected(
    resources: dict[str, Any] | None, missing_name: str
) -> None:
    result = _analyze(
        _workload([{"name": "app", "resources": resources}]),
        MissingResourceLimitsRule(),
    )

    assert len(result.findings) == 1
    assert result.findings[0].rule_id == "K8S-002"
    assert missing_name in result.findings[0].message.lower()
    assert result.unevaluated == ()


def test_declared_cpu_and_memory_limits_do_not_find() -> None:
    resource = _workload(
        [
            {
                "name": "app",
                "resources": {"limits": {"cpu": "500m", "memory": "512Mi"}},
            }
        ]
    )

    result = _analyze(resource, MissingResourceLimitsRule())

    assert result.findings == ()
    assert result.unevaluated == ()


@pytest.mark.parametrize(
    "resources",
    [[], {"limits": []}, {"limits": {"cpu": {}, "memory": "1Gi"}}],
)
def test_malformed_resource_limits_are_unevaluated(resources: object) -> None:
    result = _analyze(
        _workload([{"name": "app", "resources": resources}]),
        MissingResourceLimitsRule(),
    )

    assert result.findings == ()
    assert result.unevaluated


def test_missing_limit_and_malformed_sibling_preserve_both_outcomes() -> None:
    resource = _workload([{"name": "app", "resources": {"limits": {"cpu": {}}}}])

    result = _analyze(resource, MissingResourceLimitsRule())

    assert len(result.findings) == 1
    assert "memory" in result.findings[0].message
    assert len(result.unevaluated) == 1


@pytest.mark.parametrize("probe", [None, {"httpGet": {"path": "/ready", "port": 80}}])
def test_readiness_probe_absence_and_presence(probe: object) -> None:
    container: dict[str, Any] = {"name": "app"}
    if probe is not None:
        container["readinessProbe"] = probe
    result = _analyze(_workload([container]), MissingReadinessProbesRule())
    expected_findings = 0 if probe is not None else 1

    assert len(result.findings) == expected_findings
    assert result.unevaluated == ()


def test_null_readiness_probe_is_missing() -> None:
    result = _analyze(
        _workload([{"name": "app", "readinessProbe": None}]),
        MissingReadinessProbesRule(),
    )

    assert [finding.rule_id for finding in result.findings] == ["K8S-003"]


def test_empty_readiness_probe_is_unevaluated_not_compliant() -> None:
    result = _analyze(
        _workload([{"name": "app", "readinessProbe": {}}]),
        MissingReadinessProbesRule(),
    )

    assert result.findings == ()
    assert result.unevaluated


def test_readiness_rule_ignores_init_containers_and_other_workloads() -> None:
    stateful_set = _workload([{"name": "app"}], kind="StatefulSet")
    deployment = _workload(
        [{"name": "app", "readinessProbe": {"exec": {"command": ["true"]}}}],
        init_containers=[{"name": "setup"}],
    )

    assert _analyze(stateful_set, MissingReadinessProbesRule()).findings == ()
    assert _analyze(deployment, MissingReadinessProbesRule()).findings == ()


@pytest.mark.parametrize(
    "image",
    [
        "nginx:latest",
        "registry.example:5000/team/web:latest",
        "docker.io/library/nginx:latest",
    ],
)
def test_explicit_latest_image_tag_is_detected(image: str) -> None:
    result = _analyze(
        _workload([{"name": "app", "image": image}]), LatestImageTagRule()
    )

    assert [finding.rule_id for finding in result.findings] == ["K8S-004"]
    assert result.unevaluated == ()


@pytest.mark.parametrize(
    "image",
    [
        "nginx",
        "nginx:stable",
        "nginx:Latest",
        "registry.example:5000/team/web",
        "nginx@sha256:abcdef",
        "nginx:latest@sha256:abcdef",
        "registry.example:5000/team/web:1.2.3",
    ],
)
def test_non_latest_or_digest_pinned_images_do_not_find(image: str) -> None:
    result = _analyze(
        _workload([{"name": "app", "image": image}]), LatestImageTagRule()
    )

    assert result.findings == ()
    assert result.unevaluated == ()


def test_latest_finding_does_not_expose_image_value() -> None:
    image = "registry.invalid/synthetic-sensitive-image:latest"
    result = _analyze(
        _workload([{"name": "app", "image": image}]), LatestImageTagRule()
    )

    assert image not in str(result.findings)
    assert "synthetic-sensitive-image" not in str(result.findings)


@pytest.mark.parametrize(
    "image", [None, 42, "", ":latest", "nginx:", "nginx::latest", " nginx:latest"]
)
def test_missing_or_malformed_image_values_are_unevaluated(image: object) -> None:
    result = _analyze(
        _workload([{"name": "app", "image": image}]), LatestImageTagRule()
    )

    assert result.findings == ()
    assert result.unevaluated


def test_omitted_image_is_not_an_explicit_latest_tag() -> None:
    result = _analyze(_workload([{"name": "app"}]), LatestImageTagRule())

    assert result.findings == ()
    assert result.unevaluated == ()


def test_custom_resources_and_list_wrappers_are_not_assumed_to_be_workloads() -> None:
    custom = {
        "apiVersion": "example.io/v1",
        "kind": "Deployment",
        "spec": {"template": {"spec": {"containers": [{"image": "nginx:latest"}]}}},
    }
    wrapper = {
        "apiVersion": "v1",
        "kind": "List",
        "items": [_workload([{"image": "nginx:latest"}], api_version="v1", kind="Pod")],
    }

    assert _analyze(custom, LatestImageTagRule()).findings == ()
    assert _analyze(wrapper, LatestImageTagRule()).findings == ()
