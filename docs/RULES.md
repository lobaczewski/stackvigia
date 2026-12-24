# StackVigia rule reference

StackVigia 0.1.0 has six built-in rules: three high and three medium. There are no low or critical rules yet, although `--fail-on low` and `--fail-on critical` are accepted.

Every rule inspects **declared configuration** only. A rule reports a finding only when a concrete, literal declaration matches. StackVigia does not evaluate Terraform variables, expressions, modules or `count`/`for_each`, render templates, contact a cluster or cloud API, or model effective permissions, admission controllers or network paths. The rules are not a compliance benchmark and do not claim complete coverage of any risk.

Each rule has three possible outcomes for each place it checks:

- **Finding:** a concrete declaration matches the rule.
- **Unevaluated check:** the value is an unresolved expression, a dynamic block, or a shape the rule does not support. These are informational (`STATIC_ANALYSIS_LIMIT` in text output, `unevaluated_checks` in JSON) and never change the exit status.
- **No result:** the declaration is present and does not match, or the field is absent where absence is acceptable for that rule.

Parsing problems are separate from all three: they are diagnostics (such as `INVALID_YAML`) and make the scan partial (exit `4`).

## Summary

| Rule | Severity | Platform | Confirmed declaration |
| --- | --- | --- | --- |
| [TF-001](#tf-001-unrestricted-ssh-security-group-ingress) | high | Terraform (AWS) | Security-group ingress allows SSH from `0.0.0.0/0` or `::/0` |
| [TF-002](#tf-002-explicitly-public-aws-s3-acl-configuration) | high | Terraform (AWS) | S3 `acl` is `public-read` or `public-read-write` |
| [K8S-001](#k8s-001-explicitly-privileged-containers) | high | Kubernetes | A container sets `securityContext.privileged: true` |
| [K8S-002](#k8s-002-missing-cpu-or-memory-resource-limits) | medium | Kubernetes | A container does not declare both `resources.limits.cpu` and `resources.limits.memory` |
| [K8S-003](#k8s-003-missing-readiness-probes-in-deployment-application-containers) | medium | Kubernetes | A Deployment application container has no `readinessProbe` |
| [K8S-004](#k8s-004-container-images-explicitly-using-the-latest-tag) | medium | Kubernetes | A container image has the explicit tag `:latest` |

Supported Kubernetes workloads for K8S-001, K8S-002 and K8S-004 are `v1` Pod and ReplicationController, `apps/v1` Deployment, StatefulSet, DaemonSet and ReplicaSet, and `batch/v1` Job and CronJob. These rules check both `containers` and `initContainers`. A missing, empty or malformed `containers` list is unevaluated, not compliant.

## TF-001: Unrestricted SSH security-group ingress

- **Resources:** inline `ingress` blocks of `aws_security_group`; `aws_security_group_rule` with `type = "ingress"`; `aws_vpc_security_group_ingress_rule`.
- **Matches when:** the protocol is the literal `"tcp"` with integer `from_port`/`to_port` whose range contains 22, or the protocol is `"-1"` (all protocols); and a literal CIDR is exactly `0.0.0.0/0` (in `cidr_blocks` or `cidr_ipv4`) or `::/0` (in `ipv6_cidr_blocks` or `cidr_ipv6`).
- **Unevaluated:** variables and other expressions, `dynamic "ingress"` blocks, missing protocol or ports, malformed CIDRs, address-family mismatches, ports outside 0–65535 or a descending range.
- **Can miss (false negatives):** protocols written as `"6"` or `"TCP"` are not recognized as TCP and produce no result; broad but non-zero prefixes such as `0.0.0.0/1` are not flagged; prefix lists, referenced security groups and egress rules are not checked.
- **Can over-report (false positives):** a matching group may never be attached to an instance, or other controls (network ACLs, routing, host firewalls) may block the traffic. The finding is about the declaration, not proven exposure.

## TF-002: Explicitly public AWS S3 ACL configuration

- **Resources:** `aws_s3_bucket` and `aws_s3_bucket_acl`.
- **Matches when:** `acl` is the literal `"public-read"` or `"public-read-write"`.
- **Unevaluated:** `acl` set from a variable or expression; `aws_s3_bucket_acl` that uses `access_control_policy` grants instead of `acl`.
- **Can miss:** `authenticated-read` and other canned ACLs, bucket policies, and object-level ACLs are not checked.
- **Can over-report:** S3 Block Public Access settings or bucket ownership controls can stop a public ACL from taking effect. Those settings are not evaluated.

## K8S-001: Explicitly privileged containers

- **Matches when:** a regular or init container sets `securityContext.privileged` to `true`.
- **No result:** `privileged` is absent, `false` or `null`.
- **Unevaluated:** a non-boolean or unresolved value.
- **Can miss:** `ephemeralContainers`, `allowPrivilegeEscalation`, added capabilities, `hostPID`/`hostNetwork`/`hostIPC`, host-path volumes, and pod security admission policies are not checked. Templated manifests (for example Helm charts before rendering) usually fail to parse or are not recognized.

## K8S-002: Missing CPU or memory resource limits

- **Matches when:** a regular or init container has no `resources`, no `resources.limits`, or is missing `cpu` or `memory` under `limits`. The message names the missing limit or limits.
- **Unevaluated:** `resources` or `limits` that is not a mapping, or a limit value that is not a scalar quantity or is unresolved.
- **Can over-report:** a namespace `LimitRange` or an admission controller can add limits when the workload is created. Only the file's declarations are checked. Requests are not accepted as a substitute for limits, and limit values are not judged for adequacy.

## K8S-003: Missing readiness probes in Deployment application containers

- **Resources:** `apps/v1` Deployment only; regular containers only (init containers are excluded).
- **Matches when:** a container has no `readinessProbe` (absent or `null`).
- **Unevaluated:** an empty or non-mapping probe, or an unresolved value.
- **Can over-report:** background workers that serve no traffic may legitimately have no readiness probe.
- **Can miss:** StatefulSets, DaemonSets and other workloads are not checked, and the probe's correctness is not judged.

## K8S-004: Container images explicitly using the latest tag

- **Matches when:** a regular or init container image has the explicit, lowercase tag `latest` in its final path component and no digest, for example `registry.example.invalid/demo/web:latest`.
- **No result:** a version tag, a digest (`@sha256:…`), or no tag at all.
- **Unevaluated:** malformed image references (for example several `:` separators in the final component, or surrounding whitespace) and unresolved values.
- **Can miss:** an image with no tag usually resolves to `latest` at pull time but is not flagged; `:LATEST` in uppercase is not flagged; mutable non-`latest` tags are not checked, and images are not resolved through a registry.

## Report fields

Findings carry the rule ID, title, severity, a static message and remediation, the nested subject path (for example `spec.template.spec.containers[0]`) and the resource identity (file path, YAML document index, Terraform address or Kubernetes `apiVersion`/kind/namespace/name). They never include raw configuration values such as the image reference, CIDR or ACL. See the [README](../README.md#reports-and-severity-thresholds) for the JSON and SARIF formats.
