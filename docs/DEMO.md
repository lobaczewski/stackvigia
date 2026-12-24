# Five-minute StackVigia demo

This script demonstrates StackVigia 0.1.0 on the synthetic files in [`examples/`](../examples/README.md). Those files are inert scanner input: never apply them with Terraform or kubectl. The scans make no network calls, and the demo changes no files except the temporary files it writes.

All output below was captured from an installed `stackvigia` 0.1.0 wheel, run from the repository root. Output from your run should match apart from line wrapping. StackVigia is not published on PyPI.

## Setup (before the demo)

From the root of an StackVigia checkout or an unpacked sdist, with Python 3.11 or newer:

```sh
python3 -m venv .venv
. .venv/bin/activate
python -m pip install --editable ".[dev]"
```

The development extra provides `jsonschema`, which step 5 needs to validate SARIF. Step 5 also needs the official OASIS schema, which is not part of this project. Download it before the demo, while you have a network connection (see [SARIF schema fixture](../README.md#sarif-schema-fixture), also for machines without one):

```sh
fixture="$(mktemp -d)"
python scripts/fetch_sarif_schema.py --output "$fixture/sarif-schema-2.1.0.json"
export STACKVIGIA_SARIF_SCHEMA="$fixture/sarif-schema-2.1.0.json"
```

To present from a built wheel instead, see [Quick start](../README.md#quick-start) and run step 5 with the development environment's `python`.

Paste this helper into the shell first. It runs a command, prints a message and returns non-zero if the exit status is not the expected one, and returns zero otherwise. StackVigia exits `1` or `4` on purpose in this demo, so a non-zero status alone is not a failure.

```sh
expect() {
  want=$1
  shift
  if "$@"; then got=0; else got=$?; fi
  if [ "$got" -ne "$want" ]; then
    printf 'unexpected exit status %s (expected %s): %s\n' "$got" "$want" "$*" >&2
    return 1
  fi
}
out="$(mktemp -d)"
```

## 1. No confirmed findings (exit 0)

```sh
expect 0 stackvigia scan examples/clean
```

In text format, discovered files and summaries go to stdout; findings, diagnostics and the analysis summary go to stderr:

```text
yaml-candidate	examples/clean/deployment.yaml
terraform	examples/clean/main.tf
Discovered 2 supported file(s).
Parsed 2/2 file(s); recognized 1 Kubernetes resource candidate(s); 0 unrelated YAML file(s).
info[ANALYSIS_SUMMARY] 4 normalized resource(s); 0 confirmed finding(s); 0 unevaluated check(s).
```

Exit `0` means none of the six rules matched the declared configuration. It does not mean the configuration is secure.

## 2. All six rules (exit 1)

```sh
expect 1 stackvigia scan examples/findings
```

Each rule fires once (stderr, abridged to the first part of each line):

```text
high[K8S-001] examples/findings/deployment.yaml (document 1): Container explicitly enables privileged mode. ...
medium[K8S-002] examples/findings/deployment.yaml (document 1): Container does not declare CPU or memory resource limits. ...
medium[K8S-003] examples/findings/deployment.yaml (document 1): Application container does not declare a readiness probe. ...
medium[K8S-004] examples/findings/deployment.yaml (document 1): Container image explicitly uses the latest tag. ...
high[TF-002] examples/findings/main.tf: S3 configuration explicitly declares a public canned ACL. ...
high[TF-001] examples/findings/main.tf: Security group ingress declares SSH access from an unrestricted CIDR. ...
info[ANALYSIS_SUMMARY] 4 normalized resource(s); 6 confirmed finding(s); 0 unevaluated check(s).
```

Each full line continues with the resource, subject and remediation, for example `Resource: aws_security_group.demo_bastion; Subject: ingress[0]. Remediation: Restrict SSH ingress to trusted sources.` No raw values (the ACL, CIDR or image reference) are printed.

## 3. Severity thresholds change the status, not the findings

The default threshold is `low`. The same six findings are printed every time; only the exit status changes.

```sh
expect 1 stackvigia scan examples/findings --fail-on low
expect 1 stackvigia scan examples/findings --fail-on high
expect 0 stackvigia scan examples/findings --fail-on critical
expect 0 stackvigia scan examples/findings --fail-on none
```

With `--fail-on high`, the three high findings still fail the scan, and stderr adds:

```text
info[SEVERITY_THRESHOLD] 3 confirmed finding(s) below the --fail-on high threshold do not affect the exit code.
```

With `--fail-on critical` (there are no critical rules yet) and with `--fail-on none`, all six are below the threshold and the exit status is `0`.

## 4. Partial scans and unresolved values

A file that cannot be parsed makes the scan partial. Exit `4` takes precedence over the findings status, whatever the threshold, and the Terraform findings are still reported:

```sh
expect 4 stackvigia scan examples/partial
expect 4 stackvigia scan examples/partial --fail-on none
```

```text
warning[INVALID_YAML] examples/partial/broken.yaml (document 1):7:1: Invalid or unsupported YAML syntax or construction.
high[TF-002] examples/partial/main.tf: S3 configuration explicitly declares a public canned ACL. ...
high[TF-001] examples/partial/main.tf: Security group ingress declares SSH access from an unrestricted CIDR. ...
info[ANALYSIS_SUMMARY] 3 normalized resource(s); 2 confirmed finding(s); 0 unevaluated check(s).
```

A value that StackVigia cannot evaluate statically, here an ACL set from a Terraform variable, is neither a finding nor an error:

```sh
expect 0 stackvigia scan examples/unresolved
```

```text
info[STATIC_ANALYSIS_LIMIT] 1 rule evaluation(s) could not be determined statically.
info[ANALYSIS_SUMMARY] 1 normalized resource(s); 0 confirmed finding(s); 1 unevaluated check(s).
```

## 5. JSON and SARIF reports

With `--format json` or `--format sarif`, stdout contains only the report and nothing is written to stderr, so the report can be redirected to a file. The exit status follows the same rules as text output.

```sh
expect 1 stackvigia scan examples/findings --format json > "$out/findings.json"
expect 1 stackvigia scan examples/findings --format sarif > "$out/findings.sarif"
python -c 'import json, sys; s = json.load(open(sys.argv[1]))["summary"]; print(s["findings"], s["findings_by_severity"])' "$out/findings.json"
python scripts/validate_sarif.py "$out/findings.sarif"
```

```text
6 {'low': 0, 'medium': 3, 'high': 3, 'critical': 0}
valid: <temporary directory>/findings.sarif: SARIF 2.1.0, 6 result(s)
```

The validator prints the real temporary path where `<temporary directory>` is shown. It checks the report offline against the official OASIS SARIF 2.1.0 schema; it needs the development environment and the schema file from the setup. A valid report is not the same as a GitHub Code Scanning upload, which this project does not perform.

Report paths are relative to the **current working directory**, not to the scanned folder: run from the repository root, the SARIF URIs are `examples/findings/deployment.yaml` and `examples/findings/main.tf`, with `uriBaseId` `%SRCROOT%`. Paths outside the working directory are reported as absolute paths, so run scans from the repository root.

## 6. Before and after

`examples/findings/main.tf` and `examples/clean/main.tf` differ only in the declarations the Terraform rules check. `diff` exits `1` when files differ, so it goes through `expect` too:

```sh
expect 1 diff -u examples/findings/main.tf examples/clean/main.tf
```

```diff
-# Expected: TF-001 (high) and TF-002 (high).
+# Expected: no confirmed findings.
...
-  acl    = "public-read"
+  acl    = "private"
...
-    cidr_blocks = ["0.0.0.0/0"]
+    cidr_blocks = ["192.0.2.0/24"]
```

This shows how a declaration changes the scan result. It is not a deployment instruction; `192.0.2.0/24` is a documentation-only address range.

## Optional: input and usage errors

```sh
expect 3 stackvigia scan examples/does-not-exist
expect 2 stackvigia scan examples/findings --fail-on severe
```

A missing path is a fatal input error (`error[PATH_NOT_FOUND]`, exit `3`; in JSON or SARIF mode a report is still written). An invalid option value is a usage error from the argument parser (exit `2`, message on stderr, no report).

## Clean up

```sh
rm -r "$out"
```

## What this demo does not show

StackVigia reads declared configuration. It does not inspect running infrastructure, evaluate Terraform variables or modules, model effective permissions or network exposure, or map results to a compliance framework. See [the rule reference](RULES.md) for each rule's limits.
