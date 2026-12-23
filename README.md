# InfraPilot

InfraPilot is an original Python CLI intended to analyze Terraform and Kubernetes configuration files.

## Project status

Phase 5 adds machine-readable JSON and SARIF 2.1.0 reports and configurable severity thresholds to the Phase 4 foundation: deterministic file discovery, safe Terraform HCL2 and multi-document YAML parsing, conservative Kubernetes resource candidate recognition, a normalized resource model, and six declaration-only static security rules. InfraPilot does not evaluate Terraform expressions or determine effective runtime security.

Version 0.1.0 can be built as a wheel and an sdist and installed cleanly. A GitHub Actions workflow tests it across Python 3.11–3.14. Nothing is published, and the repository has no project license. See [Continuous integration](#continuous-integration).

## Requirements and dependencies

- Python 3.11 or newer
- Typer for the CLI
- python-hcl2 for unevaluated Terraform HCL2 parsing
- PyYAML for restricted, safe YAML loading

Parser dependency ranges are bounded in `pyproject.toml`. The exact versions used for Phase 3 verification were:

| Package | Declared range | Tested version |
| --- | --- | --- |
| `python-hcl2` | `>=7.3.1,<8` | `7.3.1` |
| `PyYAML` | `>=6.0.5,<7` | `6.0.5` |
| `lark` (transitive) | Managed by python-hcl2 | `1.3.1` |
| `regex` (transitive) | Managed by python-hcl2 | `2026.12.19` |

### Supported and verified Python versions

`requires-python` is `>=3.11`, and the CI workflow tests Python 3.11, 3.12, 3.13, and 3.14. Intended support is not the same as verified support:

- **Verified locally:** CPython 3.14.4 on Linux. The full test suite, Ruff, `pip check`, wheel and sdist builds, and clean installs of both distributions passed.
- **Awaiting the first remote CI run:** Python 3.11, 3.12, and 3.13, and the 3.14 job on a GitHub-hosted runner. A version counts as verified only after its CI job has passed.

Ruff targets Python 3.11, and no newer language syntax is used.

### Development and build tooling

| Tool | Constraint | Why |
| --- | --- | --- |
| `ruff` | `==0.17.2` | Exact pin. Ruff changes lint rules and formatting between releases, so an unpinned version could fail CI without any code change. Ruff ships one `py3-none` wheel that requires Python 3.7 or newer, so the same version works on every matrix version. |
| `build` | `>=1.6.1,<2` | PyPA build front end (development only). 1.6.1 is the verified version. |
| `jsonschema` | `>=4.23,<5` | Offline SARIF schema validation (development only). 4.26.0 is the verified version. |
| `hatchling` | `>=1.33.0,<2` (`[build-system]`) | Build backend. Builds were verified with 1.33.0. |

Runtime constraints are unchanged, and Typer still has no upper bound. Builds are **not** fully reproducible or locked: transitive dependencies are unpinned, and every CI job records the versions it actually installed with `pip freeze`. For example, on 2026-12-23 a fresh install of the wheel resolved Typer 0.29.5, which also installs pydantic, while the development environment had Typer 0.27.3. Both passed the smoke tests.

## Development setup

Create and activate a project-local virtual environment, then install the package with its development dependencies:

```sh
python3 -m venv .venv
. .venv/bin/activate
python -m pip install --editable ".[dev]"
```

### Building and verifying distributions

Build outside the checkout, so build output never mixes with the sources:

```sh
DIST="$(mktemp -d)"
python -m build --outdir "$DIST/dist" .
python scripts/check_dist.py "$DIST/dist"
```

`scripts/check_dist.py` uses only the standard library. It reads archive member names and metadata without extracting anything to disk, and it fails unless all of the following hold:

- There is exactly one non-empty wheel and one non-empty sdist.
- `Name`, `Version`, `Requires-Python`, the runtime `Requires-Dist` entries, and the `infrapilot` console entry point match `pyproject.toml`.
- No member has an unsafe name (absolute, `..`, backslash, or control characters), and the sdist contains no symlinks or other special members.
- Neither archive contains conversation exports, `session-ses_*` files, `.env` files, virtual environments, caches, bytecode, build output, VCS directories, key or credential files, or SARIF files.
- The wheel contains exactly the `infrapilot` package plus its `.dist-info` directory.
- The sdist contains only the allowlisted files, each byte-identical to the checkout. The schema, its NOTICE, the three scripts, and every test file are required.

Package contents:

- **Wheel:** the `infrapilot` package only. No tests, schema, or scripts.
- **Sdist:** `src/infrapilot`, `tests/` (with fixtures, the unmodified SARIF schema, and `tests/schemas/NOTICE.md`), `scripts/check_dist.py`, `scripts/smoke_installed.py`, `scripts/validate_sarif.py`, `README.md`, and `pyproject.toml`. This is an explicit `only-include` allowlist; it does not rely on `.gitignore`. Hatchling always adds the root `.gitignore` as well, and the checker allows that one file.

Install each distribution in its own fresh virtual environment and run the smoke test from outside the checkout:

```sh
python3 -m venv "$DIST/venv-wheel"
"$DIST/venv-wheel/bin/python" -m pip install "$DIST"/dist/infrapilot-*.whl
python scripts/smoke_installed.py --python "$DIST/venv-wheel/bin/python" --out "$DIST/smoke-wheel"
python scripts/validate_sarif.py "$DIST/smoke-wheel/infrapilot-example.sarif"
```

For the sdist, use `pip install "$DIST"/dist/infrapilot-*.tar.gz` in a second environment, which builds it from source.

`scripts/smoke_installed.py` runs the environment's own `infrapilot` executable from a temporary directory, with `PYTHONPATH` and `PYTHONHOME` unset. It also confirms that `infrapilot.__file__` is inside that environment, that the installation is not editable, and that `pip check` passes. Its synthetic fixtures expect:

- `--help`: exit `0`.
- A private S3 ACL: exit `0`.
- TF-002 (high) plus K8S-004 (medium): exit `1` by default and with `--fail-on high`, exit `0` with `--fail-on critical` or `--fail-on none`.
- A partial scan: exit `4` even with a high finding and with `--fail-on none`.
- A missing path: exit `3`. An invalid `--format`: exit `2`.

It also checks the JSON fields and SARIF results, that stderr is empty in machine formats, and that reports use relative paths and no raw configuration values. It writes the synthetic SARIF to `infrapilot-example.sarif`. `scripts/validate_sarif.py` validates SARIF offline against the pinned schema and exits non-zero on any error.

## Continuous integration

`.github/workflows/ci.yml` runs on pushes to `main`, on pull requests targeting `main` (ordinary `pull_request`, not `pull_request_target`), and on manual dispatch.

- **Permissions:** `contents: read` only. No secrets, no write permissions, and `persist-credentials: false` on checkout.
- **Pinned actions:** each action is pinned to the full commit SHA of a verified upstream release:
  - `actions/checkout` v7.0.1: `3d3c42e5aac5ba805825da76410c181273ba90b1`
  - `actions/setup-python` v7.1.0: `6d4fd22b20465ccc0f7354476588e8df7c9ca0e0`
  - `actions/upload-artifact` v7.0.2: `cf430e030ddbb5b0abf93d22962f4752f3646cd9`
- **`test` job:** Python 3.11–3.14 on Ubuntu, with `fail-fast: false` and a 15-minute timeout. It installs `.[dev]`, records versions, then runs `pip check`, `ruff check`, `ruff format --check`, and `pytest`. The job fails if any test is skipped, so offline SARIF schema validation cannot be bypassed.
- **`package` job:** Python 3.11 (the minimum), after `test`. It builds the wheel and sdist into the runner's temporary directory, runs `check_dist.py`, installs each distribution in a fresh environment and smoke-tests it, validates both generated SARIF files against the schema, and confirms they are identical.
- **Artifact:** the job uploads one artifact, `infrapilot-dist-and-sarif`, retained for 7 days. It contains exactly three files, each checked to exist and be non-empty first: the wheel, the sdist, and `infrapilot-example.sarif`, generated from synthetic fixtures with relative paths. No workspace, logs, or scan inputs are uploaded.

Schema validation and artifact upload do not mean GitHub Code Scanning has accepted the report. This workflow does not upload SARIF to Code Scanning. Enabling that later would require Code Scanning to be available for this private repository, a `security-events: write` permission, and checking how the service processes these results. No package is published, and no release or tag is created.
## CLI

Inspect the available commands:

```sh
infrapilot --help
infrapilot scan --help
```

Discover and parse a single file or recursively process a directory:

```sh
infrapilot scan PATH
infrapilot scan ./infrastructure
infrapilot scan ./main.tf
```

Discovered files are written to stdout in lexical path order, one record per line. Each record retains the Phase 2 type and tab-separated path format. Discovery and parsing summaries follow the records:

```text
terraform	main.tf
yaml-candidate	manifests/deployment.yaml
yaml-candidate	settings.yaml
Discovered 3 supported file(s).
Parsed 3/3 file(s); recognized 1 Kubernetes resource candidate(s); 1 unrelated YAML file(s).
```

On stdout, an empty directory emits only the discovery summary. File parsing does not change the discovered-file records or the discovery API.

In the default `text` format, diagnostics, informational static-analysis limits, confirmed security findings, and analysis summaries are written to stderr. Every nonfatal text-format scan emits a summary, including when every count is zero:

```text
info[ANALYSIS_SUMMARY] 0 normalized resource(s); 0 confirmed finding(s); 0 unevaluated check(s).
```

Tabs, newlines, terminal escape characters, and other non-printable characters in paths, resource identities, or messages are escaped before terminal output. For example, a newline is rendered as `\n` and an escape character as `\x1b`. Findings retain deterministic source, subject, and rule-ID ordering.

## Reports and severity thresholds

```sh
infrapilot scan ./infrastructure --format json > infrapilot.json
infrapilot scan ./infrastructure --format sarif > infrapilot.sarif
infrapilot scan ./infrastructure --fail-on high
```

| Option | Values | Default |
| --- | --- | --- |
| `--format`, `-f` | `text`, `json`, `sarif` (case-insensitive) | `text` |
| `--fail-on` | `low`, `medium`, `high`, `critical`, `none` (case-insensitive) | `low` |

With `--format json` or `--format sarif`, stdout contains only the report, so it can be redirected to a file, and nothing is written to stderr: every diagnostic, finding, unevaluated check, and summary is already in the report. Only usage errors from the argument parser still appear on stderr. A report is also written for fatal input errors (exit `3`), so CI tooling always receives a parseable document. Usage errors (exit `2`) produce no report.

`--fail-on` sets the lowest finding severity that produces exit code `1`. Severities are ordered `low < medium < high < critical`; `none` never fails on findings. Thresholds affect only the exit code: every confirmed finding is still printed and included in reports. In text format, when findings fall below the threshold, stderr includes `info[SEVERITY_THRESHOLD] N confirmed finding(s) below the --fail-on <level> threshold do not affect the exit code.` Thresholds never lower the fatal (`3`) or partial (`4`) exit codes.

### JSON report

Every key in the JSON report is `snake_case`. The report is versioned by `schema_version` (currently `1.0.0`); the version changes when keys are renamed or removed. Top-level keys:

| Key | Content |
| --- | --- |
| `tool` | Name and installed version |
| `scan` | Supplied root path, `status` (`complete`, `partial`, `failed`), `exit_code`, `fail_on`, `threshold_exceeded` |
| `summary` | File, resource, finding, per-severity, failing-finding, and unevaluated-check counts |
| `files` | Discovered files with their kind |
| `diagnostics` | Discovery and parsing diagnostics with `stage`, code, severity, path, message, and optional document/line/column |
| `findings` | `rule_id`, title, severity, message, remediation, subject, and resource identity (`api_version`, `generate_name`, and other identity fields) |
| `unevaluated_checks` | Rule ID, reason, subject, and resource identity for checks that could not be determined statically |
| `rules` | Metadata of every registered rule |

Output is deterministic, indented, and ASCII-only: control characters and non-ASCII text are JSON-escaped. Paths are normalized as described in [Report paths](#report-paths). Undecodable filename bytes appear as escaped lone surrogates (for example `\udcff`), which strict UTF-8 consumers may reject.

### SARIF report

The SARIF output is a single-run [SARIF 2.1.0](https://docs.oasis-open.org/sarif/sarif/v2.1.0/sarif-v2.1.0.html) log:

- `$schema` is the official OASIS schema URI (`https://docs.oasis-open.org/sarif/sarif/v2.1.0/errata01/os/schemas/sarif-schema-2.1.0.json`).
- `tool.driver.rules` lists every registered rule with its title, remediation, default level, and its InfraPilot severity as the `severity` property.
- Severity maps to SARIF levels as `critical`/`high` → `error`, `medium` → `warning`, `low` → `note`. Results also carry the original `severity` property, so `high` and `critical` remain distinguishable. No numeric `security-severity` score is emitted: the rules have no CVSS-style scoring, and inventing one would imply a precision they do not have. GitHub code scanning therefore shows these as ordinary errors, warnings, and notes rather than security-severity levels.
- Each finding is a result with a physical location (the file) and a logical location (the resource reference). YAML document indices and subjects are result properties. No line regions are reported, because successfully parsed resources do not carry line metadata.
- Paths inside the working directory are relative URIs with `uriBaseId` `%SRCROOT%`; see [Report paths](#report-paths). `originalUriBaseIds` is omitted, so the report does not disclose the absolute checkout location; code-scanning services resolve `%SRCROOT%` to the repository root. For uploads, run the scan from the repository root, such as `infrapilot scan . --format sarif`.
- `partialFingerprints` is computed from the normalized path, so it is the same whether the scan was started with a relative or an absolute path.
- `partialFingerprints` holds a line-independent SHA-256 hash (`infrapilotFinding/v1`) of the rule, source path, document, resource identity, and subject.
- Discovery and parsing diagnostics and unevaluated checks are `toolExecutionNotifications`, not results. `executionSuccessful` is `false` only for fatal scans; partial scans are flagged with the run property `scanStatus: partial`.

`tests/test_sarif_schema.py` validates findings, partial, fatal, outside-root, and undecodable-path reports against a vendored copy of the official OASIS SARIF 2.1.0 schema, pinned by SHA-256, with the development-only `jsonschema` package (tested with 4.26.0, Draft 4 validator, as the schema declares). Validation runs offline, and a negative test confirms that invalid logs are rejected. The schema is © OASIS Open and is vendored unmodified. It is used by the tests and `scripts/validate_sarif.py`, and it is shipped in the sdist but not the wheel. See [`tests/schemas/NOTICE.md`](tests/schemas/NOTICE.md) for its source, hash, and the full OASIS Notices text. JSON Schema `format` keywords such as `uri` are not checked by `jsonschema` without optional extras, so URI syntax is covered by the encoding tests instead. The output has not been uploaded to a code-scanning service.

Reports follow the same confidentiality rules as terminal output: they contain no source excerpts, configuration bodies, raw security-relevant values, mapping key values, or unresolved expressions. Regression tests check that synthetic secret values, annotation keys and values, environment values, and text on a failed YAML line appear in no format's output.

### Report paths

JSON and SARIF reports write every path relative to the current working directory (the source root) when it lies inside it, including absolute input such as `$PWD/infra`. Normalization is lexical: `./infra/../main.tf` becomes `main.tf`, no symlinks are resolved, and the filesystem is not accessed again. Discovery already rejects symlinked input components. Paths outside the working directory, including `..` escapes, are written as absolute paths in JSON and as absolute `file://` URIs without `uriBaseId` in SARIF, so they never resolve against the repository root. Those absolute paths can reveal local directory names; scan from the repository root to avoid them.

SARIF URIs percent-encode every byte except unreserved characters and `/`: a space becomes `%20`, `#` becomes `%23`, `:` becomes `%3A`, `%` becomes `%25`, non-ASCII names are encoded as UTF-8 (`café.tf` → `caf%C3%A9.tf`), and undecodable filename bytes are encoded as their original bytes (`%FF`). Text output keeps paths as supplied.

## Supported files

Discovery classification is based only on case-sensitive lowercase suffixes:

| Suffix | Classification |
| --- | --- |
| `.tf` | Terraform |
| `.yaml`, `.yml` | YAML candidate |

A YAML candidate is not assumed to contain Kubernetes configuration. Parsing distinguishes valid unrelated YAML from conservative Kubernetes resource candidates.

Terraform `.tf.json` and `.tfvars` files are explicitly unsupported, as are JSON Kubernetes manifests, templates such as `.yaml.j2`, uppercase suffix variants, and extensionless files. Unsupported files encountered during directory traversal are ignored. Explicitly selecting an unsupported file is a fatal error.

## Terraform parsing

Terraform files are decoded as UTF-8 and parsed with python-hcl2. InfraPilot does not evaluate expressions, call functions, render templates, initialize providers, or resolve variables, modules, resources, data sources, or external references.

Expressions and unresolved dynamic values remain represented as unevaluated expression strings in the structured result. This is structural preservation, not byte-for-byte source preservation: comments, whitespace, and exact formatting are not retained. Empty and comment-only Terraform files are valid empty configurations.

## YAML parsing

YAML uses a restricted subclass of PyYAML `SafeLoader`; arbitrary Python object construction is not enabled. The parser:

- supports multiple documents in one stream;
- decodes strict UTF-8, accepting an optional UTF-8 byte-order mark;
- ignores empty documents while retaining original one-based document indices;
- rejects duplicate mapping keys;
- rejects unsafe or unsupported construction tags;
- treats valid unrelated YAML as a successful parse;
- discards all documents from a file if YAML loading fails, rather than returning a valid prefix of a malformed stream.

YAML aliases and merge keys are explicit Phase 3 limitations. They are rejected with `YAML_ALIAS_NOT_SUPPORTED` and `YAML_MERGE_KEY_NOT_SUPPORTED`, respectively, rather than being reported as invalid YAML syntax. This avoids alias expansion, recursive structures, and merge ambiguity in the MVP.

### Parsing limits

Limits are applied independently to every file:

| Limit | Default |
| --- | ---: |
| File size | 1 MiB |
| YAML documents | 100 |
| YAML composed nodes across the stream | 100,000 |
| YAML nesting depth | 100 |

`ParseLimits` allows tests and direct API consumers to supply lower limits. These bounds are defense-in-depth, not a hard CPU-time or memory sandbox for every possible parser input.

## Kubernetes candidate recognition

Recognition is structural and does not contact a cluster or use Kubernetes schemas. A YAML document is considered for candidate validation only when it is a mapping containing **both** `apiVersion` and `kind` keys.

A recognized candidate must have:

- a non-empty string `apiVersion`;
- a non-empty string `kind`;
- a mapping `metadata`, if the key is present;
- string `metadata.name`, `metadata.namespace`, and `metadata.generateName` values when those fields are present.

`metadata`, `metadata.name`, and `spec` are not required for recognition. There is no API-version or kind allowlist, so custom resources remain representable. Documents containing only one discriminator are conservatively treated as unrelated YAML and do not produce Kubernetes validation warnings. This policy avoids false classification but may not identify some incomplete Kubernetes manifests.

A document with both discriminators that fails candidate validation produces `INVALID_KUBERNETES_RESOURCE`. Other valid documents in the same syntactically valid YAML stream are retained. `kind: List` is recognized as one candidate; nested `items` are not expanded.

## Normalized static analysis

The analysis layer normalizes top-level Terraform `resource` blocks and recognized Kubernetes candidates without changing parsing results. Resource references retain source paths, original YAML document indices, Terraform base addresses where available, and deterministic nested subject paths. Terraform `count` and `for_each` instances are not expanded, and source line/column locations are not available for successfully parsed resources.

Rules are registered explicitly under stable IDs and executed without file, network, subprocess, cloud, or cluster access. A finding is emitted only for a confirmed concrete declaration. Missing, concrete, and unresolved values are distinct: unresolved Terraform expressions and unsupported or dynamic shapes produce informational `STATIC_ANALYSIS_LIMIT` results rather than findings. The deterministic `ANALYSIS_SUMMARY` reports the number of normalized resources, confirmed findings, and unevaluated checks. Unevaluated checks do not independently make discovery or parsing partial and do not change the exit code. A clean exit is not proof that every security-relevant value was statically evaluable.

| Rule | Confirmed declaration | Severity |
| --- | --- | --- |
| `K8S-001` | A supported regular or init container sets `securityContext.privileged: true` | High |
| `K8S-002` | A supported regular or init container does not declare both CPU and memory entries under `resources.limits` | Medium |
| `K8S-003` | An `apps/v1` Deployment regular container does not declare `readinessProbe` | Medium |
| `K8S-004` | A supported regular or init container image has an explicit lowercase `latest` tag and is not digest-pinned | Medium |
| `TF-001` | Supported AWS security-group ingress explicitly allows SSH from unrestricted IPv4 or IPv6 CIDRs | High |
| `TF-002` | `aws_s3_bucket` or `aws_s3_bucket_acl` explicitly sets `acl` to `public-read` or `public-read-write` | High |

Kubernetes pod-spec traversal supports `v1` Pod and ReplicationController, `apps/v1` Deployment, StatefulSet, DaemonSet, and ReplicaSet, and `batch/v1` Job and CronJob. For supported workloads, a missing, empty, null, or malformed required `containers` list is unevaluated rather than compliant. `initContainers` remains optional: missing and empty lists are accepted, while malformed present lists are unevaluated. Legacy API versions, ephemeral containers, custom-resource pod semantics, templating, admission behavior, and `kind: List` item expansion are not inferred. Missing limits and probes describe declared configuration; LimitRanges, admission mutation, sidecar conventions, and runtime behavior are not evaluated. K8S-004 does not flag an omitted tag or resolve images through a registry.

TF-001 supports inline `aws_security_group` ingress blocks, `aws_security_group_rule`, and `aws_vpc_security_group_ingress_rule`. It checks concrete TCP port ranges containing 22 or all-protocol rules, and literal unrestricted CIDRs. TCP ports must be within 0–65535 and form a valid ascending range. CIDRs are parsed with strict host-bit validation and must match the field's address family; malformed CIDRs, family mismatches, and invalid port ranges are unevaluated rather than normalized into findings. Dynamic blocks and unresolved expressions remain unevaluated. TF-002 covers only anonymous-public canned ACLs; grant-based `access_control_policy`, `authenticated-read`, bucket policies, ownership controls, and public-access-block effects are outside this rule. No rule claims declared configuration is effective runtime exposure.

Finding messages and remediation are static. Raw image values, CIDR values, ACL values, expressions, configuration bodies, and source excerpts are not included in findings.

## Directory traversal

Directory scans are recursive. Directories with these exact names are pruned at every nested depth:

- `.git`
- `.terraform`
- `.venv`
- `node_modules`

Automatic exclusions apply while traversing a directory. An explicitly selected directory is scanned even if its name is in the exclusion list.

Results and diagnostics have deterministic lexical ordering. Paths retain the relative or absolute form of the supplied input rather than being resolved.

## Symbolic links and filesystem races

On a stable filesystem:

- An explicitly selected symlink is rejected.
- Symlinks in intermediate components of the supplied input path are also rejected.
- Nested file and directory symlinks are skipped and are not traversed.
- Parsing rechecks every path component with `lstat()` before opening a file.
- Files are opened with `O_NOFOLLOW` and `O_NONBLOCK` where supported.
- The opened descriptor is checked with `fstat()` and must refer to the same regular file that was checked.
- Reads are bounded to the configured size plus one byte so growth beyond the limit is detected.

Path checking and opening are separate operations and are not atomic. `O_NOFOLLOW` protects the final component where supported, but intermediate components can still be replaced concurrently. InfraPilot therefore does **not** claim absolute protection against filesystem races or hostile concurrent changes. Scans of security-sensitive trees should use a stable, trusted filesystem snapshot.

## Errors and partial scans

Expected discovery failures retain the structured codes `PATH_NOT_FOUND`, `PERMISSION_DENIED`, `UNSUPPORTED_FILE_TYPE`, `UNSUPPORTED_PATH_TYPE`, `SYMLINK_NOT_FOLLOWED`, and `FILESYSTEM_ERROR`.

Parsing adds these stable diagnostic codes:

| Category | Codes |
| --- | --- |
| File access | `PATH_NOT_FOUND`, `PERMISSION_DENIED`, `FILESYSTEM_ERROR`, `SYMLINK_NOT_FOLLOWED`, `UNSUPPORTED_PATH_TYPE` |
| Input and size | `FILE_TOO_LARGE`, `INVALID_ENCODING` |
| Syntax and construction | `INVALID_TERRAFORM`, `INVALID_YAML`, `DUPLICATE_YAML_KEY` |
| Explicit YAML limitations | `YAML_ALIAS_NOT_SUPPORTED`, `YAML_MERGE_KEY_NOT_SUPPORTED` |
| Resource bounds | `YAML_LIMIT_EXCEEDED` |
| Candidate validation | `INVALID_KUBERNETES_RESOURCE` |

An unreadable input directory or invalid explicit input is fatal. An unreadable nested directory is skipped, siblings are still returned, and the result is marked incomplete. Individual file read or parse failures are recoverable warnings: other discovered files are still parsed. A scan in which every discovered file fails parsing is partial rather than a fatal discovery error.

InfraPilot does not change permissions or modify scanned files.

### Diagnostic confidentiality

CLI output, diagnostics, and findings contain only paths, stable codes or rule IDs, canonical resource identities, nested subject paths, static messages, remediation, counts, and optional numeric source locations. They never intentionally include source excerpts, configuration bodies, secret values, raw security-relevant field values, mapping key values, or raw parser exception messages. Structured parsing and analysis results retain the information needed for analysis, but the CLI does not print parsed bodies or unresolved expressions.

## Exit codes

| Code | Meaning |
| --- | --- |
| `0` | Complete discovery and parsing without warnings or findings at or above the `--fail-on` threshold, including zero supported files or valid unrelated/empty YAML |
| `1` | Complete discovery and parsing with at least one confirmed finding at or above the `--fail-on` threshold (default `low`) |
| `2` | CLI usage error, such as a missing path or unknown option |
| `3` | Fatal input/discovery error; parsing and analysis are not attempted |
| `4` | Partial scan caused by recoverable discovery, file parsing, resource-limit, or candidate-validation warnings; takes precedence over `1` while preserving findings |

Informational unevaluated rule checks do not independently trigger exit `4`. Exit `0` means no confirmed findings in the successfully analyzed configuration, not that the configuration is secure or fully evaluable.

## Scan boundaries

Scans perform no network requests, subprocess execution, Terraform or kubectl commands, expression evaluation, runtime or effective-security analysis, automatic fixes, AI integration, or file modifications. Reports are written only to stdout; InfraPilot does not create report files itself.

## Roadmap

1. **Bootstrap — completed:** package layout, Typer CLI, pytest, Ruff, and repository setup.
2. **Discovery and classification — completed:** recursive discovery, exclusions, symlink checks, structured diagnostics, and deterministic output.
3. **Safe parsing and semantic recognition — completed:** Terraform HCL2 parsing, restricted multi-document YAML, resource limits, and conservative Kubernetes candidate recognition.
4. **Normalized model and rule engine — completed:** stable resource representations, rule interfaces, severities, source-backed references, six initial security checks, and security-finding exit behavior.
5. **Reporting and CI integration — current:** JSON/SARIF output, severity thresholds, GitHub Actions CI, and wheel/sdist build and install verification (no publishing).
6. **Hardening and release readiness:** larger fixtures, additional resource limits, Python version matrices, packaging, and release automation.

## Quality checks

```sh
python -m pytest
ruff check .
ruff format --check .
python -m pip check
git diff --check
```

See [Building and verifying distributions](#building-and-verifying-distributions) for the package checks.
