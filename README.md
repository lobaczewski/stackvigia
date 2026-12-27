# StackVigia

StackVigia is a command-line scanner that reads Terraform and Kubernetes configuration files and reports explicitly declared security and reliability problems, such as SSH open to the internet, a public S3 ACL, or a privileged container. It is an independent, original Python project.

- **Problem:** risky settings in infrastructure code are easy to miss in review. StackVigia flags a small set of them before anything is applied, with no cloud credentials, cluster access or network connection.
- **Intended users:** platform, DevOps and security engineers, and reviewers who want a fast, deterministic check on Terraform and Kubernetes files, locally or in CI.
- **Output:** human-readable text, JSON, or SARIF 2.1.0, with exit statuses designed for CI and a configurable severity threshold.

StackVigia inspects **declared configuration only**. It does not evaluate Terraform variables or modules, inspect running infrastructure, model effective permissions or network exposure, or map results to a compliance framework. Exit `0` means no confirmed finding at or above the selected threshold, not that the configuration is secure.

## Project status

Version 0.1.0. StackVigia is not published on PyPI; any official release is listed on this repository's GitHub Releases page. The project's own code and documentation are under the MIT License (see [License](#license)). Six rules (three high, three medium) cover Terraform on AWS and Kubernetes workloads. The wheel and sdist build and install cleanly, and the [CI workflow](#continuous-integration) tests Python 3.11–3.14. See the [roadmap](#roadmap) for what each phase delivered.

## Quick start

StackVigia is not published on PyPI by this project. Do not run `pip install stackvigia`: it may fail or, if an unrelated third-party package with that name exists, install something else. Install it from a checkout of this repository, or from an unpacked sdist, with Python 3.11 or newer:

```sh
python3 -m venv .venv
. .venv/bin/activate
python -m pip install --editable ".[dev]"
stackvigia scan examples/clean        # exit 0: no confirmed findings
stackvigia scan examples/findings     # exit 1: six findings, one per rule
```

To install a built wheel instead of an editable checkout, use the development environment above to build it outside the checkout and install it into a fresh environment:

```sh
DIST="$(mktemp -d)"
python -m build --wheel --outdir "$DIST" .
python3 -m venv "$DIST/venv"
"$DIST/venv/bin/python" -m pip install "$DIST"/stackvigia-*.whl
"$DIST/venv/bin/stackvigia" --help
```

Exit statuses `1` and `4` are expected scan results, not command failures; scripts should check the status explicitly.

- [Five-minute demo](docs/DEMO.md): every command with its observed output and exit status.
- [Rule reference](docs/RULES.md): what each rule checks, and its known false positives and false negatives.
- [Examples](examples/README.md): the synthetic, inert input files the demo uses.
- [Guia rápido em português](docs/QUICKSTART.pt-BR.md): a short Brazilian Portuguese quick start.

## How it works

Every stage is local and deterministic, and no stage runs Terraform, kubectl, subprocesses or network calls.

```mermaid
flowchart LR
    CLI["cli.py<br/>arguments, exit status"] --> D["discovery.py<br/>find .tf / .yaml / .yml"]
    D --> P["parsing/<br/>HCL2 and safe YAML,<br/>Kubernetes candidates"]
    P --> N["analysis/normalization.py<br/>normalized resources"]
    N --> E["analysis/engine.py<br/>+ analysis/rules/<br/>six registered rules"]
    E --> R["reporting/<br/>text, JSON, SARIF,<br/>thresholds"]
    R --> O["stdout / stderr<br/>exit status 0-4"]
```

The pipeline keeps three kinds of result apart:

| Result | Produced by | Effect on exit status |
| --- | --- | --- |
| **Diagnostic** (for example `PATH_NOT_FOUND`, `INVALID_YAML`) | Discovery and parsing | Fatal input errors exit `3`; recoverable file problems make the scan partial and exit `4` |
| **Unevaluated check** (`STATIC_ANALYSIS_LIMIT`) | Rules, when a value is an unresolved expression or an unsupported shape | None; informational only |
| **Finding** | Rules, when a concrete declaration matches | Exit `1` if at or above `--fail-on`, unless the scan is partial (`4`) |

## Rules

| Rule | Severity | Confirmed declaration |
| --- | --- | --- |
| `TF-001` | high | AWS security-group ingress allows SSH from `0.0.0.0/0` or `::/0` |
| `TF-002` | high | `aws_s3_bucket` or `aws_s3_bucket_acl` sets `acl` to `public-read` or `public-read-write` |
| `K8S-001` | high | A container sets `securityContext.privileged: true` |
| `K8S-002` | medium | A container does not declare both CPU and memory limits |
| `K8S-003` | medium | An `apps/v1` Deployment application container has no `readinessProbe` |
| `K8S-004` | medium | A container image uses the explicit tag `:latest` |

The [rule reference](docs/RULES.md) lists each rule's exact scope, what makes a check unevaluated, and known false positives and false negatives. [Normalized static analysis](#normalized-static-analysis) below has the detailed matching rules.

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

`requires-python` is `>=3.11`, and the CI workflow is configured to test Python 3.11, 3.12, 3.13, and 3.14. Intended support is not the same as verified support:

- **CI:** run #1 passed on 2026-12-27 for commit `03c1f49`: the Python 3.11, 3.12, 3.13, and 3.14 test jobs and the Python 3.11 package job (build, archive inspection, clean wheel and sdist installs, smoke tests, and SARIF validation). That result applies to that commit only; later commits have their own runs.
- **Verified locally:** CPython 3.14.4 on Linux: the full test suite, Ruff, `pip check`, wheel and sdist builds, and clean installs of both distributions.

A passing run applies to the dependency versions that run resolved. Transitive dependencies are not locked (see below), so a future dependency release could change the result; that is not guaranteed against.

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

### Pinned pip (optional)

CI first installs one exact pip version, checked against a SHA-256 hash, in every environment it uses. To do the same in an activated development environment, run this from the project root before installing anything else:

```sh
python -m pip install --force-reinstall --require-hashes --only-binary=:all: --no-deps -r ci/pip-bootstrap.txt
```

`ci/pip-bootstrap.txt` pins the official pip 26.3.1 wheel, which supports Python 3.10 and newer. `--force-reinstall` makes pip check the hash even if that version is already installed. StackVigia itself does not depend on pip.

This pins pip only; it is not a complete supply-chain lock. The pip bundled with Python performs this first download, and the project's runtime, development, and build dependencies are still resolved from version ranges without hashes.

### SARIF schema fixture

The SARIF tests and `scripts/validate_sarif.py` need the official OASIS SARIF 2.1.0 schema. This project does not distribute that file: it is not in the repository, the wheel, or the sdist. Prepare it once, outside the checkout:

```sh
FIXTURE="$(mktemp -d)"
python scripts/fetch_sarif_schema.py --output "$FIXTURE/sarif-schema-2.1.0.json"
export STACKVIGIA_SARIF_SCHEMA="$FIXTURE/sarif-schema-2.1.0.json"
python -m pytest
```

- **Source:** <https://docs.oasis-open.org/sarif/sarif/v2.1.0/errata01/os/schemas/sarif-schema-2.1.0.json>
- **SHA-256:** `c3b4bb2d6093897483348925aaa73af03b3e3f4bd4ca38cef26dcb4212a2682e`

`scripts/fetch_sarif_schema.py` uses only the standard library. It connects to that one URL over HTTPS with certificate verification, refuses redirects, limits time and size, and checks the hash before writing anything. It reuses an existing file that is already the exact schema, never overwrites a different one, and refuses paths inside the project.

This is the only step that needs the network, apart from installing dependencies. The tests and the validator never download the schema: they check the hash of the file at the absolute path in `STACKVIGIA_SARIF_SCHEMA` on every use, and they fail with instructions, rather than skip, if it is missing or different.

**Without network access:** download the file from the URL above on a connected machine, copy it over unchanged, check it with `sha256sum`, and set `STACKVIGIA_SARIF_SCHEMA` to its absolute path. Scanning never needs the schema and is always offline.

### Building and verifying distributions

Build outside the checkout, so build output never mixes with the sources:

```sh
DIST="$(mktemp -d)"
python -m build --outdir "$DIST/dist" .
python scripts/check_dist.py "$DIST/dist"
```

`scripts/check_dist.py` uses only the standard library. It reads archive member names and metadata without extracting anything to disk, and it fails unless all of the following hold:

- There is exactly one non-empty wheel and one non-empty sdist.
- `Name`, `Version`, `Requires-Python`, the runtime `Requires-Dist` entries, and the `stackvigia` console entry point match `pyproject.toml`. `License-Expression` (`MIT`) and `License-File` (`LICENSE`) match too, the core metadata version is 2.4 or later, and no deprecated `License` field or license classifier is present (see [License](#license)).
- No member has an unsafe name (absolute, `..`, backslash, or control characters), and the sdist contains no symlinks or other special members.
- Neither archive contains the OASIS SARIF schema or its former notice files, which are recognized by hash under any member name; schema-like file names are rejected too.
- Neither archive contains conversation exports, `session-ses_*` files, `.env` files, virtual environments, caches, bytecode, build output, VCS directories, key or credential files, or SARIF files.
- The wheel contains exactly the `stackvigia` package plus the expected `.dist-info` files, including an unmodified `licenses/LICENSE`.
- The sdist contains only the allowlisted files, each byte-identical to the checkout. `LICENSE`, the four scripts, `ci/pip-bootstrap.txt`, every test file, and the exact list of demo documents and example files are required; any other file under `docs/` or `examples/` is rejected.

Package contents:

- **Wheel:** the `stackvigia` package, its metadata and `LICENSE` only. No tests, schema, scripts, CI tooling, documentation, or examples.
- **Sdist:** `src/stackvigia`, `tests/` (with the project's own fixtures, but not the SARIF schema), `scripts/check_dist.py`, `scripts/fetch_sarif_schema.py`, `scripts/smoke_installed.py`, `scripts/validate_sarif.py`, `ci/pip-bootstrap.txt`, `docs/DEMO.md`, `docs/RULES.md`, `docs/QUICKSTART.pt-BR.md`, `examples/README.md` and the seven synthetic example files, `LICENSE`, `README.md`, and `pyproject.toml`. Relative links in the README and docs therefore also work in an unpacked sdist. This is an explicit `only-include` allowlist; it does not rely on `.gitignore`. Hatchling always adds the root `.gitignore` as well, and the checker allows that one file.

Install each distribution in its own fresh virtual environment and run the smoke test from outside the checkout. The last command needs the [schema fixture](#sarif-schema-fixture):

```sh
python3 -m venv "$DIST/venv-wheel"
"$DIST/venv-wheel/bin/python" -m pip install "$DIST"/dist/stackvigia-*.whl
python scripts/smoke_installed.py --python "$DIST/venv-wheel/bin/python" --out "$DIST/smoke-wheel"
python scripts/validate_sarif.py "$DIST/smoke-wheel/stackvigia-example.sarif"
```

For the sdist, use `pip install "$DIST"/dist/stackvigia-*.tar.gz` in a second environment, which builds it from source.

`scripts/smoke_installed.py` runs the environment's own `stackvigia` executable from a temporary directory, with `PYTHONPATH` and `PYTHONHOME` unset. It also confirms that `stackvigia.__file__` is inside that environment, that the installation is not editable, and that `pip check` passes. Its synthetic fixtures expect:

- `--help`: exit `0`.
- A private S3 ACL: exit `0`.
- TF-002 (high) plus K8S-004 (medium): exit `1` by default and with `--fail-on high`, exit `0` with `--fail-on critical` or `--fail-on none`.
- A partial scan: exit `4` even with a high finding and with `--fail-on none`.
- A missing path: exit `3`. An invalid `--format`: exit `2`.

It also checks the JSON fields and SARIF results, that stderr is empty in machine formats, and that reports use relative paths and no raw configuration values. It writes the synthetic SARIF to `stackvigia-example.sarif`. `scripts/validate_sarif.py` validates SARIF offline against the pinned schema and exits non-zero on any error.

## Continuous integration

`.github/workflows/ci.yml` runs on pushes to `main`, on pull requests targeting `main` (ordinary `pull_request`, not `pull_request_target`), and on manual dispatch.

- **Permissions:** `contents: read` only. No secrets, no write permissions, and `persist-credentials: false` on checkout.
- **Pinned actions:** each action is pinned to the full commit SHA of a verified upstream release:
  - `actions/checkout` v7.0.1: `3d3c42e5aac5ba805825da76410c181273ba90b1`
  - `actions/setup-python` v7.1.0: `6d4fd22b20465ccc0f7354476588e8df7c9ca0e0`
  - `actions/upload-artifact` v7.0.2: `cf430e030ddbb5b0abf93d22962f4752f3646cd9`
- **`test` job:** Python 3.11–3.14 on Ubuntu, with `fail-fast: false` and a 15-minute timeout. It installs the [hash-pinned pip](#pinned-pip-optional) and `.[dev]`, records versions, runs `pip check`, `ruff check`, and `ruff format --check`, fetches the hash-pinned [schema fixture](#sarif-schema-fixture) into the runner's temporary directory, then runs `pytest`. The job fails if any test is skipped, so offline SARIF schema validation cannot be bypassed.
- **`package` job:** Python 3.11 (the minimum), after `test`. It installs the same pinned pip in the job environment and in both fresh environments. It builds the wheel and sdist into the runner's temporary directory, runs `check_dist.py`, installs each distribution in a fresh environment and smoke-tests it, fetches the schema fixture, validates both generated SARIF files against it, and confirms they are identical.
- **Artifact:** the job uploads one artifact, `stackvigia-dist-and-sarif`, retained for 7 days. It contains exactly three files, each checked to exist and be non-empty first: the wheel, the sdist, and `stackvigia-example.sarif`, generated from synthetic fixtures with relative paths. No workspace, logs, scan inputs, or schema are uploaded.

Schema validation and artifact upload do not mean GitHub Code Scanning has accepted the report. This workflow does not upload SARIF to Code Scanning. Enabling that later would require Code Scanning to be available for the repository, a `security-events: write` permission, and checking how the service processes these results. No package is published, and no release or tag is created.

## CLI

Inspect the available commands:

```sh
stackvigia --help
stackvigia scan --help
```

Discover and parse a single file or recursively process a directory:

```sh
stackvigia scan PATH
stackvigia scan examples/findings
stackvigia scan examples/findings/main.tf
```

Discovered files are written to stdout in lexical path order, one record per line. Each record retains the Phase 2 type and tab-separated path format. Discovery and parsing summaries follow the records. For example, `stackvigia scan examples/clean` prints:

```text
yaml-candidate	examples/clean/deployment.yaml
terraform	examples/clean/main.tf
Discovered 2 supported file(s).
Parsed 2/2 file(s); recognized 1 Kubernetes resource candidate(s); 0 unrelated YAML file(s).
```

On stdout, an empty directory emits only the discovery summary. File parsing does not change the discovered-file records or the discovery API.

In the default `text` format, diagnostics, informational static-analysis limits, confirmed security findings, and analysis summaries are written to stderr. Every nonfatal text-format scan emits a summary, including when every count is zero:

```text
info[ANALYSIS_SUMMARY] 0 normalized resource(s); 0 confirmed finding(s); 0 unevaluated check(s).
```

Tabs, newlines, terminal escape characters, and other non-printable characters in paths, resource identities, or messages are escaped before terminal output. For example, a newline is rendered as `\n` and an escape character as `\x1b`. Findings retain deterministic source, subject, and rule-ID ordering.

## Reports and severity thresholds

```sh
stackvigia scan ./infrastructure --format json > stackvigia.json
stackvigia scan ./infrastructure --format sarif > stackvigia.sarif
stackvigia scan ./infrastructure --fail-on high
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
- `tool.driver.rules` lists every registered rule with its title, remediation, default level, and its StackVigia severity as the `severity` property.
- Severity maps to SARIF levels as `critical`/`high` → `error`, `medium` → `warning`, `low` → `note`. Results also carry the original `severity` property, so `high` and `critical` remain distinguishable. No numeric `security-severity` score is emitted: the rules have no CVSS-style scoring, and inventing one would imply a precision they do not have. GitHub code scanning therefore shows these as ordinary errors, warnings, and notes rather than security-severity levels.
- Each finding is a result with a physical location (the file) and a logical location (the resource reference). YAML document indices and subjects are result properties. No line regions are reported, because successfully parsed resources do not carry line metadata.
- Paths inside the working directory are relative URIs with `uriBaseId` `%SRCROOT%`; see [Report paths](#report-paths). `originalUriBaseIds` is omitted, so the report does not disclose the absolute checkout location; code-scanning services resolve `%SRCROOT%` to the repository root. For uploads, run the scan from the repository root, such as `stackvigia scan . --format sarif`.
- `partialFingerprints` is computed from the normalized path, so it is the same whether the scan was started with a relative or an absolute path.
- `partialFingerprints` holds a line-independent SHA-256 hash (`stackvigiaFinding/v1`) of the rule, source path, document, resource identity, and subject. The key name was changed before the first release, so reports from earlier development builds use a different key; the hash values are computed the same way.
- Discovery and parsing diagnostics and unevaluated checks are `toolExecutionNotifications`, not results. `executionSuccessful` is `false` only for fatal scans; partial scans are flagged with the run property `scanStatus: partial`.

`tests/test_sarif_schema.py` validates findings, partial, fatal, outside-root, and undecodable-path reports against the official OASIS SARIF 2.1.0 schema, pinned by SHA-256, with the development-only `jsonschema` package (tested with 4.26.0, Draft 4 validator, as the schema declares). Validation runs offline, and a negative test confirms that invalid logs are rejected. The schema is an external [test fixture](#sarif-schema-fixture) that this project does not distribute. JSON Schema `format` keywords such as `uri` are not checked by `jsonschema` without optional extras, so URI syntax is covered by the encoding tests instead. The output has not been uploaded to a code-scanning service.

### Privacy of reports

Reports follow the same confidentiality rules as terminal output: they contain no source excerpts, configuration bodies, raw security-relevant values, mapping key values, or unresolved expressions. Regression tests check that synthetic secret values, annotation keys and values, environment values, and text on a failed YAML line appear in no format's output.

Reports are not anonymized, however. They contain file paths, Terraform resource addresses, Kubernetes namespaces and names, YAML document indices, and SARIF fingerprints derived from these. Any of them can be sensitive (for example a customer or project name in a path or resource name). Review a report before sharing it outside the team that owns the configuration.

### Schema validation is not Code Scanning

A report that passes `scripts/validate_sarif.py`, or the SARIF file uploaded as a CI artifact, has only been checked against the SARIF 2.1.0 schema. It has not been uploaded to or accepted by GitHub Code Scanning or any other service. This project performs no such upload; see [Continuous integration](#continuous-integration).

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

Terraform files are decoded as UTF-8 and parsed with python-hcl2. StackVigia does not evaluate expressions, call functions, render templates, initialize providers, or resolve variables, modules, resources, data sources, or external references.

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

See the [rule reference](docs/RULES.md) for unevaluated cases and known false positives and false negatives of each rule.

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

Path checking and opening are separate operations and are not atomic. `O_NOFOLLOW` protects the final component where supported, but intermediate components can still be replaced concurrently. StackVigia therefore does **not** claim absolute protection against filesystem races or hostile concurrent changes. Scans of security-sensitive trees should use a stable, trusted filesystem snapshot.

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

StackVigia does not change permissions or modify scanned files.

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

Scans perform no network requests, subprocess execution, Terraform or kubectl commands, expression evaluation, runtime or effective-security analysis, automatic fixes, AI integration, or file modifications. Reports are written only to stdout; StackVigia does not create report files itself.

## Roadmap

1. **Bootstrap — completed:** package layout, Typer CLI, pytest, Ruff, and repository setup.
2. **Discovery and classification — completed:** recursive discovery, exclusions, symlink checks, structured diagnostics, and deterministic output.
3. **Safe parsing and semantic recognition — completed:** Terraform HCL2 parsing, restricted multi-document YAML, resource limits, and conservative Kubernetes candidate recognition.
4. **Normalized model and rule engine — completed:** stable resource representations, rule interfaces, severities, source-backed references, six initial security checks, and security-finding exit behavior.
5. **Reporting — completed:** snake_case JSON (`schema_version` 1.0.0) and SARIF 2.1.0 reports, severity thresholds, clean machine-readable stdout, and offline validation against the official SARIF schema.
6. **CI and packaging — completed:** GitHub Actions on Python 3.11–3.14 with pinned actions and read-only permissions, verified wheel and sdist builds, archive inspection, and clean-install smoke tests. No publishing.
7. **Documentation and demo — completed:** product-focused README, rule reference, five-minute demo with synthetic examples, and a Brazilian Portuguese quick start.
8. **Release preparation — current:** project naming and an MIT license for the project's own code and documentation. The OASIS SARIF schema is no longer distributed; it is an external test fixture. The package metadata declares the MIT license, and CI uses a hash-pinned pip. Any official release is distributed through this repository's GitHub Releases page, not PyPI.

## Quality checks

The tests need the [SARIF schema fixture](#sarif-schema-fixture).

```sh
python -m pytest
ruff check .
ruff format --check .
python -m pip check
git diff --check
```

See [Building and verifying distributions](#building-and-verifying-distributions) for the package checks.

## License

The project's own source code and documentation are licensed under the [MIT License](LICENSE), Copyright (c) 2026 Alexandre Garcia.

The OASIS SARIF 2.1.0 schema is third-party material that belongs to OASIS Open. It is **not** shipped with this project and is not relicensed by it. Developers and CI download it from the [official source](https://docs.oasis-open.org/sarif/sarif/v2.1.0/errata01/os/schemas/sarif-schema-2.1.0.json) only as a [test fixture](#sarif-schema-fixture). OASIS states its terms in the Notices section of the [SARIF 2.1.0 specification](https://docs.oasis-open.org/sarif/sarif/v2.1.0/errata01/os/sarif-v2.1.0-errata01-os-complete.html).

The package metadata declares `License-Expression: MIT` and `License-File: LICENSE`. This covers the project's own files in the wheel and sdist. Dependencies are installed separately and keep their own licenses.
