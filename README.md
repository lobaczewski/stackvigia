# InfraPilot

InfraPilot is an original Python CLI intended to analyze Terraform and Kubernetes configuration files.

## Project status

Phase 3 provides deterministic file discovery, safe Terraform HCL2 and multi-document YAML parsing, and conservative Kubernetes resource candidate recognition. It does not apply security rules, normalize resources for analysis, or produce JSON/SARIF reports.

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

The local verification interpreter was CPython 3.14.4. Python 3.11 runtime verification remains pending because a Python 3.11 interpreter was not available; Ruff continues to target Python 3.11 and no newer language syntax is used.

## Development setup

Create and activate a project-local virtual environment, then install the package with its development dependencies:

```sh
python3 -m venv .venv
. .venv/bin/activate
python -m pip install --editable ".[dev]"
```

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

An empty directory emits only the discovery summary. File parsing does not change the discovered-file records or the discovery API.

Diagnostics are written to stderr. Tabs, newlines, terminal escape characters, and other non-printable characters in paths or diagnostic messages are escaped before terminal output. For example, a newline is rendered as `\n` and an escape character as `\x1b`.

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

A document with both discriminators that fails candidate validation produces `INVALID_KUBERNETES_RESOURCE`. Other valid documents in the same syntactically valid YAML stream are retained. `kind: List` is recognized as one candidate; nested `items` are not expanded in Phase 3.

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

CLI output and diagnostics contain only paths, stable codes, static messages, counts, and optional numeric source locations. They never intentionally include source excerpts, configuration bodies, secret values, mapping key values, or raw parser exception messages. Structured parsing results retain parsed bodies for future analysis, but the Phase 3 CLI does not print them.

## Exit codes

| Code | Meaning |
| --- | --- |
| `0` | Complete discovery and parsing without warnings, including zero supported files or valid unrelated/empty YAML |
| `1` | Reserved for future security findings; not emitted by Phase 3 |
| `2` | CLI usage error, such as a missing path or unknown option |
| `3` | Fatal input/discovery error; parsing is not attempted |
| `4` | Partial scan caused by recoverable discovery, file parsing, resource-limit, or candidate-validation warnings |

## Phase 3 boundaries

Scans perform no network requests, subprocess execution, Terraform or kubectl commands, security analysis, automatic fixes, AI integration, JSON/SARIF reporting, or file modifications.

## Roadmap

1. **Bootstrap — completed:** package layout, Typer CLI, pytest, Ruff, and repository setup.
2. **Discovery and classification — completed:** recursive discovery, exclusions, symlink checks, structured diagnostics, and deterministic output.
3. **Safe parsing and semantic recognition — current:** Terraform HCL2 parsing, restricted multi-document YAML, resource limits, and conservative Kubernetes candidate recognition.
4. **Normalized model and rule engine:** stable resource representations, rule interfaces, severities, source locations, and initial security checks.
5. **Reporting and CI integration:** JSON/SARIF output, security-finding exit behavior, and severity thresholds.
6. **Hardening and release readiness:** larger fixtures, additional resource limits, Python version matrices, packaging, and release automation.

## Quality checks

```sh
python -m pytest
ruff check .
ruff format --check .
git diff --check
```
