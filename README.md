# InfraPilot

InfraPilot is an original Python CLI intended to analyze Terraform and Kubernetes configuration files.

## Project status

Phase 2 provides deterministic file discovery and suffix-based classification. The `scan` command discovers Terraform files and YAML candidates, but does not read or parse their contents, identify Kubernetes resources, or apply security rules.

## Requirements

- Python 3.11 or newer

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

Discover a single file or recursively discover a directory:

```sh
infrapilot scan PATH
infrapilot scan ./infrastructure
infrapilot scan ./main.tf
```

Discovered files are written to stdout in lexical path order, one record per line. Each record contains a type and a tab-separated path; a summary follows the records:

```text
terraform	main.tf
yaml-candidate	manifests/deployment.yaml
Discovered 2 supported file(s).
```

Diagnostics are written to stderr. Tabs, newlines, terminal escape characters, and other non-printable characters in paths or diagnostic messages are escaped before terminal output. For example, a newline is rendered as `\n` and an escape character as `\x1b`.

### Supported files

Classification is based only on case-sensitive lowercase suffixes:

| Suffix | Classification |
| --- | --- |
| `.tf` | Terraform |
| `.yaml`, `.yml` | YAML candidate |

A YAML candidate is not assumed to contain Kubernetes configuration. File validity and contents are not checked in this phase.

Terraform `.tf.json` and `.tfvars` files are explicitly unsupported, as are JSON Kubernetes manifests, templates such as `.yaml.j2`, uppercase suffix variants, and extensionless files. Unsupported files encountered during directory traversal are ignored. Explicitly selecting an unsupported file is a fatal error.

### Directory traversal

Directory scans are recursive. Directories with these exact names are pruned at every nested depth:

- `.git`
- `.terraform`
- `.venv`
- `node_modules`

Automatic exclusions apply while traversing a directory. An explicitly selected directory is scanned even if its name is in the exclusion list.

Results and diagnostics have deterministic lexical ordering. Paths retain the relative or absolute form of the supplied input rather than being resolved.

### Symbolic links and filesystem races

On a stable filesystem:

- An explicitly selected symlink is rejected.
- Symlinks in intermediate components of the supplied input path are also rejected.
- Nested file and directory symlinks are skipped and are not traversed.

These checks use `lstat()` and no-follow metadata operations. Path checking and subsequent traversal are separate operations, however, so they are not atomic. A concurrently modified filesystem can replace entries between checks and use. InfraPilot therefore does **not** claim absolute protection against filesystem races or hostile concurrent changes; scans of security-sensitive trees should use a stable, trusted filesystem snapshot.

### Errors and partial discovery

Expected filesystem failures produce structured diagnostic codes: `PATH_NOT_FOUND`, `PERMISSION_DENIED`, `UNSUPPORTED_FILE_TYPE`, `UNSUPPORTED_PATH_TYPE`, `SYMLINK_NOT_FOLLOWED`, or `FILESYSTEM_ERROR`.

An unreadable input directory is fatal. An unreadable nested directory is skipped, sibling files are still returned, and the result is marked incomplete. Other entries that disappear or fail during traversal are handled similarly. InfraPilot does not change permissions or modify scanned files.

### Exit codes

| Code | Meaning |
| --- | --- |
| `0` | Complete discovery, including a valid scan with zero supported files |
| `1` | Reserved for future security findings; not emitted by Phase 2 |
| `2` | CLI usage error, such as a missing path or unknown option |
| `3` | Fatal discovery error, including an invalid input, explicit symlink, or explicit unsupported file |
| `4` | Partial discovery; recoverable warnings mean results may be incomplete |

### Phase 2 boundaries

Scans currently perform no network requests, subprocess execution, file-content parsing, security analysis, automatic fixes, or file modifications.

## Roadmap

1. **Bootstrap — completed:** package layout, Typer CLI, pytest, Ruff, and repository setup.
2. **Discovery and classification — current:** recursive discovery, exclusions, symlink checks, structured diagnostics, and deterministic CLI output.
3. **Safe parsing and semantic recognition:** parse Terraform and multi-document YAML, and identify Kubernetes resources from validated document fields. Parser dependencies will require separate evaluation.
4. **Normalized model and rule engine:** stable resource representations, rule interfaces, severities, source locations, and initial security checks.
5. **Reporting and CI integration:** JSON/SARIF output, security-finding exit behavior, and severity thresholds.
6. **Hardening and release readiness:** larger fixtures, resource limits, Python version matrices, packaging, and release automation.

## Quality checks

```sh
python -m pytest
ruff check .
ruff format --check .
```
