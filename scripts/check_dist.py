"""Inspect StackVigia wheel and sdist archives without extracting them.

Usage: python scripts/check_dist.py DIST_DIR [--project-root PATH]

DIST_DIR must contain exactly one wheel and one sdist. Expected metadata comes
from the project's pyproject.toml, not from hard-coded versions. Archive
members are checked by name, type and (for a few files) content read in
memory; nothing is written to disk. Exits 0 only if both archives pass.
"""

import argparse
import configparser
import fnmatch
import hashlib
import re
import stat
import sys
import tarfile
import tomllib
import zipfile
from dataclasses import dataclass
from email.message import Message
from email.parser import HeaderParser
from pathlib import Path, PurePosixPath

DEFAULT_ROOT = Path(__file__).resolve().parent.parent
# Third-party OASIS material that must not be shipped under any name: the SARIF
# 2.1.0 schema and two notice files that once accompanied it. Size in bytes ->
# SHA-256, so that only members of a matching size need to be read.
VENDORED = {
    112768: "c3b4bb2d6093897483348925aaa73af03b3e3f4bd4ca38cef26dcb4212a2682e",
    6074: "15c6e75eb5de2411ae208fcc10a57b25a6d94b0e6f2ea8cf036f1c3a4ccf06b7",
    1409: "058da97e9584d4c35f91d7cf8c8878fc20f9dd354e170bc23a98265582d38137",
}
SCRIPTS = (
    "scripts/check_dist.py",
    "scripts/fetch_sarif_schema.py",
    "scripts/smoke_installed.py",
    "scripts/validate_sarif.py",
)
# Hash-pinned pip used by CI and documented for developers (sdist only).
TOOLING_FILES = ("ci/pip-bootstrap.txt",)
# Demo documentation and synthetic example inputs shipped in the sdist (never
# in the wheel). Exact paths only: any other file under docs/ or examples/ is
# rejected. Keep in sync with [tool.hatch.build.targets.sdist] in pyproject.toml.
DEMO_FILES = (
    "docs/DEMO.md",
    "docs/QUICKSTART.pt-BR.md",
    "docs/RULES.md",
    "examples/README.md",
    "examples/clean/deployment.yaml",
    "examples/clean/main.tf",
    "examples/findings/deployment.yaml",
    "examples/findings/main.tf",
    "examples/partial/broken.yaml",
    "examples/partial/main.tf",
    "examples/unresolved/main.tf",
)

# Rejected anywhere in either archive (matched against every path component
# or the full member path, case-insensitively).
FORBIDDEN_COMPONENTS = (
    "session-ses_*",
    "*claude-code-v*",
    "[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]-[0-9][0-9][0-9][0-9][0-9][0-9]-*.txt",
    "*sarif-schema*.json",
    ".sarif-fixture-*",
    ".venv",
    "venv",
    ".env",
    ".env.*",
    "__pycache__",
    ".pytest_cache",
    ".ruff_cache",
    ".mypy_cache",
    ".git",
    ".github",
    "*.egg-info",
    "build",
    "dist",
    "htmlcov",
    ".coverage",
    ".ds_store",
    ".netrc",
    ".pypirc",
    "id_rsa*",
    "id_ed25519*",
    "*.pem",
    "*.key",
    "*.p12",
    "*.pfx",
    "credentials*",
    "*.pyc",
    "*.pyo",
    "*.whl",
    "*.tar.gz",
    "*.sarif",
)

# Sdist members allowed below the archive root, besides required files.
SDIST_ALLOWED = (
    "PKG-INFO",
    # Hatchling always adds the root .gitignore to sdists, even with
    # only-include; it holds ignore patterns only.
    ".gitignore",
    "pyproject.toml",
    "LICENSE",
    "README.md",
    "src/stackvigia/*.py",
    "src/stackvigia/**/*.py",
    "tests/*.py",
    "tests/fixtures/**/*.tf",
    "tests/fixtures/**/*.yaml",
    *SCRIPTS,
    *TOOLING_FILES,
    *DEMO_FILES,
)


@dataclass(frozen=True)
class Project:
    """Expected distribution facts derived from the project checkout."""

    root: Path
    name: str
    version: str
    requires_python: str
    dependencies: tuple[str, ...]
    scripts: dict[str, str]
    license_expression: str | None  # SPDX expression, e.g. "MIT".
    license_files: tuple[str, ...]  # Relative to root, e.g. "LICENSE".
    package_files: frozenset[str]  # Relative to src/, e.g. "stackvigia/cli.py".
    test_files: frozenset[str]  # Relative to root, e.g. "tests/test_cli.py".

    @property
    def dist_name(self) -> str:
        return re.sub(r"[-_.]+", "_", self.name).lower()


def load_project(root: Path) -> Project:
    data = tomllib.loads((root / "pyproject.toml").read_text(encoding="utf-8"))
    project = data["project"]
    package_root = root / "src"
    package_files = frozenset(
        path.relative_to(package_root).as_posix()
        for path in (package_root / "stackvigia").rglob("*.py")
        if "__pycache__" not in path.parts
    )
    test_files = frozenset(
        path.relative_to(root).as_posix() for path in (root / "tests").glob("*.py")
    )
    license_expression = project.get("license")
    if not isinstance(license_expression, str):  # Absent, or a deprecated table.
        license_expression = None
    return Project(
        root=root,
        name=project["name"],
        version=project["version"],
        requires_python=project["requires-python"],
        dependencies=tuple(project.get("dependencies", ())),
        scripts=dict(project.get("scripts", {})),
        license_expression=license_expression,
        license_files=tuple(project.get("license-files", ())),
        package_files=package_files,
        test_files=test_files,
    )


def normalize_requirement(requirement: str) -> tuple[str, tuple[str, ...], str]:
    """Return (normalized name, sorted specifiers, marker) for comparison."""
    requirement, _, marker = requirement.partition(";")
    match = re.match(r"\s*([A-Za-z0-9][A-Za-z0-9._-]*)\s*(.*)", requirement)
    if match is None:
        return (requirement.strip().lower(), (), marker.strip())
    name = re.sub(r"[-_.]+", "-", match.group(1)).lower()
    specifiers = tuple(
        sorted(
            part.replace(" ", "") for part in match.group(2).split(",") if part.strip()
        )
    )
    return (name, specifiers, marker.strip())


def unsafe_name_reason(name: str) -> str | None:
    """Return why an archive member name is unsafe, or None."""
    if not name or "\x00" in name:
        return "empty or NUL in name"
    if any(ord(char) < 32 or ord(char) == 127 for char in name):
        return "control character in name"
    if "\\" in name:
        return "backslash in name"
    if name.startswith("/") or re.match(r"^[A-Za-z]:", name):
        return "absolute path"
    if ".." in PurePosixPath(name).parts:
        return "parent-directory component"
    return None


def forbidden_reason(path: str) -> str | None:
    lowered = path.lower()
    for component in PurePosixPath(lowered).parts:
        for pattern in FORBIDDEN_COMPONENTS:
            if fnmatch.fnmatchcase(component, pattern):
                return f"forbidden component {component!r} ({pattern})"
    return None


def is_vendored(content: bytes) -> bool:
    """Return whether ``content`` is a byte-identical copy of OASIS material."""
    return VENDORED.get(len(content)) == hashlib.sha256(content).hexdigest()


def check_metadata(text: str, project: Project, label: str) -> list[str]:
    errors: list[str] = []
    headers = HeaderParser().parsestr(text)
    expected = {
        "Name": project.name,
        "Version": project.version,
        "Requires-Python": project.requires_python,
    }
    for key, value in expected.items():
        if headers.get(key) != value:
            errors.append(f"{label}: {key} is {headers.get(key)!r}, expected {value!r}")
    actual_requirements = sorted(
        normalize_requirement(r)
        for r in headers.get_all("Requires-Dist") or []
        if "extra ==" not in r
    )
    expected_requirements = sorted(
        normalize_requirement(r) for r in project.dependencies
    )
    if actual_requirements != expected_requirements:
        errors.append(
            f"{label}: runtime Requires-Dist {actual_requirements} does not match "
            f"pyproject dependencies {expected_requirements}"
        )
    license_files = sorted(headers.get_all("License-File") or [])
    if license_files != sorted(project.license_files):
        errors.append(
            f"{label}: License-File {license_files} does not match "
            f"pyproject license-files {sorted(project.license_files)}"
        )
    return errors + check_license_metadata(headers, project, label)


def check_license_metadata(headers: Message, project: Project, label: str) -> list[str]:
    """Require the declared SPDX expression and no contradicting license field."""
    errors: list[str] = []
    if project.license_expression is None:
        errors.append(f"{label}: pyproject.toml declares no SPDX license expression")
    expressions = headers.get_all("License-Expression") or []
    if expressions != [project.license_expression]:
        errors.append(
            f"{label}: License-Expression is {expressions}, expected exactly "
            f"{project.license_expression!r}"
        )
    # License-Expression exists since core metadata 2.4 (PEP 639).
    version = headers.get("Metadata-Version", "")
    if not re.fullmatch(r"2\.([4-9]|[1-9][0-9]+)", version):
        errors.append(
            f"{label}: Metadata-Version {version!r} is not 2.4 or a later 2.x"
        )
    if "License" in headers:
        errors.append(f"{label}: deprecated License field")
    for classifier in headers.get_all("Classifier") or []:
        if classifier.startswith("License ::"):
            errors.append(f"{label}: deprecated license classifier {classifier!r}")
    return errors


def check_wheel(path: Path, project: Project) -> list[str]:
    errors: list[str] = []
    dist_info = f"{project.dist_name}-{project.version}.dist-info"
    expected_name = f"{project.dist_name}-{project.version}-py3-none-any.whl"
    if path.name != expected_name:
        errors.append(f"wheel: file name {path.name!r}, expected {expected_name!r}")
    with zipfile.ZipFile(path) as archive:
        infos = archive.infolist()
        names = [info.filename for info in infos]
        if len(names) != len(set(names)):
            errors.append("wheel: duplicate member names")
        package: set[str] = set()
        licenses = {
            f"{dist_info}/licenses/{name}": name for name in project.license_files
        }
        metadata_files = {
            f"{dist_info}/{name}"
            for name in ("METADATA", "WHEEL", "RECORD", "entry_points.txt")
        }
        for info in infos:
            name = info.filename
            reason = unsafe_name_reason(name)
            if reason:
                errors.append(f"wheel: unsafe member {name!r}: {reason}")
                continue
            mode = info.external_attr >> 16
            if mode and stat.S_ISLNK(mode):
                errors.append(f"wheel: symbolic link member {name!r}")
            if info.is_dir():
                continue
            if info.file_size in VENDORED and is_vendored(archive.read(info)):
                errors.append(f"wheel: {name!r}: third-party OASIS content")
            reason = forbidden_reason(name)
            if reason:
                errors.append(f"wheel: {name!r}: {reason}")
            elif name.startswith("stackvigia/"):
                package.add(name)
            elif name not in metadata_files and name not in licenses:
                errors.append(f"wheel: unexpected member {name!r}")
        missing = sorted(project.package_files - package)
        extra = sorted(package - project.package_files)
        if missing:
            errors.append(f"wheel: missing package files {missing}")
        if extra:
            errors.append(f"wheel: unexpected package files {extra}")
        for required in sorted(metadata_files | set(licenses)):
            if required not in names:
                errors.append(f"wheel: missing {required}")
        if errors:
            return errors
        errors += check_metadata(
            archive.read(f"{dist_info}/METADATA").decode("utf-8"), project, "wheel"
        )
        for member, source in sorted(licenses.items()):
            if archive.read(member) != (project.root / source).read_bytes():
                errors.append(f"wheel: {member} differs from the checkout copy")
        entry_points = configparser.ConfigParser(interpolation=None)
        entry_points.optionxform = str  # type: ignore[assignment]
        entry_points.read_string(
            archive.read(f"{dist_info}/entry_points.txt").decode("utf-8")
        )
        console = (
            dict(entry_points["console_scripts"])
            if entry_points.has_section("console_scripts")
            else {}
        )
        if console != project.scripts:
            errors.append(
                f"wheel: console scripts {console} do not match {project.scripts}"
            )
    return errors


def check_sdist(path: Path, project: Project) -> list[str]:
    errors: list[str] = []
    prefix = f"{project.dist_name}-{project.version}"
    if path.name != f"{prefix}.tar.gz":
        errors.append(
            f"sdist: file name {path.name!r}, expected {prefix + '.tar.gz'!r}"
        )
    required = {
        "PKG-INFO",
        "pyproject.toml",
        "README.md",
        *project.license_files,
        *SCRIPTS,
        *TOOLING_FILES,
        *DEMO_FILES,
        *(f"src/{name}" for name in project.package_files),
        *project.test_files,
    }
    seen: dict[str, tarfile.TarInfo] = {}
    with tarfile.open(path, mode="r:gz") as archive:
        for member in archive.getmembers():
            name = member.name
            reason = unsafe_name_reason(name)
            if reason:
                errors.append(f"sdist: unsafe member {name!r}: {reason}")
                continue
            if not (member.isfile() or member.isdir()):
                errors.append(
                    f"sdist: non-regular member {name!r} (type {member.type!r})"
                )
                continue
            parts = PurePosixPath(name).parts
            if not parts or parts[0] != prefix:
                errors.append(f"sdist: member outside {prefix}/: {name!r}")
                continue
            if member.isdir():
                continue
            relative = PurePosixPath(*parts[1:]).as_posix() if len(parts) > 1 else ""
            if relative in seen:
                errors.append(f"sdist: duplicate member {relative!r}")
            if member.size in VENDORED:
                handle = archive.extractfile(member)
                if handle and is_vendored(handle.read()):
                    errors.append(f"sdist: {relative!r}: third-party OASIS content")
            reason = forbidden_reason(relative)
            if reason:
                errors.append(f"sdist: {relative!r}: {reason}")
                continue
            if (
                not any(
                    fnmatch.fnmatchcase(relative, pattern) for pattern in SDIST_ALLOWED
                )
                or (
                    relative.startswith("src/")
                    and relative[4:] not in project.package_files
                )
                or (
                    relative.startswith("tests/")
                    and relative.endswith(".py")
                    and relative not in project.test_files
                )
            ):
                errors.append(f"sdist: unexpected member {relative!r}")
                continue
            seen[relative] = member
        missing = sorted(required - set(seen))
        if missing:
            errors.append(f"sdist: missing required files {missing}")
        # Every packaged file except generated PKG-INFO must be byte-identical
        # to the checkout copy.
        for relative, member in sorted(seen.items()):
            if relative == "PKG-INFO":
                continue
            source = project.root / relative
            handle = archive.extractfile(member)
            content = handle.read() if handle else b""
            if not source.is_file():
                errors.append(f"sdist: {relative} does not exist in the checkout")
            elif content != source.read_bytes():
                errors.append(f"sdist: {relative} differs from the checkout copy")
        if "PKG-INFO" in seen:
            handle = archive.extractfile(seen["PKG-INFO"])
            errors += check_metadata(
                (handle.read() if handle else b"").decode("utf-8"), project, "sdist"
            )
    return errors


def find_one(dist_dir: Path, pattern: str) -> tuple[Path | None, str | None]:
    matches = sorted(dist_dir.glob(pattern))
    if len(matches) != 1:
        return (
            None,
            f"expected exactly one {pattern} in {dist_dir}, found {len(matches)}",
        )
    if matches[0].stat().st_size == 0:
        return None, f"{matches[0].name} is empty"
    return matches[0], None


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("dist_dir", type=Path)
    parser.add_argument("--project-root", type=Path, default=DEFAULT_ROOT)
    args = parser.parse_args(argv)

    project = load_project(args.project_root)
    errors: list[str] = []
    wheel, problem = find_one(args.dist_dir, "*.whl")
    if problem:
        errors.append(problem)
    sdist, problem = find_one(args.dist_dir, "*.tar.gz")
    if problem:
        errors.append(problem)
    if wheel:
        errors += check_wheel(wheel, project)
    if sdist:
        errors += check_sdist(sdist, project)

    for error in errors:
        print(f"error: {error}", file=sys.stderr)
    if errors:
        return 1
    print(
        f"ok: {wheel.name} ({len(project.package_files)} package files) and "
        f"{sdist.name}; metadata matches pyproject.toml "
        f"({project.name} {project.version}, Requires-Python "
        f"{project.requires_python}, {len(project.dependencies)} runtime "
        f"requirements, scripts {sorted(project.scripts)})"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
