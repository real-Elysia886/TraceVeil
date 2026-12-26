"""Build, inspect, rebuild, install, and smoke-test an offline wheel candidate.

The audit copies only project build inputs to temporary directories outside the
workspace. Public results contain relative member names, fixed status values,
and hashes; subprocess logs and absolute paths remain private.
"""

from __future__ import annotations

import base64
import csv
from dataclasses import dataclass, field
from email.message import Message
from email.parser import HeaderParser
import hashlib
import importlib.metadata
import importlib.util
import io
from itertools import product
import json
import os
from pathlib import Path, PurePosixPath
import platform
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import venv
import zipfile


_REPORT_FORMAT = "traceveil-package-audit-v1"
_TIMEOUT_SECONDS = 120
_MAX_REPORTED_MEMBERS = 1000
_BANNED_COMPONENTS = frozenset({
    ".git", ".orca", ".concord", "__pycache__", ".pytest_cache", ".mypy_cache", ".tox",
    ".agents", ".codex", ".cursor", ".cline", ".kiro", ".github",
    "tests", "artifacts", "collaboration", "node_modules",
})
_BANNED_NAMES = frozenset({
    "AGENTS.md", "CLAUDE.md", "CODEX_BRIEF.md", "ANTIGRAVITY_BRIEF.md",
    "dual.zh-CN.md", "launcher.zh-CN.md", ".env", ".env.local", "id_rsa",
})
_DIST_INFO_FILES = frozenset({"METADATA", "WHEEL", "RECORD", "entry_points.txt"})
_EXPECTED_SYNTHETIC_DATA = frozenset({
    "case504/app.jsonl",
    "case504/app_noid.jsonl",
    "case504/gateway.jsonl",
    "case504/gateway_noid.jsonl",
    "case504/ground_truth.json",
    "demo_share_v1.jsonl",
    "demo_share_v1.md",
    "report_examples/error.json",
    "report_examples/fail.json",
    "report_examples/pass.json",
    "report_examples/review.json",
})
_EXPECTED_SCHEMA_FILES = frozenset({"suricata.json", "sysmon.json"})
_EXPECTED_EXAMPLE_FILES = frozenset({
    "suricata.before.jsonl",
    "suricata.valid.jsonl",
    "sysmon.before.jsonl",
    "sysmon.merge.jsonl",
    "sysmon.split.jsonl",
    "sysmon.text-leak.jsonl",
    "sysmon.valid.jsonl",
})
_PACKAGE_PYTHON_FILES = frozenset({
    "__init__.py", "__main__.py", "cli.py", "core.py",
}) | frozenset("v2/" + name + ".py" for name in (
    "__init__", "adapter_jsonl", "adapter_terminal", "adapter_traceback",
    "aliasing", "bench_baselines", "bench_eval_e", "bench_families_core", "bench_families_extra",
    "bench_pair_cd", "bench_runner", "bench_spec", "brief", "brief_desktop", "candidate_parser",
    "case504_query", "contracts", "demo", "demo_sample", "desktop_app",
    "desktop_bundle", "desktop_layout", "desktop_proto", "detect_entities", "detect_secrets", "diagnosis", "disclosure", "ingest",
    "http_layout", "query_guidance", "replay", "reply",
    "perf_bench", "policy", "project", "provenance_sig", "release_bench", "release_gate",
    "render", "report_contract", "report_extensions", "reporting", "safe_io",
    "scan_service", "service", "third_party_adapter", "verify_privacy", "verify_request",
    "verify_traceback",
))
_SAFE_VERSION_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9.!+_-]{0,95}\Z")
_SHA256_RE = re.compile(r"[0-9a-f]{64}\Z")
_MANIFEST_FORMAT = "traceveil-candidate-manifest-v1"
_MAX_ARCHIVE_BYTES = 64 * 1024 * 1024
_RAW_VALUE_SENTINELS = (
    b"DEMO_ONLY_NOT_A_CREDENTIAL",
    b"demo_user",
    b"r-17",
    b"r-28",
    b"PRIVATE_PACKAGE_AUDIT_MISSING_SOURCE",
)
_WINDOWS_USER_PATH = re.compile(rb"(?i)\b[A-Z]:\\Users\\([A-Z0-9_\x80-\xff][^\\/\s\"']*)")
_WINDOWS_USER_PATH_POSIX = re.compile(rb"(?i)\b[A-Z]:/Users/([A-Za-z0-9_\x80-\xff][^/\s\"']*)")
_UNIX_USER_PATH = re.compile(rb"/(?:Users|home)/([A-Za-z0-9_\x80-\xff][^/\s\"'<>]*)")


class PackageAuditError(RuntimeError):
    """Failure carrying only one fixed public code."""

    def __init__(self, code: str) -> None:
        self.code = code
        super().__init__(code)


@dataclass(frozen=True, slots=True)
class SourceFileDigest:
    path: str
    sha256: str

    def to_public_dict(self) -> dict[str, str]:
        return {"path": self.path, "sha256": self.sha256}


@dataclass(frozen=True, slots=True)
class PackageAuditReport:
    status: str
    package_name: str
    version: str
    candidate_sha256: str
    source_manifest_sha256: str
    source_files: tuple[SourceFileDigest, ...]
    runtime_dependencies: tuple[str, ...]
    wheel_members: tuple[str, ...]
    rebuild_logical_differences: tuple[str, ...]
    installed_from_isolated_environment: bool
    source_tree_build_artifacts_unchanged: bool
    existing_output_preserved: bool
    successful_smoke_steps: tuple[str, ...]
    build_tools: dict[str, object] = field(default_factory=dict)
    additional_successful_smoke_steps: tuple[str, ...] = ()

    def to_public_dict(self) -> dict[str, object]:
        return {
            "format": _REPORT_FORMAT,
            "status": self.status,
            "package": {"name": self.package_name, "version": self.version},
            "candidate_sha256": self.candidate_sha256,
            "source_manifest_sha256": self.source_manifest_sha256,
            "source_files": [entry.to_public_dict() for entry in self.source_files],
            "runtime_dependencies": list(self.runtime_dependencies),
            "wheel_members": list(self.wheel_members),
            "rebuild_logical_differences": list(self.rebuild_logical_differences),
            "installed_from_isolated_environment": self.installed_from_isolated_environment,
            "source_tree_build_artifacts_unchanged": self.source_tree_build_artifacts_unchanged,
            "existing_output_preserved": self.existing_output_preserved,
            "successful_smoke_steps": list(self.successful_smoke_steps),
            "build_tools": dict(self.build_tools),
            "additional_successful_smoke_steps": list(self.additional_successful_smoke_steps),
        }

    def to_public_json(self) -> str:
        return json.dumps(self.to_public_dict(), ensure_ascii=True, indent=2) + "\n"


@dataclass(frozen=True, slots=True)
class _ArchiveInspection:
    members: tuple[str, ...]
    package_name: str
    version: str
    runtime_dependencies: tuple[str, ...]
    logical_hashes: tuple[tuple[str, str], ...]


def _sha256(raw: bytes) -> str:
    return hashlib.sha256(raw).hexdigest()


def _raise(code: str) -> None:
    # This helper is called only outside exception handlers, so errors have no
    # content-bearing implicit __context__.
    raise PackageAuditError(code)


def _resolve_root(value: str | Path) -> Path:
    root = None
    try:
        root = Path(value).resolve(strict=True)
    except (OSError, RuntimeError, TypeError):
        pass
    if root is None or not root.is_dir():
        _raise("package_source_invalid")
    return root


def _source_input_paths(root: Path) -> tuple[Path, ...]:
    package_root = root / "src" / "traceveil"
    required = (
        root / "pyproject.toml",
        root / "README.md",
        root / "LICENSE",
        package_root / "__init__.py",
    )
    if (
        any(item.is_symlink() or not item.is_file() for item in required)
        or (root / "src").is_symlink()
        or package_root.is_symlink()
    ):
        _raise("package_source_invalid")

    paths = list(required)
    package_data: set[str] = set()
    for path in package_root.rglob("*"):
        if path.is_symlink():
            _raise("unapproved_package_source")
        if not path.is_file() or path.suffix == ".pyc" or "__pycache__" in path.parts:
            continue
        relative = path.relative_to(package_root).as_posix()
        if path.suffix == ".py" and relative not in _PACKAGE_PYTHON_FILES:
            _raise("unapproved_package_source")
        if path.suffix != ".py":
            if not relative.startswith("v2/data/"):
                _raise("unapproved_package_source")
            package_data.add(relative.removeprefix("v2/data/"))
        paths.append(path)
    if package_data != _EXPECTED_SYNTHETIC_DATA:
        _raise("unapproved_package_data")
    for directory, pattern in ((root / "schemas", "*.json"), (root / "examples", "*.jsonl")):
        if not directory.is_dir() or directory.is_symlink():
            _raise("unapproved_build_input")
        selected = tuple(path for path in directory.glob(pattern) if path.is_file())
        if any(path.is_symlink() for path in selected):
            _raise("unapproved_build_input")
        expected = _EXPECTED_SCHEMA_FILES if directory.name == "schemas" else _EXPECTED_EXAMPLE_FILES
        if {path.name for path in selected} != expected:
            _raise("unapproved_build_input")
        paths.extend(selected)
    return tuple(sorted(set(paths), key=lambda p: p.relative_to(root).as_posix()))


def _source_manifest(root: Path, paths: tuple[Path, ...]) -> tuple[tuple[SourceFileDigest, ...], str]:
    entries: list[SourceFileDigest] = []
    try:
        for path in paths:
            entries.append(SourceFileDigest(path.relative_to(root).as_posix(), _sha256(path.read_bytes())))
    except OSError:
        pass
    else:
        return tuple(entries), _source_digest(entries)
    _raise("package_source_read_error")


def _source_digest(entries: list[SourceFileDigest]) -> str:
    lines = (f"{entry.path}\0{entry.sha256}\n" for entry in entries)
    return _sha256("".join(lines).encode("utf-8"))


def _artifact_state(root: Path) -> tuple[str, ...]:
    paths = [root / "build", root / "dist"]
    paths.extend(root.glob("*.egg-info"))
    paths.extend(root.glob("src/**/*.egg-info"))
    return tuple(sorted(p.relative_to(root).as_posix() for p in paths if p.exists()))


def copy_build_inputs(root: Path, destination: Path) -> None:
    """Stage only approved wheel and desktop inputs outside the source tree."""
    if destination.resolve().is_relative_to(root.resolve()):
        _raise("package_temp_inside_source")
    copy_failed = False
    try:
        destination.mkdir(parents=True)
        for path in _source_input_paths(root):
            target = destination / path.relative_to(root)
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(path, target)
    except (OSError, shutil.Error):
        copy_failed = True
    if copy_failed:
        _raise("package_build_copy_failed")


def build_environment(*, isolated: bool) -> dict[str, str]:
    """Keep the host checkout and package indexes out of build and smoke processes."""
    environment = dict(os.environ)
    for key in ("PYTHONPATH", "PYTHONHOME", "VIRTUAL_ENV", "PIP_INDEX_URL", "PIP_EXTRA_INDEX_URL"):
        environment.pop(key, None)
    environment["PIP_NO_INDEX"] = "1"
    environment["PYTHONDONTWRITEBYTECODE"] = "1"
    environment["PYTHONIOENCODING"] = "utf-8"
    if isolated:
        environment["PYTHONNOUSERSITE"] = "1"
    return environment


def _run(command: list[str], *, cwd: Path, environment: dict[str, str]) -> subprocess.CompletedProcess[bytes] | None:
    result = None
    try:
        result = subprocess.run(
            command,
            cwd=cwd,
            env=environment,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            timeout=_TIMEOUT_SECONDS,
            check=False,
        )
    except (OSError, subprocess.SubprocessError):
        pass
    return result


def _detect_build_tools() -> dict[str, object]:
    """Record installed tool versions without importing a builder or using the network."""
    def installed_version(name: str) -> str | None:
        value = None
        try:
            if importlib.util.find_spec(name) is not None:
                value = importlib.metadata.version(name)
        except (ImportError, ValueError, importlib.metadata.PackageNotFoundError):
            pass
        return value if type(value) is str and _SAFE_VERSION_RE.fullmatch(value) else None

    setuptools_version = installed_version("setuptools")
    build_version = installed_version("build")
    pip_version = installed_version("pip")
    if setuptools_version is None or (build_version is None and pip_version is None):
        _raise("missing_build_dependency")
    builder = "build" if build_version else "pip"
    return {
        "python": platform.python_version(),
        "setuptools": setuptools_version,
        "builder": {"name": builder, "version": build_version or pip_version},
        "platform": {"system": platform.system(), "release": platform.release(), "machine": platform.machine()},
    }


def _build_wheel(
    build_root: Path,
    wheelhouse: Path,
    *,
    build_tools: dict[str, object] | None = None,
) -> Path:
    tools = _detect_build_tools() if build_tools is None else build_tools
    wheelhouse.mkdir()
    environment = build_environment(isolated=False)
    result = None
    if tools["builder"]["name"] == "build":
        result = _run(
            [
                sys.executable, "-m", "build", "--wheel", "--no-isolation",
                "--outdir", str(wheelhouse), str(build_root),
            ],
            cwd=build_root,
            environment=environment,
        )
    if result is None or result.returncode != 0:
        if importlib.util.find_spec("pip") is None:
            _raise("missing_build_dependency")
        # wheelhouse is a new temporary directory; clear only its direct outputs
        # before the no-index fallback so a partial wheel cannot be selected.
        cleanup_failed = False
        for child in wheelhouse.iterdir():
            if child.is_file():
                try:
                    child.unlink()
                except OSError:
                    cleanup_failed = True
        if cleanup_failed:
            _raise("package_build_failed")
        result = _run(
            [
                sys.executable, "-m", "pip", "wheel", "--no-index", "--no-deps",
                "--no-build-isolation", "--wheel-dir", str(wheelhouse), str(build_root),
            ],
            cwd=build_root,
            environment=environment,
        )
        pip_version = None
        try:
            pip_version = importlib.metadata.version("pip")
        except importlib.metadata.PackageNotFoundError:
            pass
        if pip_version is None or _SAFE_VERSION_RE.fullmatch(pip_version) is None:
            _raise("missing_build_dependency")
        tools["builder"] = {"name": "pip", "version": pip_version}
    if result is None or result.returncode != 0:
        _raise("package_build_failed")
    wheels = tuple(wheelhouse.glob("*.whl"))
    if len(wheels) != 1:
        _raise("package_candidate_invalid")
    return wheels[0]


def build_clean_wheel(root: Path, scratch: Path, tools: dict[str, object] | None = None) -> Path:
    """Build one wheel from the approved source files in a fresh staging directory."""
    build_root = scratch / "project"
    copy_build_inputs(root, build_root)
    return _build_wheel(build_root, scratch / "wheelhouse", build_tools=tools)


def _verified_rebuild(root: Path, scratch: Path, tools: dict[str, object]) -> tuple[Path, _ArchiveInspection]:
    first = build_clean_wheel(root, scratch / "a", tools)
    second = build_clean_wheel(root, scratch / "b", tools)
    inspection = audit_wheel_archive(first, source_root=root)
    if inspection != audit_wheel_archive(second, source_root=root):
        _raise("logical_rebuild_mismatch")
    return first, inspection


def _path_or_user_marker_present(raw: bytes, source_root: Path) -> bool:
    root_variants = {
        str(source_root).encode("utf-8"),
        str(source_root).replace("\\", "/").encode("utf-8"),
    }
    home = Path.home()
    root_variants.update({
        str(home).encode("utf-8"),
        str(home).replace("\\", "/").encode("utf-8"),
    })
    if any(marker and marker in raw for marker in root_variants):
        return True
    return _standalone_path_leak(raw)


def audit_wheel_archive(wheel_path: str | Path, *, source_root: str | Path) -> _ArchiveInspection:
    """Check the distribution and additionally match its contents to the checkout."""
    root = _resolve_root(source_root)
    inventory, contents = _standalone_inspection(_candidate_path(wheel_path), verify_record=True)
    if inventory["blocking_reasons"]:
        _raise(inventory["blocking_reasons"][0])
    package = inventory["package"]
    version = package["version"]
    hashes = {entry["path"]: entry["sha256"] for entry in inventory["wheel_member_hashes"]}
    inputs = {path.relative_to(root).as_posix() for path in _source_input_paths(root)}
    for source, member in _wheel_sources(version).items():
        if source not in inputs:
            _raise("package_source_invalid")
        if _sha256((root / source).read_bytes()) != hashes[member]:
            _raise("forbidden_archive_member")
    root_bytes = str(root).encode("utf-8")
    if any(root_bytes in raw or root_bytes.replace(b"\\", b"/") in raw for raw in contents.values()):
        _raise("user_path_in_candidate")
    return _ArchiveInspection(
        members=tuple(inventory["wheel_members"]),
        package_name=package["name"],
        version=version,
        runtime_dependencies=tuple(inventory["runtime_dependencies"]),
        logical_hashes=tuple((name, sha) for name, sha in hashes.items() if not name.endswith(".dist-info/RECORD")),
    )


def _candidate_path(value: str | Path) -> Path:
    candidate = None
    try:
        path = Path(value)
        if not path.is_symlink():
            candidate = path.resolve(strict=True)
    except (OSError, RuntimeError, TypeError, ValueError):
        pass
    size = None
    try:
        if candidate is not None:
            size = candidate.stat().st_size
    except OSError:
        pass
    if candidate is None or not candidate.is_file() or candidate.suffix != ".whl" or size is None or size > _MAX_ARCHIVE_BYTES:
        _raise("candidate_archive_read_error")
    return candidate


def _forbidden_member_name(name: str) -> bool:
    parts = name.rstrip("/").split("/")
    return (
        not name
        or "\\" in name
        or any(not re.fullmatch(r"[A-Za-z0-9_.+-]+", part) or part in {".", ".."} for part in parts)
        or any(part.casefold() in _BANNED_COMPONENTS for part in parts)
        or any(part.casefold() in {entry.casefold() for entry in _BANNED_NAMES} for part in parts)
        or any("frozen" in part.casefold() or part.casefold().endswith(".log") for part in parts)
    )


def _standalone_path_leak(raw: bytes) -> bool:
    home = str(Path.home()).encode("utf-8")
    if home in raw or home.replace(b"\\", b"/") in raw:
        return True
    # These names occur only in the approved, synthetic examples and generators.
    synthetic_users = {
        b"demo_user", b"synth_user", b"val_user", b"demo_dev", b"perf_user",
        b"clean_u", b"{user}", b"synth_dev_{i}",
    }
    windows_patterns = (_WINDOWS_USER_PATH, _WINDOWS_USER_PATH_POSIX)
    for pattern in windows_patterns:
        for match in pattern.finditer(raw):
            if match.group(1) not in synthetic_users:
                return True
    for match in _UNIX_USER_PATH.finditer(raw):
        if match.group(1) not in synthetic_users:
            return True
    return False


def _read_candidate_archive(candidate: Path) -> tuple[tuple[zipfile.ZipInfo, ...], dict[str, bytes]]:
    failed = False
    infos: tuple[zipfile.ZipInfo, ...] = ()
    contents: dict[str, bytes] = {}
    try:
        with zipfile.ZipFile(candidate) as archive:
            infos = tuple(archive.infolist())
            if len(infos) > _MAX_REPORTED_MEMBERS or sum(info.file_size for info in infos) > _MAX_ARCHIVE_BYTES:
                _raise("candidate_member_limit_exceeded")
            for info in infos:
                if stat.S_ISLNK(info.external_attr >> 16) or (info.flag_bits & 1):
                    _raise("forbidden_archive_member")
                if not info.is_dir():
                    contents[info.filename] = archive.read(info)
    except (OSError, ValueError, KeyError, RuntimeError, zipfile.BadZipFile, NotImplementedError) as exc:
        # Preserve only our fixed codes after leaving the exception context.
        error = exc.code if isinstance(exc, PackageAuditError) else "invalid_candidate_archive"
        failed = True
    if failed:
        _raise(error)
    return infos, contents


def _metadata_headers(raw: bytes) -> Message | None:
    # Decode UTF-8 first so non-ASCII headers are strings, never email.header.Header objects.
    try:
        return HeaderParser().parsestr(raw.decode("utf-8"))
    except ValueError:
        return None


def _archive_metadata(
    contents: dict[str, bytes], *, require_traceveil: bool = True
) -> tuple[str, str, tuple[str, ...], str]:
    metadata_names = [name for name in contents if name.endswith(".dist-info/METADATA")]
    if len(metadata_names) != 1:
        _raise("invalid_candidate_metadata")
    metadata = _metadata_headers(contents[metadata_names[0]])
    if metadata is None:
        _raise("invalid_candidate_metadata")
    names = metadata.get_all("Name", [])
    versions = metadata.get_all("Version", [])
    if len(names) != 1 or len(versions) != 1 or _SAFE_VERSION_RE.fullmatch(versions[0]) is None:
        _raise("invalid_candidate_metadata")
    package_name = names[0]
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,127}", package_name):
        _raise("invalid_candidate_metadata")
    if require_traceveil and package_name != "traceveil":
        _raise("invalid_candidate_metadata")
    version = versions[0]
    normalized_name = re.sub(r"[-_.]+", "_", package_name).lower()
    root = f"{normalized_name}-{version}.dist-info"
    if metadata_names[0] != root + "/METADATA":
        _raise("invalid_candidate_metadata")
    dependencies = tuple(sorted(metadata.get_all("Requires-Dist", [])))
    if any(_standalone_path_leak(value.encode("utf-8")) for value in dependencies):
        _raise("user_path_in_candidate")
    return package_name, version, dependencies, root


def _wheel_sources(version: str) -> dict[str, str]:
    """Map each source copied verbatim to its required wheel member."""
    members = {f"src/traceveil/{name}": f"traceveil/{name}" for name in _PACKAGE_PYTHON_FILES}
    members.update({f"src/traceveil/v2/data/{name}": f"traceveil/v2/data/{name}" for name in _EXPECTED_SYNTHETIC_DATA})
    members["LICENSE"] = f"traceveil-{version}.dist-info/licenses/LICENSE"
    for directory, files in (("schemas", _EXPECTED_SCHEMA_FILES), ("examples", _EXPECTED_EXAMPLE_FILES)):
        for name in files:
            source = f"{directory}/{name}"
            members[source] = f"traceveil-{version}.data/data/share/traceveil/{source}"
    return members


def _verify_record(contents: dict[str, bytes], dist_root: str) -> None:
    record_name = dist_root + "/RECORD"
    rows = None
    try:
        rows = list(csv.reader(io.StringIO(contents[record_name].decode("utf-8", errors="strict"))))
    except (KeyError, UnicodeError, csv.Error):
        pass
    if rows is None:
        _raise("invalid_candidate_archive")
    observed: set[str] = set()
    for row in rows:
        if len(row) != 3 or row[0] in observed or row[0] not in contents:
            _raise("invalid_candidate_record")
        name, digest, size = row
        observed.add(name)
        if name == record_name:
            if digest or size:
                _raise("invalid_candidate_record")
            continue
        raw = contents[name]
        expected = "sha256=" + base64.urlsafe_b64encode(hashlib.sha256(raw).digest()).rstrip(b"=").decode("ascii")
        if digest != expected or size != str(len(raw)):
            _raise("candidate_record_mismatch")
    if observed != set(contents):
        _raise("invalid_candidate_record")


def _wheel_tags_match(filename: str, version: str, declared: list[str]) -> bool:
    prefix = f"traceveil-{version}-"
    if not filename.startswith(prefix) or not filename.endswith(".whl"):
        return False
    components = filename[len(prefix):-4].split("-")
    if len(components) == 4 and re.fullmatch(r"[0-9][A-Za-z0-9_.]*", components[0]):
        components = components[1:]
    if len(components) != 3 or len(declared) != len(set(declared)):
        return False
    # A compressed filename such as py2.py3-none-any requires both WHEEL tags.
    alternatives = [component.split(".") for component in components]
    if any(not re.fullmatch(r"[A-Za-z0-9_]+", part) for parts in alternatives for part in parts):
        return False
    return {"-".join(parts) for parts in product(*alternatives)} == set(declared)


def _wheel_issues(candidate: Path, contents: dict[str, bytes], dist: str, version: str) -> list[str]:
    headers = _metadata_headers(contents.get(dist + "/WHEEL", b""))
    if (
        headers is None
        or headers.get_all("Wheel-Version", []) != ["1.0"]
        or headers.get_all("Root-Is-Purelib", []) != ["true"]
        or not headers.get_all("Tag", [])
    ):
        return ["invalid_candidate_archive"]
    if not _wheel_tags_match(candidate.name, version, headers.get_all("Tag")):
        return ["invalid_candidate_metadata"]
    return []


def _standalone_inspection(
    candidate: Path, *, verify_record: bool, require_traceveil: bool = True
) -> tuple[dict[str, object], dict[str, bytes]]:
    infos, contents = _read_candidate_archive(candidate)
    names = tuple(sorted(info.filename for info in infos))
    if verify_record and any(_forbidden_member_name(name) for name in names):
        _raise("forbidden_archive_member")
    package, version, dependencies, dist = _archive_metadata(contents, require_traceveil=require_traceveil)
    sources = _wheel_sources(version)
    expected_dist = f"traceveil-{version}.dist-info"
    required_metadata = {expected_dist + "/" + name for name in _DIST_INFO_FILES} | {sources["LICENSE"]}
    allowed = set(sources.values()) | required_metadata | {expected_dist + "/top_level.txt"}
    allowed_dirs = {str(parent) + "/" for name in allowed for parent in PurePosixPath(name).parents if str(parent) != "."}
    forbidden = tuple(name for name in names if _forbidden_member_name(name) or (name not in allowed and name not in allowed_dirs))
    has_v2 = any(name.startswith("traceveil/v2/") for name in contents)
    missing = set(sources.values()) - required_metadata - contents.keys()
    missing_modules = sorted(name for name in missing if name.endswith(".py"))
    missing_data = sorted(missing.difference(missing_modules))
    reasons: list[str] = []
    if forbidden:
        reasons.append("forbidden_archive_member")
    if package != "traceveil":
        reasons.append("candidate_package_mismatch")
    if dependencies:
        reasons.append("unexpected_runtime_dependency")
    if len(names) != len({name.casefold() for name in names}):
        reasons.append("forbidden_archive_member")
    if not has_v2:
        reasons.append("legacy_package_missing_v2")
    elif missing_data:
        reasons.append("candidate_data_missing")
    if has_v2 and missing_modules:
        reasons.append("candidate_member_missing")
    if any(_standalone_path_leak(raw) for raw in contents.values()):
        reasons.append("user_path_in_candidate")
    if not required_metadata <= contents.keys():
        reasons.append("invalid_candidate_archive")
    elif not re.fullmatch(
        rb"\s*\[console_scripts\]\s*\n\s*traceveil\s*=\s*traceveil\.cli:main\s*",
        contents[dist + "/entry_points.txt"],
    ):
        reasons.append("invalid_candidate_entry_point")
    if package == "traceveil" and "invalid_candidate_archive" not in reasons:
        reasons.extend(_wheel_issues(candidate, contents, dist, version))
    inventory = {
        "format": "traceveil-wheel-inventory-v1",
        "package": {"name": package, "version": version},
        "candidate_sha256": _sha256(candidate.read_bytes()),
        "wheel_members": list(names),
        "wheel_member_hashes": [{"path": name, "sha256": _sha256(contents[name])} for name in sorted(contents)],
        "runtime_dependencies": list(dependencies),
        "has_v2": has_v2,
        "missing_core_modules": missing_modules,
        "missing_data": missing_data,
        "forbidden_members": list(forbidden),
        "eligible_candidate": not reasons,
        "blocking_reasons": reasons,
    }
    if verify_record and not reasons:
        _verify_record(contents, dist)
    return inventory, contents


def inspect_wheel_inventory(wheel_path: str | Path) -> dict[str, object]:
    """Read wheel metadata and eligibility without importing or installing its code."""
    candidate = _candidate_path(wheel_path)
    inventory, _ = _standalone_inspection(candidate, verify_record=False, require_traceveil=False)
    return inventory


def _strict_manifest(path: str | Path) -> dict[str, object]:
    def pairs(items: list[tuple[str, object]]) -> dict[str, object]:
        result: dict[str, object] = {}
        for key, value in items:
            if key in result:
                raise ValueError("duplicate_key")
            result[key] = value
        return result

    def nonfinite(_token: str) -> object:
        raise ValueError("nonfinite_number")

    result = None
    try:
        result = json.loads(Path(path).read_text(encoding="utf-8"), object_pairs_hook=pairs, parse_constant=nonfinite)
    except (OSError, ValueError, TypeError, RecursionError):
        pass
    if type(result) is not dict:
        _raise("invalid_candidate_manifest")
    return result


def _check_manifest_sources(source_files: object, digest: object, inventory: dict[str, object]) -> None:
    if type(source_files) is not list or not source_files:
        _raise("invalid_candidate_manifest")
    entries = []
    for entry in source_files:
        if (
            type(entry) is not dict or set(entry) != {"path", "sha256"}
            or type(entry["path"]) is not str or _forbidden_member_name(entry["path"])
            or type(entry["sha256"]) is not str or _SHA256_RE.fullmatch(entry["sha256"]) is None
        ):
            _raise("invalid_candidate_manifest")
        name = entry["path"]
        if not (name in {"pyproject.toml", "README.md", "LICENSE"} or name.startswith(("src/traceveil/", "schemas/", "examples/"))):
            _raise("invalid_candidate_manifest")
        entries.append(SourceFileDigest(name, entry["sha256"]))
    sources = _wheel_sources(inventory["package"]["version"])
    expected_paths = sorted({*sources, "pyproject.toml", "README.md"})
    if [entry.path for entry in entries] != expected_paths or _source_digest(entries) != digest:
        _raise("candidate_manifest_mismatch")
    member_hashes = {row["path"]: row["sha256"] for row in inventory["wheel_member_hashes"]}
    for entry in entries:
        member = sources.get(entry.path)
        if member and member_hashes.get(member) != entry.sha256:
            _raise("candidate_manifest_mismatch")


def _check_build_tools(tools: object) -> None:
    if type(tools) is not dict or set(tools) != {"python", "setuptools", "builder", "platform"}:
        _raise("invalid_candidate_manifest")
    builder = tools["builder"]
    if type(builder) is not dict or set(builder) != {"name", "version"} or builder["name"] not in ("build", "pip"):
        _raise("invalid_candidate_manifest")
    for version in (tools["python"], tools["setuptools"], builder["version"]):
        if type(version) is not str or not _SAFE_VERSION_RE.fullmatch(version):
            _raise("invalid_candidate_manifest")
    platform_data = tools["platform"]
    if type(platform_data) is not dict or set(platform_data) != {"system", "release", "machine"}:
        _raise("invalid_candidate_manifest")
    for value in platform_data.values():
        if type(value) is not str or not re.fullmatch(r"[A-Za-z0-9.!+_-]{1,96}", value):
            _raise("invalid_candidate_manifest")


def _check_manifest(manifest: dict[str, object], candidate: Path, inventory: dict[str, object]) -> None:
    required = {
        "format", "version", "package", "development_stage", "candidate_filename", "candidate_sha256",
        "source_manifest_sha256", "source_files", "runtime_dependencies", "wheel_members", "wheel_member_hashes", "build_tools",
    }
    optional = {"logical_rebuild_differences", "installed_from_isolated_environment", "successful_smoke_steps"}
    if (
        not required <= manifest.keys() <= required | optional
        or manifest["format"] != _MANIFEST_FORMAT
        or type(manifest["version"]) is not int or manifest["version"] != 1
        or manifest["development_stage"] != "v2.1-dev"
    ):
        _raise("invalid_candidate_manifest")
    if manifest["candidate_sha256"] != inventory["candidate_sha256"]:
        _raise("candidate_sha256_mismatch")
    for key in ("package", "runtime_dependencies", "wheel_members", "wheel_member_hashes"):
        if manifest[key] != inventory[key]:
            _raise("candidate_manifest_mismatch")
    if manifest["candidate_filename"] != candidate.name:
        _raise("candidate_manifest_mismatch")
    _check_manifest_sources(manifest["source_files"], manifest["source_manifest_sha256"], inventory)
    _check_build_tools(manifest["build_tools"])
    encoded = None
    try:
        encoded = json.dumps(manifest, ensure_ascii=False, allow_nan=False).encode("utf-8")
    except (ValueError, RecursionError):
        pass
    if encoded is None:
        _raise("invalid_candidate_manifest")
    if _standalone_path_leak(encoded):
        _raise("user_path_in_candidate")
    if "logical_rebuild_differences" in manifest:
        differences = manifest["logical_rebuild_differences"]
        if type(differences) is not list or differences:
            _raise("invalid_candidate_manifest")
    if "installed_from_isolated_environment" in manifest:
        if type(manifest["installed_from_isolated_environment"]) is not bool:
            _raise("invalid_candidate_manifest")
    if "successful_smoke_steps" in manifest:
        steps = manifest["successful_smoke_steps"]
        if type(steps) is not list or any(type(step) is not str for step in steps) or len(steps) != len(set(steps)):
            _raise("invalid_candidate_manifest")
        if "installed_from_isolated_environment" in manifest:
            if manifest["installed_from_isolated_environment"]:
                required_steps = {"--version", "demo", "scan", "prepare", "audit"}
                if not required_steps <= set(steps):
                    _raise("invalid_candidate_manifest")
            elif steps:
                _raise("invalid_candidate_manifest")


def verify_wheel_candidate(
    wheel_path: str | Path,
    *,
    manifest_path: str | Path | None = None,
    install_smoke: bool = False,
) -> dict[str, object]:
    """Independently verify a wheel with no access to a project source tree."""
    candidate = _candidate_path(wheel_path)
    # Check the file identity before parsing a possibly modified ZIP. In
    # particular, a corrupt same-named replacement still gets the hash error.
    manifest = _strict_manifest(manifest_path) if manifest_path is not None else None
    if manifest is not None and "candidate_sha256" in manifest:
        if manifest["candidate_sha256"] != _sha256(candidate.read_bytes()):
            _raise("candidate_sha256_mismatch")
    inventory, _ = _standalone_inspection(candidate, verify_record=True)
    if inventory["blocking_reasons"]:
        _raise(inventory["blocking_reasons"][0])
    if manifest is not None:
        _check_manifest(manifest, candidate, inventory)
    smoke = _installed_candidate_smoke(candidate, str(inventory["package"]["version"])) if install_smoke else ()
    return {
        **inventory,
        "format": "traceveil-candidate-verification-v1",
        "status": "pass",
        "installed_from_isolated_environment": bool(install_smoke),
        "successful_smoke_steps": list(smoke),
    }


def _venv_python(environment: Path) -> Path:
    return environment / "Scripts" / "python.exe" if os.name == "nt" else environment / "bin" / "python"


def _decode_json(result: subprocess.CompletedProcess[bytes] | None, *,
                 allowed_exits: tuple[int, ...] = (0, 2, 3)) -> object | None:
    if result is None or result.returncode not in allowed_exits:
        return None
    try:
        return json.loads(result.stdout.decode("utf-8", errors="strict") or result.stderr.decode("utf-8", errors="strict"))
    except (UnicodeError, ValueError):
        return None


def _private_process_output(result: subprocess.CompletedProcess[bytes] | None, root: Path) -> bool:
    if result is None:
        return False
    output = result.stdout + result.stderr
    if _path_or_user_marker_present(output, root):
        return False
    return not any(value in output for value in _RAW_VALUE_SENTINELS)


def _install_gui_blocker(directory: Path) -> None:
    blocker = (
        "import importlib.abc, sys\n"
        "class _BlockTk(importlib.abc.MetaPathFinder):\n"
        "    def find_spec(self, fullname, path=None, target=None):\n"
        "        if fullname == 'tkinter' or fullname.startswith('tkinter.'):\n"
        "            raise ModuleNotFoundError('optional GUI module is unavailable')\n"
        "sys.meta_path.insert(0, _BlockTk())\n"
    )
    write_failed = False
    try:
        directory.mkdir(parents=True, exist_ok=True)
        (directory / "sitecustomize.py").write_text(blocker, encoding="utf-8", newline="\n")
    except OSError:
        write_failed = True
    if write_failed:
        _raise("candidate_environment_failed")


def _install_venv_gui_blocker(
    python: Path,
    environment: Path,
    runtime: Path,
    environment_vars: dict[str, str],
) -> None:
    if any(key in environment_vars for key in ("PYTHONPATH", "PYTHONHOME", "VIRTUAL_ENV")):
        _raise("candidate_environment_failed")
    purelib_probe = _run(
        [str(python), "-c", "import sysconfig; print(sysconfig.get_path('purelib'))"],
        cwd=runtime,
        environment=environment_vars,
    )
    if purelib_probe is None or purelib_probe.returncode != 0:
        _raise("candidate_environment_failed")
    purelib_text = None
    try:
        purelib_text = purelib_probe.stdout.decode("utf-8", errors="strict").strip()
    except UnicodeError:
        pass
    purelib = None
    try:
        purelib = Path(purelib_text).resolve(strict=True) if purelib_text else None
        if purelib is None or not purelib.is_dir() or not purelib.is_relative_to(environment.resolve()):
            purelib = None
    except (OSError, RuntimeError, ValueError):
        pass
    if purelib is None:
        _raise("candidate_environment_failed")
    _install_gui_blocker(purelib)
    confirm_code = (
        "import json, os, pathlib, sitecustomize, sysconfig\n"
        "try:\n"
        "    import tkinter\n"
        "except ModuleNotFoundError as error:\n"
        "    blocked = str(error) == 'optional GUI module is unavailable'\n"
        "else:\n"
        "    blocked = False\n"
        "purelib = pathlib.Path(sysconfig.get_path('purelib')).resolve()\n"
        "loaded = pathlib.Path(sitecustomize.__file__).resolve() == purelib / 'sitecustomize.py'\n"
        "print(json.dumps({'blocked': blocked, 'loaded': loaded, 'pythonpath_cleared': 'PYTHONPATH' not in os.environ}))\n"
    )
    confirmation = _run(
        [str(python), "-c", confirm_code],
        cwd=runtime,
        environment=environment_vars,
    )
    data = _decode_json(confirmation)
    if (
        confirmation is None or confirmation.returncode != 0 or not isinstance(data, dict)
        or data.get("blocked") is not True or data.get("loaded") is not True
        or data.get("pythonpath_cleared") is not True
    ):
        _raise("candidate_environment_failed")


def _is_passing_report(result: subprocess.CompletedProcess[bytes] | None, *, mode: str, root: Path) -> bool:
    if result is None or result.returncode != 0 or not _private_process_output(result, root):
        return False
    parsed = _decode_json(result)
    return (
        isinstance(parsed, dict)
        and parsed.get("format") == "traceveil-v2-report-v1"
        and parsed.get("mode") == mode
        and parsed.get("exit_code") == 0
    )


def _scan_installation(python: Path, runtime: Path, environment: dict[str, str], root: Path) -> None:
    """Scan a clean synthetic record using the real CLI's exit-zero contract."""
    clean = runtime / "clean-synthetic.jsonl"
    failed = False
    try:
        clean.write_text(
            '{"request_id":"00000000-0000-0000-0000-000000000000",'
            '"status":200,"event":"ok","line":42}\n',
            encoding="utf-8", newline="\n",
        )
    except OSError:
        failed = True
    if failed:
        _raise("candidate_smoke_setup_failed")
    scan = _run(
        [str(python), "-m", "traceveil", "scan", str(clean), "--kind", "request-jsonl"],
        cwd=runtime, environment=environment,
    )
    if not _is_passing_report(scan, mode="scan", root=root):
        _raise("candidate_scan_failed")


def _check_installed_bench(console: Path, runtime: Path, env: dict[str, str], root: Path) -> None:
    # Only the checkout audit needs the repository's full quality gates. A
    # detached wheel verifier remains a single standard-library Python file.
    from tools.bench_quality import dev_bench_failure_reasons

    result = _run([str(console), "bench", "--suite", "dev"], cwd=runtime, environment=env)
    if (
        result is None or result.returncode != 0 or not _private_process_output(result, root)
        or dev_bench_failure_reasons(_decode_json(result))
    ):
        _raise("candidate_dev_bench_failed")


def _installed_candidate_smoke(
    candidate: Path, version: str, *, source_root: Path | None = None,
) -> tuple[str, ...]:
    """A detached verification and a local rebuild use the same isolated CLI checks."""
    with tempfile.TemporaryDirectory(prefix="traceveil-candidate-install-") as temporary:
        scratch = Path(temporary).resolve()
        root = source_root or scratch
        environment = scratch / "venv"
        failed = False
        try:
            venv.EnvBuilder(with_pip=True).create(environment)
        except (OSError, subprocess.SubprocessError):
            failed = True
        if failed:
            _raise("candidate_environment_failed")
        python = _venv_python(environment)
        if not python.is_file():
            _raise("candidate_environment_failed")
        runtime = scratch / "runtime"
        runtime.mkdir()
        env = build_environment(isolated=True)
        install = _run(
            [str(python), "-I", "-m", "pip", "--isolated", "install", "--no-index", "--no-deps", "--no-cache-dir",
             "--disable-pip-version-check", str(candidate)],
            cwd=runtime, environment=env,
        )
        if install is None or install.returncode != 0:
            _raise("candidate_install_failed")
        _install_venv_gui_blocker(python, environment, runtime, env)
        probe = _run(
            [str(python), "-I", "-c",
             "import importlib.resources as resources, pathlib,sys,sysconfig,json,traceveil,traceveil.v2; "
             "data=resources.files('traceveil.v2').joinpath('data'); "
             "present=all(data.joinpath(*n.split('/')).is_file() for n in sys.argv[1:]); "
             "roots=[pathlib.Path(sysconfig.get_path(k)).resolve() for k in ('purelib','platlib')]; "
             "files=[pathlib.Path(m.__file__).resolve() for m in (traceveil,traceveil.v2)]; "
             "print(json.dumps({'installed':all(any(p.is_relative_to(r) for r in roots) for p in files),"
             "'resources':present,'v2_dir':str(files[1].parent)}))", *sorted(_EXPECTED_SYNTHETIC_DATA)],
            cwd=runtime, environment=env,
        )
        data = _decode_json(probe)
        if not isinstance(data, dict) or data.get("installed") is not True or data.get("resources") is not True:
            _raise("candidate_import_failed")
        module_dir = Path(data.get("v2_dir", "")).resolve()
        if not module_dir.is_relative_to(environment.resolve()) or (
            source_root is not None and module_dir.is_relative_to(source_root)
        ):
            _raise("candidate_import_failed")
        smoke: list[str] = ["headless-tkinter-blocked"]
        console = python.with_name("traceveil.exe" if os.name == "nt" else "traceveil")
        for name, command in (("--version", [str(python), "-m", "traceveil"]), ("console-script", [str(console)])):
            result = _run([*command, "--version"], cwd=runtime, environment=env)
            if (
                result is None or result.returncode != 0 or not _private_process_output(result, root)
                or result.stdout.strip() != f"traceveil {version}".encode("utf-8")
            ):
                _raise("candidate_version_failed" if name == "--version" else "candidate_console_script_failed")
            smoke.append(name)
        result = _run([str(python), "-m", "traceveil", "demo", "--json"], cwd=runtime, environment=env)
        demo = _decode_json(result)
        if result is None or result.returncode != 0 or not _private_process_output(result, root) or not isinstance(demo, dict) or demo.get("status") != "PASS":
            _raise("candidate_demo_failed")
        human = _run([str(python), "-m", "traceveil", "demo"], cwd=runtime, environment=env)
        if human is None or human.returncode or not _private_process_output(human, root):
            _raise("candidate_demo_failed")
        smoke.append("demo")
        _scan_installation(python, runtime, env, root)
        smoke.append("scan")
        gateway = module_dir / "data/case504/gateway.jsonl"
        app = module_dir / "data/case504/app.jsonl"
        prepared = runtime / "prepared-candidate.md"
        common = ["--source", str(gateway), "--source", str(app), "--kind", "request-jsonl"]
        result = _run(
            [str(python), "-m", "traceveil", "prepare", *common, "--format", "markdown", "--out", str(prepared)],
            cwd=runtime, environment=env,
        )
        if not _is_passing_report(result, mode="prepare", root=root) or not prepared.is_file():
            _raise("candidate_prepare_failed")
        payload = _read_smoke_output(prepared)
        if not payload or any(marker in payload for marker in _RAW_VALUE_SENTINELS):
            _raise("candidate_prepare_failed")
        smoke.append("prepare")
        result = _run(
            [str(python), "-m", "traceveil", "audit", *common, "--candidate", str(prepared)],
            cwd=runtime, environment=env,
        )
        if not _is_passing_report(result, mode="audit", root=root):
            _raise("candidate_audit_failed")
        smoke.append("audit")
        brief = runtime / "diagnostic-brief.md"
        result = _run([str(console), "brief", "--demo", "--out", str(brief)], cwd=runtime, environment=env)
        data = _read_smoke_output(brief)
        if (result is None or result.returncode or not _private_process_output(result, root)
                or not data or b"| S1#1 | S2#1 | `TimeoutError` | 42 |" not in data
                or any(marker in data for marker in _RAW_VALUE_SENTINELS)):
            _raise("candidate_brief_failed")
        audit_args = [str(console), "audit", "--brief", "--demo", "--candidate", str(brief)]
        for expected in (0, 1):
            if expected:
                brief.write_bytes(data.replace(b"| 42 |", b"| 88 |"))
            result = _run(audit_args, cwd=runtime, environment=env)
            if result is None or result.returncode != expected or not _private_process_output(result, root):
                _raise("candidate_brief_audit_failed")
        smoke.extend(("brief", "brief-audit", "brief-tamper-rejected"))
        smoke.extend(_check_installed_reply(console, runtime, env, root))
        smoke.extend(_check_installed_replay(console, runtime, env, root))
        if source_root is not None:
            _check_installed_bench(console, runtime, env, source_root)
            smoke.append("bench-dev")
            smoke.extend(_check_negative_cases(python, runtime, env, source_root, gateway, app, prepared))
    return tuple(smoke)


def _read_smoke_output(path: Path) -> bytes | None:
    try:
        return path.read_bytes()
    except OSError:
        return None


def _check_installed_reply(console: Path, runtime: Path, env: dict[str, str], root: Path) -> tuple[str, ...]:
    brief_path = runtime / "cited-brief.md"
    reply_path = runtime / "cited-reply.md"
    made = _run([str(console), "brief", "--demo", "--ask-table", "--out", str(brief_path)],
                cwd=runtime, environment=env)
    data = _read_smoke_output(brief_path)
    if (made is None or made.returncode or not _private_process_output(made, root) or not data
            or b"| HTTP | Event | Line | Requests | Evidence |" not in data
            or any(marker in data for marker in _RAW_VALUE_SENTINELS)):
        _raise("candidate_reply_brief_failed")
    good = (b"| HTTP | Event | Line | Requests | Evidence |\n| --- | --- | --- | --- | --- |\n"
            b"| 504 | TimeoutError | 42 | 1 | S1#1->S2#1 |\n")
    args = [str(console), "audit", "--brief", "--demo", "--ask-table", "--candidate", str(brief_path),
            "--reply", str(reply_path)]
    for reply, code, reason in ((good, 0, "reply_verified"), (good.replace(b"42", b"88"), 1, "reply_fact_mismatch"),
                                (good + b"UNVERIFIED_SUGGESTION", 3, "reply_unverified_text")):
        reply_path.write_bytes(reply)
        result = _run(args, cwd=runtime, environment=env)
        report = _decode_json(result, allowed_exits=(code,))
        if (result is None or result.returncode != code or not _private_process_output(result, root)
                or not isinstance(report, dict) or report.get("reason") != reason
                or report.get("root_cause_verified") is not False or report.get("recommendations_verified") is not False
                or "UNVERIFIED_SUGGESTION" in str(report)):
            _raise("candidate_reply_audit_failed")
    return ("reply", "reply-conflict-rejected", "reply-prose-reviewed")


def _check_installed_replay(console: Path, runtime: Path, env: dict[str, str], root: Path) -> tuple[str, ...]:
    packet = runtime / "switch.json"
    result = _run([str(console), "explain", "--demo", "--replay-out", str(packet), "--json"],
                  cwd=runtime, environment=env)
    diagnosis = _decode_json(result, allowed_exits=(1,))
    data = _read_smoke_output(packet)
    if (result is None or result.returncode != 1 or not _private_process_output(result, root)
            or not isinstance(diagnosis, dict) or diagnosis.get("reason") != "wrong_pair"
            or diagnosis.get("replay_written") is not True or not data
            or any(marker in data for marker in _RAW_VALUE_SENTINELS)):
        _raise("candidate_explain_failed")
    for status, expected in (("504", 0), ("200", 1)):
        result = _run([str(console), "replay", str(packet), "--demo", "--status", status],
                      cwd=runtime, environment=env)
        report = _decode_json(result, allowed_exits=(expected,))
        if (result is None or result.returncode != expected or not _private_process_output(result, root)
                or not isinstance(report, dict) or report.get("reproduced") is not True
                or not isinstance(report.get("local_check"), dict) or not isinstance(report.get("witness"), dict)
                or report.get("local_check", {}).get("matches_reduction") is not (expected == 0)
                or report.get("witness", {}).get("minimal_by_deletion") is not True):
            _raise("candidate_replay_failed")
    return ("explain", "replay", "replay-mismatch-rejected")


def _check_negative_cases(
    python: Path, runtime: Path, env: dict[str, str], root: Path, gateway: Path, app: Path, prepared: Path,
) -> tuple[str, ...]:
    smoke: list[str] = []
    prepare_args = [str(python), "-m", "traceveil", "prepare", "--source", str(gateway),
                    "--source", str(app), "--kind", "request-jsonl", "--format", "markdown"]
    unknown_candidate = runtime / "unknown-third-party.txt"
    unknown_setup_failed = False
    try:
        unknown_candidate.write_bytes(b"Locally synthesized third-party report text.\n")
    except OSError:
        unknown_setup_failed = True
    if unknown_setup_failed:
        _raise("candidate_smoke_setup_failed")
    unknown = _run(
        [
            str(python), "-m", "traceveil", "audit",
            "--source", str(gateway), "--source", str(app),
            "--kind", "request-jsonl", "--candidate", str(unknown_candidate),
        ],
        cwd=runtime,
        environment=env,
    )
    unknown_report = _decode_json(unknown)
    if (
        unknown is None or unknown.returncode != 3 or not _private_process_output(unknown, root)
        or not isinstance(unknown_report, dict) or unknown_report.get("exit_code") != 3
    ):
        _raise("candidate_review_smoke_failed")
    smoke.append("unknown-candidate-review")

    missing_source = runtime / "PRIVATE_PACKAGE_AUDIT_MISSING_SOURCE.jsonl"
    missing = _run(
        [
            str(python), "-m", "traceveil", "audit",
            "--source", str(missing_source), "--kind", "request-jsonl",
            "--candidate", str(prepared),
        ],
        cwd=runtime,
        environment=env,
    )
    missing_data = _decode_json(missing)
    if (
        missing is None or missing.returncode != 2 or not _private_process_output(missing, root)
        or not isinstance(missing_data, dict)
        or missing_data.get("error", {}).get("code") != "source_read_error"
    ):
        _raise("candidate_error_smoke_failed")
    smoke.append("missing-source-error")

    preserved_target = runtime / "existing-candidate.share"
    original_existing_bytes = b"KEEP_EXISTING_PACKAGE_AUDIT_OUTPUT\r\n\x00"
    existing_setup_failed = False
    try:
        preserved_target.write_bytes(original_existing_bytes)
    except OSError:
        existing_setup_failed = True
    if existing_setup_failed:
        _raise("candidate_smoke_setup_failed")
    overwrite = _run([*prepare_args, "--out", str(preserved_target)], cwd=runtime, environment=env)
    overwrite_data = _decode_json(overwrite)
    existing_output_preserved = _read_smoke_output(preserved_target) == original_existing_bytes
    if (
        overwrite is None or overwrite.returncode != 2 or not _private_process_output(overwrite, root)
        or not isinstance(overwrite_data, dict)
        or overwrite_data.get("error", {}).get("code") != "output_exists"
        or not existing_output_preserved
    ):
        _raise("candidate_no_overwrite_smoke_failed")
    smoke.append("existing-output-preserved")
    return tuple(smoke)


def build_wheel_candidate(
    project_root: str | Path,
    output_dir: str | Path,
    *,
    install_smoke: bool = True,
) -> dict[str, object]:
    """Build and logically rebuild from approved inputs, then publish locally with no overwrite."""
    root = _resolve_root(project_root)
    output = None
    try:
        requested = Path(output_dir)
        if not requested.is_symlink():
            output = requested.resolve()
    except (OSError, RuntimeError, TypeError, ValueError):
        pass
    if output is None or (output.exists() and not output.is_dir()):
        _raise("candidate_output_invalid")
    if output == root or any(output.is_relative_to(root / name) for name in ("src", "build", "dist")):
        _raise("candidate_output_inside_source")
    if (output / "candidate_manifest.json").exists():
        _raise("candidate_output_exists")
    artifacts_before = _artifact_state(root)
    tools = _detect_build_tools()
    source_files, source_digest = _source_manifest(root, _source_input_paths(root))
    with tempfile.TemporaryDirectory(prefix="traceveil-candidate-build-") as temporary:
        scratch = Path(temporary).resolve()
        if scratch == root or scratch.is_relative_to(root):
            _raise("package_temp_inside_source")
        candidate, first = _verified_rebuild(root, scratch, tools)
        files_after, digest_after = _source_manifest(root, _source_input_paths(root))
        if source_files != files_after or source_digest != digest_after:
            _raise("package_source_changed")
        verified = verify_wheel_candidate(candidate, install_smoke=install_smoke)
        if _artifact_state(root) != artifacts_before:
            _raise("source_tree_build_artifact_created")
        manifest = {
            "format": _MANIFEST_FORMAT,
            "version": 1,
            "package": {"name": first.package_name, "version": first.version},
            "development_stage": "v2.1-dev",
            "candidate_filename": candidate.name,
            "candidate_sha256": verified["candidate_sha256"],
            "source_manifest_sha256": source_digest,
            "source_files": [entry.to_public_dict() for entry in source_files],
            "runtime_dependencies": list(first.runtime_dependencies),
            "wheel_members": verified["wheel_members"],
            "wheel_member_hashes": verified["wheel_member_hashes"],
            "build_tools": tools,
            "logical_rebuild_differences": [],
            "installed_from_isolated_environment": verified["installed_from_isolated_environment"],
            "successful_smoke_steps": verified["successful_smoke_steps"],
        }
        _check_manifest(manifest, candidate, verified)
        wheel_target = output / candidate.name
        manifest_target = output / "candidate_manifest.json"
        if wheel_target.exists() or manifest_target.exists():
            _raise("candidate_output_exists")
        written: list[Path] = []
        error = None
        try:
            output.mkdir(parents=True, exist_ok=True)
            with wheel_target.open("xb") as stream:
                written.append(wheel_target)
                stream.write(candidate.read_bytes())
            with manifest_target.open("x", encoding="utf-8", newline="\n") as stream:
                written.append(manifest_target)
                json.dump(manifest, stream, ensure_ascii=True, indent=2, allow_nan=False)
                stream.write("\n")
        except FileExistsError:
            error = "candidate_output_exists"
        except OSError:
            error = "candidate_output_write_failed"
        if error:
            for path in written:
                path.unlink(missing_ok=True)
            _raise(error)
        verify_wheel_candidate(wheel_target, manifest_path=manifest_target)
    return manifest


def run_package_audit(project_root: str | Path) -> PackageAuditReport:
    """Produce a local install candidate, verify its contents, and run smoke tests.

    All builds and installs are temporary and offline. The source tree is never
    a build destination and the function does not sign, upload, or publish.
    """
    root = _resolve_root(project_root)
    source_artifacts_before = _artifact_state(root)
    tools = _detect_build_tools()
    source_files, source_digest = _source_manifest(root, _source_input_paths(root))
    with tempfile.TemporaryDirectory(prefix="traceveil-package-audit-") as temporary:
        candidate, inspection = _verified_rebuild(root, Path(temporary).resolve(), tools)
        candidate_digest = _sha256(candidate.read_bytes())
        steps = _installed_candidate_smoke(candidate, inspection.version, source_root=root)

    if source_artifacts_before != _artifact_state(root):
        _raise("source_tree_build_artifact_created")
    if _source_manifest(root, _source_input_paths(root)) != (source_files, source_digest):
        _raise("package_source_changed")
    # Keep the existing report shape for clients that consume the seven primary checks.
    additional = ("scan", "headless-tkinter-blocked", "console-script", "bench-dev",
                  "brief", "brief-audit", "brief-tamper-rejected", "reply", "reply-conflict-rejected",
                  "reply-prose-reviewed", "explain", "replay", "replay-mismatch-rejected")
    return PackageAuditReport(
        status="pass",
        package_name=inspection.package_name,
        version=inspection.version,
        candidate_sha256=candidate_digest,
        source_manifest_sha256=source_digest,
        source_files=source_files,
        runtime_dependencies=inspection.runtime_dependencies,
        wheel_members=inspection.members,
        rebuild_logical_differences=(),
        installed_from_isolated_environment=True,
        source_tree_build_artifacts_unchanged=True,
        existing_output_preserved="existing-output-preserved" in steps,
        successful_smoke_steps=tuple(step for step in steps if step not in additional),
        build_tools=tools,
        additional_successful_smoke_steps=tuple(step for step in additional if step in steps),
    )


def main(argv: list[str] | None = None) -> int:
    arguments = list(sys.argv[1:] if argv is None else argv)
    if len(arguments) > 1:
        sys.stderr.write('{"error":{"code":"invalid_arguments"}}\n')
        return 2
    root = arguments[0] if arguments else Path(__file__).resolve().parents[1]
    try:
        report = run_package_audit(root)
    except PackageAuditError as exc:
        sys.stderr.write(json.dumps({"error": {"code": exc.code}}, ensure_ascii=True) + "\n")
        return 2
    except Exception:
        sys.stderr.write('{"error":{"code":"package_audit_internal_error"}}\n')
        return 2
    sys.stdout.write(report.to_public_json())
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
