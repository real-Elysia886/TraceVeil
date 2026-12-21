"""Build, inspect, rebuild, install, and smoke-test an offline wheel candidate.

The audit copies only project build inputs to temporary directories outside the
workspace. Public results contain relative member names, fixed status values,
and hashes; subprocess logs and absolute paths remain private.
"""

from __future__ import annotations

import base64
import csv
from dataclasses import dataclass, field
from email.parser import BytesParser
import hashlib
import importlib.metadata
import importlib.util
import io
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
_DIST_INFO_FILES = frozenset({
    "METADATA", "WHEEL", "RECORD", "entry_points.txt", "top_level.txt",
})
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
_PACKAGE_ROOT_FILES = frozenset({"__init__.py", "__main__.py"})
_PACKAGE_PYTHON_FILES = frozenset({
    "__init__.py", "__main__.py", "cli.py", "core.py",
}) | frozenset("v2/" + name + ".py" for name in (
    "__init__", "adapter_jsonl", "adapter_terminal", "adapter_traceback", "adoption_kit",
    "aliasing", "bench_baselines", "bench_eval_e", "bench_families_core", "bench_families_extra",
    "bench_pair_cd", "bench_runner", "bench_secrets", "bench_spec", "candidate_parser",
    "case504_query", "coldstart", "contest_checklist", "contracts", "contribution_ledger",
    "defense_rehearsal", "demo", "demo_sample", "desktop_app", "desktop_bundle", "desktop_proto",
    "detect_entities", "detect_secrets", "final_acceptance", "ingest", "manifest", "offline_audit",
    "package_audit", "perf_bench", "policy", "preflight_check", "project", "provenance_sig", "release_bench",
    "release_gate", "render", "report_contract", "reporting", "repro_catalog", "safe_io",
    "scan_service", "service", "third_party_adapter", "verify_privacy", "verify_request",
    "verify_traceback", "wheel_check",
))
_REQUIRED_V2_MODULES = frozenset({
    "traceveil/__init__.py", "traceveil/__main__.py", "traceveil/cli.py",
    "traceveil/v2/__init__.py", "traceveil/v2/service.py", "traceveil/v2/scan_service.py",
    "traceveil/v2/provenance_sig.py",
})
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
    lines: list[str] = []
    read_failed = False
    for path in paths:
        raw = None
        try:
            raw = path.read_bytes()
        except OSError:
            read_failed = True
        if raw is not None:
            relative = path.relative_to(root).as_posix()
            digest = _sha256(raw)
            entries.append(SourceFileDigest(relative, digest))
            lines.append(f"{relative}\0{digest}\n")
    if read_failed or len(entries) != len(paths):
        _raise("package_source_read_error")
    return tuple(entries), _sha256("".join(lines).encode("utf-8"))


def _artifact_state(root: Path) -> tuple[str, ...]:
    paths = [root / "build", root / "dist"]
    paths.extend(root.glob("*.egg-info"))
    paths.extend(root.glob("src/**/*.egg-info"))
    return tuple(sorted(p.relative_to(root).as_posix() for p in paths if p.exists()))


def _copy_build_inputs(root: Path, destination: Path) -> None:
    copy_failed = False
    try:
        for path in _source_input_paths(root):
            target = destination / path.relative_to(root)
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(path, target)
    except (OSError, shutil.Error):
        copy_failed = True
    if copy_failed:
        _raise("package_build_copy_failed")


def _base_environment(*, isolated: bool) -> dict[str, str]:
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
    environment = _base_environment(isolated=False)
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


def _expected_archive_members(root: Path) -> tuple[set[str], set[str], dict[str, str]]:
    _source_input_paths(root)
    package = root / "src" / "traceveil"
    package_hashes = {
        "traceveil/" + path.relative_to(package).as_posix(): _sha256(path.read_bytes())
        for path in package.rglob("*")
        if path.is_file() and path.suffix != ".pyc" and "__pycache__" not in path.parts
    }
    package_members = set(package_hashes)
    share_members: set[str] = set()
    share_hashes: dict[str, str] = {}
    for directory, pattern in ((root / "schemas", "*.json"), (root / "examples", "*.jsonl")):
        if not directory.is_dir():
            continue
        destination = "schemas" if directory.name == "schemas" else "examples"
        for path in directory.glob(pattern):
            if not path.is_file():
                continue
            relative = f"share/traceveil/{destination}/{path.name}"
            share_members.add(relative)
            share_hashes[relative] = _sha256(path.read_bytes())
    return package_members, share_members, {**package_hashes, **share_hashes}


def _workspace_or_home_path_present(raw: bytes, source_root: Path) -> bool:
    root = source_root.resolve()
    home = Path.home().resolve()
    variants = {
        str(root).encode("utf-8"),
        str(root).replace("\\", "/").encode("utf-8"),
        str(home).encode("utf-8"),
        str(home).replace("\\", "/").encode("utf-8"),
    }
    return any(marker and marker in raw for marker in variants)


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


def _inspect_archive(wheel_path: Path, source_root: Path) -> _ArchiveInspection:
    infos = ()
    contents: dict[str, bytes] = {}
    invalid_archive = False
    try:
        with zipfile.ZipFile(wheel_path, "r") as archive:
            infos = tuple(archive.infolist())
            for info in infos:
                if not info.is_dir():
                    contents[info.filename] = archive.read(info)
    except (OSError, KeyError, RuntimeError, zipfile.BadZipFile, NotImplementedError):
        invalid_archive = True
    if invalid_archive:
        _raise("invalid_candidate_archive")

    names = tuple(info.filename for info in infos)
    if len(names) != len({name.casefold() for name in names}):
        _raise("forbidden_archive_member")
    package_members, share_members, expected_hashes = _expected_archive_members(source_root)
    dist_roots: set[str] = set()
    data_roots: set[str] = set()
    violation = False
    content_violation = False
    logical_hashes: list[tuple[str, str]] = []
    metadata_bytes = None

    for info in infos:
        name = info.filename
        pure = PurePosixPath(name)
        parts = pure.parts
        directory_name = name.rstrip("/")
        directory_parts = PurePosixPath(directory_name).parts
        mode = info.external_attr >> 16
        if (
            not name
            or "\\" in name
            or pure.is_absolute()
            or any(part in {"", ".", ".."} for part in parts)
            or stat.S_ISLNK(mode)
            or any(part.casefold() in _BANNED_COMPONENTS for part in parts)
            or any(part.casefold() in {name.casefold() for name in _BANNED_NAMES} for part in parts)
        ):
            violation = True
            continue

        if info.is_dir():
            if directory_name.startswith("traceveil/"):
                if not any(member.startswith(directory_name + "/") for member in package_members):
                    violation = True
            elif directory_name.startswith("share/traceveil/"):
                if not any(member.startswith(directory_name + "/") for member in share_members):
                    violation = True
            elif directory_parts and directory_parts[0].startswith("traceveil-") and directory_parts[0].endswith(".dist-info"):
                dist_roots.add(directory_parts[0])
                relative_dir = "/".join(directory_parts[1:])
                if relative_dir not in {"", "licenses"}:
                    violation = True
            elif directory_parts and directory_parts[0].startswith("traceveil-") and directory_parts[0].endswith(".data"):
                data_roots.add(directory_parts[0])
                relative_dir = "/".join(directory_parts[1:])
                allowed_data_dirs = {
                    "", "data", "data/share", "data/share/traceveil",
                    "data/share/traceveil/schemas", "data/share/traceveil/examples",
                }
                if relative_dir not in allowed_data_dirs:
                    violation = True
            else:
                violation = True
            continue

        if name.startswith("traceveil/"):
            if name not in package_members or _sha256(contents[name]) != expected_hashes.get(name):
                violation = True
        elif name.startswith("share/traceveil/"):
            if name not in share_members or _sha256(contents[name]) != expected_hashes.get(name):
                violation = True
        else:
            first = parts[0]
            if first.startswith("traceveil-") and first.endswith(".dist-info"):
                dist_roots.add(first)
                relative = "/".join(parts[1:])
                if relative not in _DIST_INFO_FILES and relative != "licenses/LICENSE":
                    violation = True
                if relative == "METADATA":
                    metadata_bytes = contents[name]
            elif first.startswith("traceveil-") and first.endswith(".data") and len(parts) >= 5:
                data_roots.add(first)
                if parts[1:4] != ("data", "share", "traceveil"):
                    violation = True
                relative = "/".join(parts[4:])
                share_name = f"share/traceveil/{relative}"
                if share_name not in share_members or _sha256(contents[name]) != expected_hashes.get(share_name):
                    violation = True
            else:
                violation = True

        raw = contents[name]
        if _workspace_or_home_path_present(raw, source_root):
            content_violation = True
        digest_path = name
        if digest_path.endswith(".dist-info/RECORD"):
            continue
        logical_hashes.append((name, _sha256(raw)))

    if len(dist_roots) != 1 or len(data_roots) > 1:
        violation = True
    if violation:
        _raise("forbidden_archive_member")
    if content_violation:
        _raise("user_path_in_candidate")
    if metadata_bytes is None:
        _raise("invalid_candidate_archive")

    metadata = None
    try:
        metadata = metadata_bytes.decode("utf-8", errors="strict")
    except UnicodeError:
        pass
    if metadata is None:
        _raise("invalid_candidate_archive")
    package_name = None
    version = None
    dependencies: list[str] = []
    for line in metadata.splitlines():
        if line.startswith("Name: "):
            package_name = line[6:].strip()
        elif line.startswith("Version: "):
            version = line[9:].strip()
        elif line.startswith("Requires-Dist: "):
            dependencies.append(line[15:].strip())
    if package_name != "traceveil" or not version:
        _raise("invalid_candidate_metadata")
    if dist_roots != {f"traceveil-{version}.dist-info"}:
        _raise("invalid_candidate_metadata")
    expected_data_root = f"traceveil-{version}.data"
    if share_members and data_roots != {expected_data_root}:
        _raise("candidate_member_missing")
    if data_roots and data_roots != {expected_data_root}:
        _raise("invalid_candidate_metadata")
    expected_data_archive_members = {
        f"{expected_data_root}/data/{member}" for member in share_members
    }
    if expected_data_archive_members - set(names):
        _raise("candidate_member_missing")

    allowed_set = set(package_members) | {
        name for name in names
        if name.startswith("traceveil-") and (
            name.endswith(".dist-info/METADATA")
            or name.endswith(".dist-info/WHEEL")
            or name.endswith(".dist-info/RECORD")
            or name.endswith(".dist-info/entry_points.txt")
            or name.endswith(".dist-info/top_level.txt")
            or name.endswith(".dist-info/licenses/LICENSE")
            or ".data/data/share/traceveil/" in name
        )
    }
    allowed_data_members = expected_data_archive_members
    allowed_set |= allowed_data_members
    missing = allowed_set - set(names)
    if missing:
        _raise("candidate_member_missing")
    if len(names) > _MAX_REPORTED_MEMBERS:
        _raise("candidate_member_limit_exceeded")

    return _ArchiveInspection(
        members=tuple(sorted(names)),
        package_name=package_name,
        version=version,
        runtime_dependencies=tuple(sorted(set(dependencies))),
        logical_hashes=tuple(sorted(logical_hashes)),
    )


def audit_wheel_archive(wheel_path: str | Path, *, source_root: str | Path) -> _ArchiveInspection:
    """Inspect archive members, local-path leakage, and the built-in input allowlist.

    This pure archive boundary is exposed for unit tests to inject forbidden
    members without publishing or installing an altered candidate.
    """
    root = _resolve_root(source_root)
    candidate = None
    try:
        candidate = Path(wheel_path).resolve(strict=True)
    except (OSError, RuntimeError, TypeError):
        pass
    if candidate is None or not candidate.is_file():
        _raise("candidate_archive_read_error")
    return _inspect_archive(candidate, root)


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


def _archive_metadata(
    contents: dict[str, bytes], *, require_traceveil: bool = True
) -> tuple[str, str, tuple[str, ...], str]:
    metadata_names = [name for name in contents if name.endswith(".dist-info/METADATA")]
    if len(metadata_names) != 1:
        _raise("invalid_candidate_metadata")
    raw = contents[metadata_names[0]]
    metadata = None
    try:
        raw.decode("utf-8", errors="strict")
        metadata = BytesParser().parsebytes(raw)
    except (UnicodeError, ValueError):
        pass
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


def _allowed_archive_files(version: str) -> set[str]:
    allowed = {"traceveil/" + name for name in _PACKAGE_PYTHON_FILES}
    allowed.update("traceveil/v2/data/" + name for name in _EXPECTED_SYNTHETIC_DATA)
    dist = f"traceveil-{version}.dist-info/"
    allowed.update(dist + name for name in _DIST_INFO_FILES)
    allowed.add(dist + "licenses/LICENSE")
    for directory, files in (("schemas", _EXPECTED_SCHEMA_FILES), ("examples", _EXPECTED_EXAMPLE_FILES)):
        allowed.update(f"traceveil-{version}.data/data/share/traceveil/{directory}/{name}" for name in files)
    return allowed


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


def _standalone_inspection(
    candidate: Path, *, verify_record: bool, require_traceveil: bool = True
) -> tuple[dict[str, object], dict[str, bytes]]:
    infos, contents = _read_candidate_archive(candidate)
    names = tuple(sorted(info.filename for info in infos))
    package, version, dependencies, dist = _archive_metadata(contents, require_traceveil=require_traceveil)
    allowed = _allowed_archive_files(version)
    allowed_dirs = {str(parent) + "/" for name in allowed for parent in PurePosixPath(name).parents if str(parent) != "."}
    forbidden = tuple(name for name in names if _forbidden_member_name(name) or (name not in allowed and name not in allowed_dirs))
    has_v2 = any(name.startswith("traceveil/v2/") and name in contents for name in names)
    expected_python = {"traceveil/" + name for name in _PACKAGE_PYTHON_FILES}
    missing_modules = sorted(expected_python - set(contents))
    expected_builtin_data = {"traceveil/v2/data/" + name for name in _EXPECTED_SYNTHETIC_DATA}
    expected_share_data = {
        f"traceveil-{version}.data/data/share/traceveil/schemas/{name}"
        for name in _EXPECTED_SCHEMA_FILES
    } | {
        f"traceveil-{version}.data/data/share/traceveil/examples/{name}"
        for name in _EXPECTED_EXAMPLE_FILES
    }
    missing_builtin_data = expected_builtin_data - set(contents)
    missing_share_data = expected_share_data - set(contents)
    missing_data = sorted(missing_builtin_data | missing_share_data)
    reasons: list[str] = []
    if forbidden:
        reasons.append("forbidden_archive_member")
    if package != "traceveil":
        reasons.append("candidate_package_mismatch")
    if len(names) != len({name.casefold() for name in names}):
        reasons.append("forbidden_archive_member")
    if not has_v2:
        reasons.append("legacy_package_missing_v2")
    elif missing_builtin_data or missing_share_data:
        reasons.append("candidate_data_missing")
    if has_v2 and missing_modules:
        reasons.append("candidate_member_missing")
    if any(_standalone_path_leak(raw) for raw in contents.values()):
        reasons.append("user_path_in_candidate")
    required_metadata = {dist + "/WHEEL", dist + "/RECORD", dist + "/entry_points.txt"}
    if required_metadata - set(contents):
        reasons.append("invalid_candidate_archive")
    wheel_metadata = contents.get(dist + "/WHEEL", b"")
    wheel_headers = None
    try:
        wheel_metadata.decode("utf-8", errors="strict")
        wheel_headers = BytesParser().parsebytes(wheel_metadata)
    except (UnicodeError, ValueError):
        pass
    if (
        wheel_headers is None
        or wheel_headers.get_all("Wheel-Version", []) != ["1.0"]
        or wheel_headers.get_all("Root-Is-Purelib", []) != ["true"]
        or not wheel_headers.get_all("Tag", [])
    ):
        if "invalid_candidate_archive" not in reasons:
            reasons.append("invalid_candidate_archive")
    if package == "traceveil":
        prefix = f"traceveil-{version}-"
        suffix = candidate.name[len(prefix):] if candidate.name.startswith(prefix) else ""
        components = suffix[:-4].split("-") if suffix.endswith(".whl") else []
        if len(components) == 4 and re.fullmatch(r"[0-9][A-Za-z0-9_.]*", components[0]):
            components = components[1:]
        valid_components = len(components) == 3 and all(
            all(re.fullmatch(r"[A-Za-z0-9_]+", part) for part in component.split("."))
            for component in components
        )
        declared_tags = wheel_headers.get_all("Tag", []) if wheel_headers is not None else []
        valid_declared_tags = bool(declared_tags) and len(declared_tags) == len(set(declared_tags)) and all(
            len(tag.split("-")) == 3
            and all(re.fullmatch(r"[A-Za-z0-9_]+", part) for part in tag.split("-"))
            for tag in declared_tags
        )
        filename_tags = {
            f"{python_tag}-{abi_tag}-{platform_tag}"
            for python_tag in (components[0].split(".") if valid_components else ())
            for abi_tag in (components[1].split(".") if valid_components else ())
            for platform_tag in (components[2].split(".") if valid_components else ())
        }
        if not valid_components or not valid_declared_tags or filename_tags != set(declared_tags):
            reasons.append("invalid_candidate_metadata")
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
    except (OSError, ValueError, TypeError, UnicodeError):
        pass
    if type(result) is not dict:
        _raise("invalid_candidate_manifest")
    return result


def _check_manifest(manifest: dict[str, object], candidate: Path, inventory: dict[str, object]) -> None:
    required = {
        "format", "version", "package", "development_stage", "candidate_filename", "candidate_sha256",
        "source_manifest_sha256", "source_files", "runtime_dependencies", "wheel_members", "wheel_member_hashes", "build_tools",
    }
    optional = {
        "logical_rebuild_differences", "installed_from_isolated_environment", "successful_smoke_steps",
    }
    if (
        not required <= set(manifest)
        or not set(manifest) <= required | optional
        or manifest.get("format") != _MANIFEST_FORMAT
        or type(manifest.get("version")) is not int or manifest["version"] != 1
        or manifest.get("development_stage") != "v2.1-dev"
    ):
        _raise("invalid_candidate_manifest")
    if manifest.get("candidate_sha256") != inventory["candidate_sha256"]:
        _raise("candidate_sha256_mismatch")
    for key in ("package", "runtime_dependencies", "wheel_members", "wheel_member_hashes"):
        if manifest[key] != inventory[key]:
            _raise("candidate_manifest_mismatch")
    if manifest["candidate_filename"] != candidate.name:
        _raise("candidate_manifest_mismatch")
    source_files = manifest["source_files"]
    source_names: list[str] = []
    lines: list[str] = []
    if type(source_files) is not list or not source_files:
        _raise("invalid_candidate_manifest")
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
        source_names.append(name)
        lines.append(f"{name}\0{entry['sha256']}\n")
    if source_names != sorted(set(source_names)) or _sha256("".join(lines).encode("utf-8")) != manifest["source_manifest_sha256"]:
        _raise("candidate_manifest_mismatch")
    member_hashes = {row["path"]: row["sha256"] for row in inventory["wheel_member_hashes"]}
    source_hashes = {row["path"]: row["sha256"] for row in source_files}
    expected_sources = {"pyproject.toml", "README.md", "LICENSE"}
    for member, digest in member_hashes.items():
        source_name = None
        if member.startswith("traceveil/"):
            source_name = "src/" + member
        for directory in ("schemas", "examples"):
            prefix = f"traceveil-{inventory['package']['version']}.data/data/share/traceveil/{directory}/"
            if member.startswith(prefix):
                source_name = directory + "/" + member.removeprefix(prefix)
        if source_name is not None:
            expected_sources.add(source_name)
            if source_hashes.get(source_name) != digest:
                _raise("candidate_manifest_mismatch")
    if set(source_names) != expected_sources:
        _raise("candidate_manifest_mismatch")
    license_member = f"traceveil-{inventory['package']['version']}.dist-info/licenses/LICENSE"
    if license_member in member_hashes and source_hashes["LICENSE"] != member_hashes[license_member]:
        _raise("candidate_manifest_mismatch")
    tools = manifest["build_tools"]
    if type(tools) is not dict or set(tools) != {"python", "setuptools", "builder", "platform"}:
        _raise("invalid_candidate_manifest")
    builder = tools.get("builder")
    platform_data = tools.get("platform")
    if (
        type(tools.get("python")) is not str or _SAFE_VERSION_RE.fullmatch(tools["python"]) is None
        or type(tools.get("setuptools")) is not str or _SAFE_VERSION_RE.fullmatch(tools["setuptools"]) is None
        or type(builder) is not dict or set(builder) != {"name", "version"}
        or builder.get("name") not in {"build", "pip"}
        or type(builder.get("version")) is not str or _SAFE_VERSION_RE.fullmatch(builder["version"]) is None
        or type(platform_data) is not dict or set(platform_data) != {"system", "release", "machine"}
        or any(type(platform_data.get(key)) is not str or not platform_data[key]
               or re.fullmatch(r"[A-Za-z0-9.!+_-]{1,96}", platform_data[key]) is None
               for key in ("system", "release", "machine"))
    ):
        _raise("invalid_candidate_manifest")
    if _standalone_path_leak(json.dumps(manifest, ensure_ascii=False).encode("utf-8")):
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


def _decode_json(result: subprocess.CompletedProcess[bytes] | None) -> object | None:
    if result is None or result.returncode not in {0, 2, 3}:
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


def _report_pass_report(result: subprocess.CompletedProcess[bytes] | None, *, mode: str, root: Path) -> bool:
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
    if not _report_pass_report(scan, mode="scan", root=root):
        _raise("candidate_scan_failed")


def _installed_candidate_smoke(candidate: Path, version: str) -> tuple[str, ...]:
    """Install only this wheel in a fresh venv and exercise all four commands."""
    with tempfile.TemporaryDirectory(prefix="traceveil-candidate-install-") as temporary:
        scratch = Path(temporary).resolve()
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
        env = _base_environment(isolated=True)
        install = _run(
            [str(python), "-m", "pip", "install", "--no-index", "--no-deps", "--no-cache-dir",
             "--disable-pip-version-check", str(candidate)],
            cwd=runtime, environment=env,
        )
        if install is None or install.returncode != 0:
            _raise("candidate_install_failed")
        _install_venv_gui_blocker(python, environment, runtime, env)
        probe = _run(
            [str(python), "-I", "-c",
             "import pathlib,sysconfig,json,traceveil,traceveil.v2; "
             "roots=[pathlib.Path(sysconfig.get_path(k)).resolve() for k in ('purelib','platlib')]; "
             "files=[pathlib.Path(m.__file__).resolve() for m in (traceveil,traceveil.v2)]; "
             "print(json.dumps({'installed':all(any(p.is_relative_to(r) for r in roots) for p in files),"
             "'v2_dir':str(files[1].parent)}))"],
            cwd=runtime, environment=env,
        )
        data = _decode_json(probe)
        if not isinstance(data, dict) or data.get("installed") is not True:
            _raise("candidate_import_failed")
        module_dir = Path(data.get("v2_dir", "")).resolve()
        if not module_dir.is_relative_to(environment.resolve()):
            _raise("candidate_import_failed")
        smoke: list[str] = ["headless-tkinter-blocked"]
        result = _run([str(python), "-m", "traceveil", "--version"], cwd=runtime, environment=env)
        if (
            result is None or result.returncode != 0 or not _private_process_output(result, scratch)
            or result.stdout.strip() != f"traceveil {version}".encode("utf-8")
        ):
            _raise("candidate_version_failed")
        smoke.append("--version")
        result = _run([str(python), "-m", "traceveil", "demo", "--json"], cwd=runtime, environment=env)
        demo = _decode_json(result)
        if result is None or result.returncode != 0 or not _private_process_output(result, scratch) or not isinstance(demo, dict) or demo.get("status") != "PASS":
            _raise("candidate_demo_failed")
        smoke.append("demo")
        _scan_installation(python, runtime, env, scratch)
        smoke.append("scan")
        gateway = module_dir / "data/case504/gateway.jsonl"
        app = module_dir / "data/case504/app.jsonl"
        prepared = runtime / "prepared-candidate.md"
        common = ["--source", str(gateway), "--source", str(app), "--kind", "request-jsonl"]
        result = _run(
            [str(python), "-m", "traceveil", "prepare", *common, "--format", "markdown", "--out", str(prepared)],
            cwd=runtime, environment=env,
        )
        if not _report_pass_report(result, mode="prepare", root=scratch) or not prepared.is_file():
            _raise("candidate_prepare_failed")
        if any(marker in prepared.read_bytes() for marker in _RAW_VALUE_SENTINELS):
            _raise("candidate_prepare_failed")
        smoke.append("prepare")
        result = _run(
            [str(python), "-m", "traceveil", "audit", *common, "--candidate", str(prepared)],
            cwd=runtime, environment=env,
        )
        if not _report_pass_report(result, mode="audit", root=scratch):
            _raise("candidate_audit_failed")
        smoke.append("audit")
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
        copies: list[Path] = []
        for label in ("a", "b"):
            build_root = scratch / ("source-" + label)
            build_root.mkdir()
            _copy_build_inputs(root, build_root)
            copies.append(_build_wheel(build_root, scratch / ("wheel-" + label), build_tools=tools))
        first = audit_wheel_archive(copies[0], source_root=root)
        second = audit_wheel_archive(copies[1], source_root=root)
        if first.logical_hashes != second.logical_hashes or first.runtime_dependencies != second.runtime_dependencies:
            _raise("logical_rebuild_mismatch")
        files_after, digest_after = _source_manifest(root, _source_input_paths(root))
        if source_files != files_after or source_digest != digest_after:
            _raise("package_source_changed")
        verified = verify_wheel_candidate(copies[0], install_smoke=install_smoke)
        if _artifact_state(root) != artifacts_before:
            _raise("source_tree_build_artifact_created")
        manifest = {
            "format": _MANIFEST_FORMAT,
            "version": 1,
            "package": {"name": first.package_name, "version": first.version},
            "development_stage": "v2.1-dev",
            "candidate_filename": copies[0].name,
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
        _check_manifest(manifest, copies[0], verified)
        wheel_target = output / copies[0].name
        manifest_target = output / "candidate_manifest.json"
        if wheel_target.exists() or manifest_target.exists():
            _raise("candidate_output_exists")
        written: list[Path] = []
        error = None
        try:
            output.mkdir(parents=True, exist_ok=True)
            with wheel_target.open("xb") as stream:
                written.append(wheel_target)
                stream.write(copies[0].read_bytes())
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
    source_paths = _source_input_paths(root)
    source_files, source_digest = _source_manifest(root, source_paths)
    smoke: list[str] = []
    candidate_digest = ""
    members: tuple[str, ...] = ()
    dependencies: tuple[str, ...] = ()
    logical_differences: tuple[str, ...] = ()
    installed_ok = False
    existing_output_preserved = False
    package_version = ""

    with tempfile.TemporaryDirectory(prefix="traceveil-package-audit-") as temporary:
        scratch = Path(temporary).resolve()
        if scratch == root or scratch.is_relative_to(root):
            _raise("package_temp_inside_source")
        build_a = scratch / "build-a"
        build_b = scratch / "build-b"
        build_a.mkdir()
        build_b.mkdir()
        _copy_build_inputs(root, build_a)
        _copy_build_inputs(root, build_b)

        wheel_a = _build_wheel(build_a, scratch / "wheel-a", build_tools=tools)
        wheel_b = _build_wheel(build_b, scratch / "wheel-b", build_tools=tools)
        inspected_a = audit_wheel_archive(wheel_a, source_root=root)
        inspected_b = audit_wheel_archive(wheel_b, source_root=root)
        if inspected_a.runtime_dependencies != inspected_b.runtime_dependencies:
            _raise("logical_rebuild_mismatch")
        if inspected_a.logical_hashes != inspected_b.logical_hashes:
            a_map = dict(inspected_a.logical_hashes)
            b_map = dict(inspected_b.logical_hashes)
            logical_differences = tuple(sorted(
                name for name in set(a_map) | set(b_map) if a_map.get(name) != b_map.get(name)
            ))
            _raise("logical_rebuild_mismatch")
        members = inspected_a.members
        dependencies = inspected_a.runtime_dependencies
        if inspected_a.package_name != "traceveil" or inspected_a.version != inspected_b.version:
            _raise("logical_rebuild_mismatch")
        package_version = inspected_a.version
        wheel_bytes = None
        try:
            wheel_bytes = wheel_a.read_bytes()
        except OSError:
            pass
        if wheel_bytes is None:
            _raise("candidate_archive_read_error")
        candidate_digest = _sha256(wheel_bytes)

        environment = scratch / "venv"
        environment_failed = False
        try:
            venv.EnvBuilder(with_pip=True, clear=True).create(environment)
        except (OSError, subprocess.SubprocessError):
            environment_failed = True
        if environment_failed:
            _raise("candidate_environment_failed")
        python = _venv_python(environment)
        if not python.is_file():
            _raise("candidate_environment_failed")

        runtime = scratch / "runtime"
        runtime.mkdir()
        environment_vars = _base_environment(isolated=True)
        install = _run(
            [
                str(python), "-m", "pip", "install", "--no-index", "--no-deps",
                "--no-cache-dir", "--disable-pip-version-check", str(wheel_a),
            ],
            cwd=runtime,
            environment=environment_vars,
        )
        if install is None or install.returncode != 0:
            _raise("candidate_install_failed")

        _install_venv_gui_blocker(python, environment, runtime, environment_vars)

        probe_code = (
            "import pathlib, traceveil, traceveil.v2; "
            "print(pathlib.Path(traceveil.__file__).resolve()); "
            "print(pathlib.Path(traceveil.v2.__file__).resolve())"
        )
        probe = _run([str(python), "-c", probe_code], cwd=runtime, environment=environment_vars)
        if (
            probe is None or probe.returncode != 0
            or str(root).encode("utf-8") in probe.stdout + probe.stderr
        ):
            _raise("candidate_import_failed")
        locations = probe.stdout.decode("utf-8", errors="replace").splitlines()
        env_root = environment.resolve()
        try:
            imported_ok = len(locations) == 2 and all(
                Path(item).resolve().is_relative_to(env_root) and not Path(item).resolve().is_relative_to(root)
                for item in locations
            )
        except (OSError, RuntimeError, ValueError):
            imported_ok = False
        if not imported_ok:
            _raise("candidate_import_failed")
        installed_ok = True

        version = _run([str(python), "-m", "traceveil", "--version"], cwd=runtime, environment=environment_vars)
        if (
            version is None or version.returncode != 0 or not _private_process_output(version, root)
            or version.stdout.decode("utf-8", errors="replace").strip() != f"traceveil {package_version}"
        ):
            _raise("candidate_version_failed")
        smoke.append("--version")

        demo = _run([str(python), "-m", "traceveil", "demo", "--json"], cwd=runtime, environment=environment_vars)
        demo_data = _decode_json(demo)
        if (
            demo is None or demo.returncode != 0 or not _private_process_output(demo, root)
            or not isinstance(demo_data, dict) or demo_data.get("status") != "PASS"
        ):
            _raise("candidate_demo_failed")
        smoke.append("demo")

        _scan_installation(python, runtime, environment_vars, root)

        module_dir = Path(locations[1]).resolve().parent
        gateway = module_dir / "data" / "case504" / "gateway.jsonl"
        app = module_dir / "data" / "case504" / "app.jsonl"
        prepared = runtime / "prepared-candidate.md"
        prepare_args = [
            str(python), "-m", "traceveil", "prepare",
            "--source", str(gateway), "--source", str(app),
            "--kind", "request-jsonl", "--format", "markdown",
        ]
        prepare = _run([*prepare_args, "--out", str(prepared)], cwd=runtime, environment=environment_vars)
        if not _report_pass_report(prepare, mode="prepare", root=root) or not prepared.is_file():
            _raise("candidate_prepare_failed")
        prepared_bytes = None
        try:
            prepared_bytes = prepared.read_bytes()
        except OSError:
            pass
        if prepared_bytes is None or any(marker in prepared_bytes for marker in _RAW_VALUE_SENTINELS):
            _raise("candidate_prepare_failed")
        smoke.append("prepare")

        audit = _run(
            [
                str(python), "-m", "traceveil", "audit",
                "--source", str(gateway), "--source", str(app),
                "--kind", "request-jsonl", "--candidate", str(prepared),
            ],
            cwd=runtime,
            environment=environment_vars,
        )
        if not _report_pass_report(audit, mode="audit", root=root):
            _raise("candidate_audit_failed")
        smoke.append("audit")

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
            environment=environment_vars,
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
            environment=environment_vars,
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
        overwrite = _run([*prepare_args, "--out", str(preserved_target)], cwd=runtime, environment=environment_vars)
        overwrite_data = _decode_json(overwrite)
        unchanged_bytes = None
        try:
            unchanged_bytes = preserved_target.read_bytes()
        except OSError:
            pass
        existing_output_preserved = unchanged_bytes == original_existing_bytes
        if (
            overwrite is None or overwrite.returncode != 2 or not _private_process_output(overwrite, root)
            or not isinstance(overwrite_data, dict)
            or overwrite_data.get("error", {}).get("code") != "output_exists"
            or not existing_output_preserved
        ):
            _raise("candidate_no_overwrite_smoke_failed")
        smoke.append("existing-output-preserved")

    source_artifacts_after = _artifact_state(root)
    source_unchanged = source_artifacts_before == source_artifacts_after
    if not source_unchanged:
        _raise("source_tree_build_artifact_created")

    return PackageAuditReport(
        status="pass",
        package_name="traceveil",
        version=package_version,
        candidate_sha256=candidate_digest,
        source_manifest_sha256=source_digest,
        source_files=source_files,
        runtime_dependencies=dependencies,
        wheel_members=members,
        rebuild_logical_differences=logical_differences,
        installed_from_isolated_environment=installed_ok,
        source_tree_build_artifacts_unchanged=source_unchanged,
        existing_output_preserved=existing_output_preserved,
        successful_smoke_steps=tuple(smoke),
        build_tools=tools,
        additional_successful_smoke_steps=("scan", "headless-tkinter-blocked"),
    )


def main(argv: list[str] | None = None) -> int:
    arguments = list(sys.argv[1:] if argv is None else argv)
    if len(arguments) > 1:
        sys.stderr.write('{"error":{"code":"invalid_arguments"}}\n')
        return 2
    root = arguments[0] if arguments else Path(__file__).resolve().parents[3]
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
