"""Build, inspect, rebuild, install, and smoke-test an offline wheel candidate.

The audit copies only project build inputs to temporary directories outside the
workspace. Public results contain relative member names, fixed status values,
and hashes; subprocess logs and absolute paths remain private.
"""

from __future__ import annotations

from dataclasses import dataclass
import hashlib
import importlib.util
import json
import os
from pathlib import Path, PurePosixPath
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
    ".git", ".concord", "__pycache__", ".pytest_cache", ".mypy_cache", ".tox",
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
_RAW_VALUE_SENTINELS = (
    b"DEMO_ONLY_NOT_A_CREDENTIAL",
    b"demo_user",
    b"r-17",
    b"r-28",
    b"PRIVATE_PACKAGE_AUDIT_MISSING_SOURCE",
)
_WINDOWS_USER_PATH = re.compile(rb"(?i)\b[A-Z]:\\Users\\[^\\/\s]+")
_UNIX_USER_PATH = re.compile(rb"/(?:Users|home)/(?!demo_user(?:/|\\))[^/\s]+")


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


def _build_wheel(build_root: Path, wheelhouse: Path) -> Path:
    wheelhouse.mkdir()
    environment = _base_environment(isolated=False)
    result = None
    if importlib.util.find_spec("build") is not None:
        result = _run(
            [
                sys.executable, "-m", "build", "--wheel", "--no-isolation",
                "--outdir", str(wheelhouse), str(build_root),
            ],
            cwd=build_root,
            environment=environment,
        )
    if result is None or result.returncode != 0:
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
    return bool(_WINDOWS_USER_PATH.search(raw) or _UNIX_USER_PATH.search(raw))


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
    if len(names) != len(set(names)):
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
        directory.mkdir()
        (directory / "sitecustomize.py").write_text(blocker, encoding="utf-8", newline="\n")
    except OSError:
        write_failed = True
    if write_failed:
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


def run_package_audit(project_root: str | Path) -> PackageAuditReport:
    """Produce a local install candidate, verify its contents, and run smoke tests.

    All builds and installs are temporary and offline. The source tree is never
    a build destination and the function does not sign, upload, or publish.
    """
    root = _resolve_root(project_root)
    source_artifacts_before = _artifact_state(root)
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

        wheel_a = _build_wheel(build_a, scratch / "wheel-a")
        wheel_b = _build_wheel(build_b, scratch / "wheel-b")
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
        gui_blocker = scratch / "no-gui-imports"
        _install_gui_blocker(gui_blocker)
        environment_vars = _base_environment(isolated=True)
        environment_vars["PYTHONPATH"] = str(gui_blocker)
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
