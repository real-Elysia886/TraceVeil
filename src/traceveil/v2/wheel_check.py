"""Offline wheel build and isolated-install verification (V2-04-07).

The check builds from a clean temporary copy, installs only the resulting wheel
into a fresh venv with package indexes disabled, and exercises the installed
CLI from a directory outside the source tree. Public results contain fixed
codes and relative package-data names only.
"""

from __future__ import annotations

from dataclasses import dataclass
import importlib.util
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import venv
import zipfile


_REPORT_FORMAT = "traceveil-wheel-check-v1"
_RAW_SENTINELS = (
    b"DEMO_ONLY_NOT_A_CREDENTIAL",
    b"demo_user",
    b"/home/demo_user/shop/client.py",
    b"r-17",
)
_TIMEOUT_SECONDS = 120


class WheelCheckError(RuntimeError):
    """Fixed-code failure that never carries subprocess output or a path."""

    def __init__(self, code: str) -> None:
        self.code = code
        super().__init__(code)


@dataclass(frozen=True, slots=True)
class WheelCheckReport:
    """Safe summary of a clean wheel build and installed CLI smoke test."""

    status: str
    build_backend: str
    wheel_files: tuple[str, ...]
    package_data_files: tuple[str, ...]
    runtime_dependencies: tuple[str, ...]
    successful_commands: tuple[str, ...]
    imported_from_isolated_venv: bool
    cli_runs_without_gui_imports: bool
    source_build_artifacts_unchanged: bool

    def to_public_dict(self) -> dict[str, object]:
        return {
            "format": _REPORT_FORMAT,
            "status": self.status,
            "build_backend": self.build_backend,
            "wheel_files": list(self.wheel_files),
            "package_data_files": list(self.package_data_files),
            "runtime_dependencies": list(self.runtime_dependencies),
            "successful_commands": list(self.successful_commands),
            "imported_from_isolated_venv": self.imported_from_isolated_venv,
            "cli_runs_without_gui_imports": self.cli_runs_without_gui_imports,
            "source_build_artifacts_unchanged": self.source_build_artifacts_unchanged,
        }


def _run(
    command: list[str],
    *,
    cwd: Path,
    env: dict[str, str],
) -> subprocess.CompletedProcess[bytes] | None:
    try:
        return subprocess.run(
            command,
            cwd=cwd,
            env=env,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            timeout=_TIMEOUT_SECONDS,
            check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return None


def _build_artifacts(root: Path) -> tuple[str, ...]:
    matches = [root / "build", root / "dist"]
    matches.extend(root.glob("*.egg-info"))
    matches.extend(root.glob("src/**/*.egg-info"))
    return tuple(
        sorted(path.relative_to(root).as_posix() for path in matches if path.exists())
    )


def _clean_environment(*, isolated: bool) -> dict[str, str]:
    env = dict(os.environ)
    env.pop("PYTHONPATH", None)
    env.pop("PYTHONHOME", None)
    env.pop("VIRTUAL_ENV", None)
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    env["PYTHONIOENCODING"] = "utf-8"
    if isolated:
        env["PYTHONNOUSERSITE"] = "1"
    return env


def _copy_clean_project(source_root: Path, project_copy: Path) -> None:
    required_files = ("pyproject.toml", "README.md", "LICENSE")
    missing = [name for name in required_files if not (source_root / name).is_file()]
    if missing or not (source_root / "src" / "traceveil").is_dir():
        raise WheelCheckError("wheel_source_invalid")
    try:
        for name in required_files:
            shutil.copy2(source_root / name, project_copy / name)
        shutil.copytree(
            source_root / "src",
            project_copy / "src",
            ignore=shutil.ignore_patterns("__pycache__", "*.pyc"),
        )
        for directory, pattern in (("schemas", "*.json"), ("examples", "*.jsonl")):
            source_dir = source_root / directory
            if source_dir.is_dir():
                target_dir = project_copy / directory
                target_dir.mkdir(parents=True, exist_ok=True)
                for path in source_dir.glob(pattern):
                    if path.is_file():
                        shutil.copy2(path, target_dir / path.name)
    except (OSError, shutil.Error):
        raise WheelCheckError("wheel_copy_failed") from None


def _run_build(project_copy: Path, wheelhouse: Path) -> str:
    env = _clean_environment(isolated=False)
    build_available = importlib.util.find_spec("build") is not None
    result = None
    backend = ""
    wheel_files: tuple[str, ...] = ()
    if build_available:
        result = _run(
            [
                sys.executable,
                "-m",
                "build",
                "--wheel",
                "--no-isolation",
                "--outdir",
                str(wheelhouse),
                str(project_copy),
            ],
            cwd=project_copy,
            env=env,
        )
        if result is not None and result.returncode == 0:
            backend = "build-no-isolation"

    if not backend:
        result = _run(
            [
                sys.executable,
                "-m",
                "pip",
                "wheel",
                "--no-index",
                "--no-deps",
                "--no-build-isolation",
                "--wheel-dir",
                str(wheelhouse),
                str(project_copy),
            ],
            cwd=project_copy,
            env=env,
        )
        if result is not None and result.returncode == 0:
            backend = "pip-wheel-no-index-no-isolation"

    if not backend:
        raise WheelCheckError("wheel_build_failed")
    return backend


def _venv_python(environment: Path) -> Path:
    if os.name == "nt":
        return environment / "Scripts" / "python.exe"
    return environment / "bin" / "python"


def _is_relative_to(path: Path, parent: Path) -> bool:
    try:
        path.relative_to(parent)
        return True
    except ValueError:
        return False


def _decode_json_output(result: subprocess.CompletedProcess[bytes] | None) -> object | None:
    if result is None or result.returncode != 0:
        return None
    try:
        return json.loads(result.stdout.decode("utf-8", errors="strict"))
    except (UnicodeError, ValueError):
        return None


def _outputs_are_private(
    result: subprocess.CompletedProcess[bytes] | None,
    *,
    source_root: Path,
) -> bool:
    if result is None or result.returncode != 0:
        return False
    output = result.stdout + result.stderr
    if str(source_root).encode("utf-8") in output:
        return False
    return not any(marker in output for marker in _RAW_SENTINELS)


def _install_gui_import_blocker(directory: Path) -> None:
    """Make any accidental tkinter import fail in the isolated runtime checks."""
    directory.mkdir()
    blocker = (
        "import importlib.abc, sys\n"
        "class _BlockTk(importlib.abc.MetaPathFinder):\n"
        "    def find_spec(self, fullname, path=None, target=None):\n"
        "        if fullname == 'tkinter' or fullname.startswith('tkinter.'):\n"
        "            raise ModuleNotFoundError('optional GUI module is unavailable')\n"
        "sys.meta_path.insert(0, _BlockTk())\n"
    )
    try:
        (directory / "sitecustomize.py").write_text(blocker, encoding="utf-8", newline="\n")
    except OSError:
        raise WheelCheckError("wheel_venv_failed") from None


def run_wheel_check(project_root: str | Path) -> WheelCheckReport:
    """Build and verify an offline wheel without writing build products to source.

    Raises ``WheelCheckError`` with a fixed code if any build, resource,
    installation, or isolated CLI check fails. Build/install logs and paths are
    captured internally and never included in the error or public report.
    """
    try:
        source_root = Path(project_root).resolve(strict=True)
    except (OSError, RuntimeError, TypeError):
        raise WheelCheckError("wheel_source_invalid") from None
    if not source_root.is_dir():
        raise WheelCheckError("wheel_source_invalid")

    before_artifacts = _build_artifacts(source_root)
    successful_commands: list[str] = []
    backend = ""
    resource_files: tuple[str, ...] = ()
    runtime_dependencies: tuple[str, ...] = ()
    imported_from_venv = False

    with tempfile.TemporaryDirectory(prefix="traceveil-wheel-check-") as temporary:
        scratch = Path(temporary).resolve()
        if _is_relative_to(scratch, source_root):
            raise WheelCheckError("wheel_temp_inside_source")

        project_copy = scratch / "clean-copy"
        project_copy.mkdir()
        _copy_clean_project(source_root, project_copy)
        data_root = project_copy / "src" / "traceveil" / "v2" / "data"
        expected_data = tuple(
            sorted(path.relative_to(data_root).as_posix() for path in data_root.rglob("*") if path.is_file())
        )
        if not expected_data:
            raise WheelCheckError("wheel_package_data_missing")

        wheelhouse = scratch / "wheelhouse"
        wheelhouse.mkdir()
        backend = _run_build(project_copy, wheelhouse)
        wheels = tuple(sorted(wheelhouse.glob("*.whl")))
        if len(wheels) != 1:
            raise WheelCheckError("wheel_output_invalid")
        wheel_path = wheels[0]

        entries: set[str] = set()
        metadata_text = None
        try:
            with zipfile.ZipFile(wheel_path) as wheel_file:
                entries = set(wheel_file.namelist())
                wheel_files = tuple(sorted(name for name in entries if not name.endswith("/")))
                metadata_name = next(
                    name for name in entries
                    if name.startswith("traceveil-") and name.endswith(".dist-info/METADATA")
                )
                metadata_text = wheel_file.read(metadata_name).decode("utf-8", errors="strict")
        except (OSError, KeyError, StopIteration, UnicodeError, zipfile.BadZipFile):
            raise WheelCheckError("wheel_output_invalid") from None
        if metadata_text is None:
            raise WheelCheckError("wheel_output_invalid")

        resource_prefix = "traceveil/v2/data/"
        resource_files = tuple(sorted(
            name[len(resource_prefix):]
            for name in entries
            if name.startswith(resource_prefix) and not name.endswith("/")
        ))
        missing_resources = set(expected_data) - set(resource_files)
        if missing_resources:
            raise WheelCheckError("wheel_package_data_missing")
        runtime_dependencies = tuple(sorted(
            line.removeprefix("Requires-Dist: ")
            for line in metadata_text.splitlines()
            if line.startswith("Requires-Dist: ")
        ))

        environment = scratch / "venv"
        try:
            venv.EnvBuilder(with_pip=True, clear=True).create(environment)
        except (OSError, subprocess.SubprocessError):
            raise WheelCheckError("wheel_venv_failed") from None
        venv_python = _venv_python(environment)
        if not venv_python.is_file():
            raise WheelCheckError("wheel_venv_failed")

        runtime = scratch / "runtime"
        runtime.mkdir()
        gui_blocker_dir = scratch / "no-gui-imports"
        _install_gui_import_blocker(gui_blocker_dir)
        env = _clean_environment(isolated=True)
        env["PYTHONPATH"] = str(gui_blocker_dir)
        install = _run(
            [
                str(venv_python),
                "-m",
                "pip",
                "install",
                "--no-index",
                "--no-deps",
                "--no-cache-dir",
                "--disable-pip-version-check",
                str(wheel_path),
            ],
            cwd=runtime,
            env=env,
        )
        if install is None or install.returncode != 0:
            raise WheelCheckError("wheel_install_failed")

        resource_probe = (
            "import importlib.resources as r, json, pathlib, sys, traceveil.v2; "
            "root=r.files('traceveil.v2').joinpath('data'); "
            "names=json.loads(sys.argv[1]); "
            "print(json.dumps({'module':str(pathlib.Path(traceveil.v2.__file__).resolve()),"
            "'resources':{name:root.joinpath(*name.split('/')).is_file() for name in names}}))"
        )
        probe = _decode_json_output(
            _run(
                [str(venv_python), "-c", resource_probe, json.dumps(expected_data)],
                cwd=runtime,
                env=env,
            )
        )
        if not isinstance(probe, dict) or type(probe.get("module")) is not str:
            raise WheelCheckError("wheel_installed_import_failed")
        module_path = Path(probe["module"]).resolve()
        imported_from_venv = _is_relative_to(module_path, environment.resolve()) and not _is_relative_to(
            module_path, source_root,
        )
        resource_results = probe.get("resources")
        if not imported_from_venv or not isinstance(resource_results, dict) or any(
            resource_results.get(name) is not True for name in expected_data
        ):
            raise WheelCheckError("wheel_installed_import_failed")

        version = _run(
            [str(venv_python), "-m", "traceveil", "--version"], cwd=runtime, env=env,
        )
        if not _outputs_are_private(version, source_root=source_root) or version.stdout.decode(
            "utf-8", errors="replace",
        ).strip() != "traceveil 0.1.0":
            raise WheelCheckError("wheel_version_failed")
        successful_commands.append("--version")

        demo = _run(
            [str(venv_python), "-m", "traceveil", "demo"], cwd=runtime, env=env,
        )
        if not _outputs_are_private(demo, source_root=source_root):
            raise WheelCheckError("wheel_demo_failed")
        successful_commands.append("demo")

        gateway = str(module_path.parent / "data" / "case504" / "gateway.jsonl")
        app = str(module_path.parent / "data" / "case504" / "app.jsonl")
        candidate = runtime / "prepared-candidate.md"
        prepare = _run(
            [
                str(venv_python), "-m", "traceveil", "prepare",
                "--source", gateway,
                "--source", app,
                "--kind", "request-jsonl",
                "--format", "markdown",
                "--out", str(candidate),
            ],
            cwd=runtime,
            env=env,
        )
        prepare_report = _decode_json_output(prepare)
        if (
            not _outputs_are_private(prepare, source_root=source_root)
            or not isinstance(prepare_report, dict)
            or prepare_report.get("format") != "traceveil-v2-report-v1"
            or prepare_report.get("mode") != "prepare"
            or prepare_report.get("exit_code") != 0
            or not candidate.is_file()
        ):
            raise WheelCheckError("wheel_prepare_failed")
        candidate_bytes = candidate.read_bytes()
        if not candidate_bytes or any(marker in candidate_bytes for marker in _RAW_SENTINELS):
            raise WheelCheckError("wheel_prepare_failed")
        successful_commands.append("prepare")

        audit = _run(
            [
                str(venv_python), "-m", "traceveil", "audit",
                "--source", gateway,
                "--source", app,
                "--kind", "request-jsonl",
                "--candidate", str(candidate),
            ],
            cwd=runtime,
            env=env,
        )
        audit_report = _decode_json_output(audit)
        if (
            not _outputs_are_private(audit, source_root=source_root)
            or not isinstance(audit_report, dict)
            or audit_report.get("format") != "traceveil-v2-report-v1"
            or audit_report.get("mode") != "audit"
            or audit_report.get("exit_code") != 0
        ):
            raise WheelCheckError("wheel_audit_failed")
        successful_commands.append("audit")

    after_artifacts = _build_artifacts(source_root)
    source_unchanged = before_artifacts == after_artifacts
    if not source_unchanged:
        raise WheelCheckError("wheel_source_artifacts_changed")

    return WheelCheckReport(
        status="pass",
        build_backend=backend,
        wheel_files=wheel_files,
        package_data_files=resource_files,
        runtime_dependencies=runtime_dependencies,
        successful_commands=tuple(successful_commands),
        imported_from_isolated_venv=imported_from_venv,
        cli_runs_without_gui_imports=True,
        source_build_artifacts_unchanged=source_unchanged,
    )
