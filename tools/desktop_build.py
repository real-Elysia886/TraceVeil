"""Build the Windows launcher outside the checkout and verify it in an empty directory."""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass
import hashlib
import importlib.metadata
import importlib.util
import json
from pathlib import Path
import platform
import subprocess
import sys
import tempfile
import time
import tomllib
from typing import Any

from traceveil.v2.desktop_bundle import DESKTOP_ARTIFACT_NAME, EVIDENCE_REAL_WINDOWS_TK
from tools.package_audit import build_clean_wheel, build_environment, copy_build_inputs


@dataclass(frozen=True, slots=True)
class DesktopArtifactBuildResult:
    """Metadata for a built Windows desktop artifact."""

    artifact_kind: str  # "pyinstaller_onedir_exe" | "isolated_wheel_venv_launcher"
    executable_path: Path
    artifact_dir: Path
    file_count: int
    executable_sha256: str
    build_seconds: float
    build_dependency: str

    def to_public_dict(self) -> dict[str, Any]:
        return {
            "artifact_kind": self.artifact_kind,
            "executable_name": self.executable_path.name,
            "file_count": self.file_count,
            "executable_sha256": self.executable_sha256,
            "build_seconds": round(self.build_seconds, 3),
            "build_dependency": self.build_dependency,
        }


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def _pyproject_runtime_deps_empty(pyproject_path: Path) -> bool:
    if not pyproject_path.is_file():
        return False
    project = tomllib.loads(pyproject_path.read_text(encoding="utf-8"))["project"]
    return project.get("dependencies") == []


def check_build_script_config(repo_root: Path | str) -> dict[str, Any]:
    """Tier 1: Verify separate build script, runtime dep boundary, and host capabilities."""
    root = Path(repo_root)
    build_script = root / "scripts/build_windows_desktop.py"
    pyproject = root / "pyproject.toml"
    is_windows = sys.platform == "win32"
    tk_avail = importlib.util.find_spec("tkinter") is not None
    try:
        pyinstaller_ver = importlib.metadata.version("PyInstaller")
    except importlib.metadata.PackageNotFoundError:
        pyinstaller_ver = None

    deps_empty = _pyproject_runtime_deps_empty(pyproject)
    recommended = (
        "pyinstaller"
        if (is_windows and pyinstaller_ver is not None)
        else ("venv_launcher" if is_windows else "unsupported_non_windows")
    )
    can_build = bool(is_windows and build_script.is_file() and deps_empty and tk_avail)
    return {
        "layer": "build_script_check",
        "ok": bool(build_script.is_file() and deps_empty),
        "platform": platform.platform(),
        "python_version": platform.python_version(),
        "is_windows": is_windows,
        "build_script_exists": build_script.is_file(),
        "pyproject_runtime_deps_empty": deps_empty,
        "tkinter_available": tk_avail,
        "pyinstaller_available": pyinstaller_ver is not None,
        "pyinstaller_version": pyinstaller_ver,
        "recommended_mode": recommended,
        "can_build_real_windows_artifact": can_build,
    }


def desktop_output_error(repo_root: Path, output_dir: Path) -> str | None:
    """Reject existing products before a venv or PyInstaller can reuse them."""
    out = output_dir.resolve()
    if out.is_relative_to(repo_root.resolve()):
        return "out_dir_must_be_outside_repo_root"
    if out.exists() and (not out.is_dir() or any(out.iterdir())):
        return "desktop_output_not_empty"
    return None


def build_windows_desktop_artifact(
    repo_root: Path | str,
    output_dir: Path | str,
    *,
    mode: str = "auto",
) -> DesktopArtifactBuildResult:
    """Tier 2: Build reproducible Windows desktop artifact strictly outside ``repo_root``."""
    root = Path(repo_root).resolve()
    out = Path(output_dir).resolve()
    error = desktop_output_error(root, out)
    if error:
        raise ValueError(error)
    if sys.platform != "win32":
        raise RuntimeError("Windows desktop artifact build requires a Windows host.")

    cfg = check_build_script_config(root)
    chosen = cfg["recommended_mode"] if mode == "auto" else mode
    if chosen not in ("pyinstaller", "venv_launcher"):
        raise ValueError(f"Unsupported desktop build mode: {chosen!r}")

    out.mkdir(parents=True, exist_ok=True)
    started = time.perf_counter()
    if chosen == "pyinstaller":
        if not cfg["pyinstaller_available"]:
            raise RuntimeError("PyInstaller is not installed in this Python environment.")
        with tempfile.TemporaryDirectory(prefix="traceveil-win-build-") as stage_raw:
            stage = Path(stage_raw)
            copy_build_inputs(root, stage / "project")
            src_stage = stage / "project/src"
            entry_script = stage / "_desktop_entry.py"
            entry_script.write_text(
                "import sys\n"
                "from traceveil.v2.desktop_bundle import run_desktop_entrypoint\n"
                "if __name__ == '__main__':\n"
                "    raise SystemExit(run_desktop_entrypoint(sys.argv[1:]))\n",
                encoding="utf-8",
            )
            dist_dir = out / "dist"
            work_dir = stage / "work"
            spec_dir = stage / "spec"
            data_src = src_stage / "traceveil/v2/data"
            cmd = [
                sys.executable,
                "-m",
                "PyInstaller",
                "--clean",
                "--onedir",
                "--windowed",
                "--name",
                DESKTOP_ARTIFACT_NAME,
                "--distpath",
                str(dist_dir),
                "--workpath",
                str(work_dir),
                "--specpath",
                str(spec_dir),
                "--paths",
                str(src_stage),
                "--add-data",
                f"{data_src};traceveil/v2/data",
                "--hidden-import",
                "traceveil.v2.desktop_app",
                "--hidden-import",
                "traceveil.v2.desktop_proto",
                str(entry_script),
            ]
            proc = subprocess.run(
                cmd,
                cwd=stage,
                env=build_environment(isolated=False),
                stdin=subprocess.DEVNULL,
                capture_output=True,
                timeout=180,
            )
            if proc.returncode != 0:
                raise RuntimeError("desktop_pyinstaller_failed")
            artifact_dir = dist_dir / DESKTOP_ARTIFACT_NAME
            exe_path = artifact_dir / f"{DESKTOP_ARTIFACT_NAME}.exe"
            if not exe_path.is_file():
                raise RuntimeError("Expected PyInstaller executable was not produced.")
            file_count = sum(1 for p in artifact_dir.rglob("*") if p.is_file())
            return DesktopArtifactBuildResult(
                artifact_kind="pyinstaller_onedir_exe",
                executable_path=exe_path,
                artifact_dir=artifact_dir,
                file_count=file_count,
                executable_sha256=_sha256_file(exe_path),
                build_seconds=time.perf_counter() - started,
                build_dependency=f"PyInstaller=={cfg['pyinstaller_version']}",
            )

    # Fallback mode: clean isolated wheel install + standalone Windows .cmd launcher.
    with tempfile.TemporaryDirectory(prefix="traceveil-win-wheel-") as stage_raw:
        stage = Path(stage_raw)
        wheel_path = build_clean_wheel(root, stage)
        env = build_environment(isolated=True)
        venv_dir = out / "venv_desktop"
        venv_dir.mkdir()
        subprocess.run(
            [sys.executable, "-I", "-m", "venv", str(venv_dir)],
            cwd=stage,
            env=env,
            check=True,
            capture_output=True,
            timeout=120,
        )
        venv_python = venv_dir / "Scripts/python.exe"
        subprocess.run(
            [
                str(venv_python),
                "-I",
                "-m",
                "pip",
                "--isolated",
                "install",
                "--no-deps",
                "--no-index",
                str(wheel_path),
            ],
            cwd=stage,
            env=env,
            check=True,
            capture_output=True,
            timeout=120,
        )
        launcher = out / f"{DESKTOP_ARTIFACT_NAME}.cmd"
        with launcher.open("x", encoding="ascii", newline="") as stream:
            stream.write(
                "@echo off\r\n"
                '"%~dp0venv_desktop\\Scripts\\python.exe" -I -B -m traceveil.v2.desktop_bundle %*\r\n'
            )
        file_count = sum(1 for p in venv_dir.rglob("*") if p.is_file()) + 1
        return DesktopArtifactBuildResult(
            artifact_kind="isolated_wheel_venv_launcher",
            executable_path=launcher,
            artifact_dir=out,
            file_count=file_count,
            executable_sha256=_sha256_file(launcher),
            build_seconds=time.perf_counter() - started,
            build_dependency="wheel+venv",
        )


def run_real_window_smoke(
    artifact_executable: Path | str,
    *,
    work_dir: Path | str,
    forbidden_dev_paths: Sequence[str] = (),
    report_path: Path | str | None = None,
    withdraw: bool = False,
    timeout_seconds: int = 60,
) -> dict[str, Any]:
    """Tier 3: Launch real built Windows artifact from an empty dir and inspect window & writes."""
    exe = Path(artifact_executable).resolve()
    cwd = Path(work_dir).resolve()
    if not exe.is_file():
        raise FileNotFoundError(f"Desktop artifact executable not found: {exe}")
    if not cwd.is_dir():
        raise FileNotFoundError(f"Empty working directory does not exist: {cwd}")

    before_cwd_entries = sorted(p.name for p in cwd.iterdir())
    if before_cwd_entries:
        raise ValueError("work_dir for real-window smoke must start empty.")

    with tempfile.TemporaryDirectory(prefix="traceveil-desktop-probe-") as probe_raw:
        probe = Path(probe_raw)
        temp_probe_dir = probe / "tmp_probe"
        temp_probe_dir.mkdir(parents=True, exist_ok=True)
        out_report = Path(report_path).absolute() if report_path is not None else (probe / "smoke_report.json")
        if out_report.exists() or out_report.is_symlink():
            raise ValueError("desktop_report_exists")

        env = build_environment(isolated=True)
        env["TEMP"] = str(temp_probe_dir)
        env["TMP"] = str(temp_probe_dir)

        cmd: list[str]
        if exe.suffix.lower() in (".cmd", ".bat"):
            cmd = ["cmd.exe", "/c", str(exe)]
        else:
            cmd = [str(exe)]
        cmd.extend(["--smoke-verify", str(out_report)])
        if withdraw:
            cmd.append("--withdraw")
        for fp in forbidden_dev_paths:
            if fp.strip():
                cmd.extend(["--forbid-path", fp])

        proc = subprocess.run(
            cmd,
            cwd=cwd,
            env=env,
            capture_output=True,
            timeout=timeout_seconds,
        )
        after_cwd_entries = sorted(p.name for p in cwd.iterdir())
        after_temp_entries = sorted(
            p.relative_to(temp_probe_dir).as_posix()
            for p in temp_probe_dir.rglob("*")
        )

        smoke_data: dict[str, Any] = {}
        if out_report.is_file():
            smoke_data = json.loads(out_report.read_text(encoding="utf-8"))

        ok = bool(
            proc.returncode == 0
            and smoke_data.get("ok") is True
            and smoke_data.get("evidence_level") == EVIDENCE_REAL_WINDOWS_TK
            and smoke_data.get("counts_as_real_machine_evidence") is True
            and smoke_data.get("tk_window_created") is True
            and smoke_data.get("demo_loaded_offline") is True
            and smoke_data.get("preview_populated") is True
            and smoke_data.get("brief_roundtrip_verified") is True
            and smoke_data.get("brief_tamper_rejected") is True
            and smoke_data.get("reply_verified") is True
            and smoke_data.get("wrong_reply_located") is True
            and smoke_data.get("wrong_cell_located") is True
            and smoke_data.get("reply_edit_recovered") is True
            and smoke_data.get("reply_format_recovered") is True
            and smoke_data.get("duplicate_with_gap_rejected") is True
            and smoke_data.get("encoded_imports_verified") is True
            and smoke_data.get("evidence_recovery_verified") is True
            and smoke_data.get("placeholder_recovery_verified") is True
            and smoke_data.get("old_file_recheck_verified") is True
            and smoke_data.get("dotted_import_verified") is True
            and smoke_data.get("revision_invalidation_verified") is True
            and smoke_data.get("clear_verified") is True
            and smoke_data.get("clipboard_reads") == 0
            and smoke_data.get("leaked_dev_paths") == []
            and after_cwd_entries == []
        )
        return {
            "layer": "real_window_artifact_smoke",
            "ok": ok,
            "exit_code": proc.returncode,
            "work_dir_entries_after": after_cwd_entries,
            "temp_dir_entries_after": after_temp_entries,
            "smoke_report": smoke_data,
        }
