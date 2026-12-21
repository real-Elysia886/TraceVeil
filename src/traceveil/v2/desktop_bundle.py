"""Reproducible Windows desktop artifact builder and real-window smoke verifier (V2-04-10).

Design invariants:
- Clearly separates three distinct verification layers:
  1. ``check_build_script_config``: static build-script & environment check.
  2. ``build_windows_desktop_artifact``: isolated artifact build in a temporary
     staging directory (never creates ``build/``, ``dist/``, or ``*.spec`` inside
     the source repository, and never adds GUI/packaging deps to runtime
     ``pyproject.toml``).
  3. ``run_real_window_smoke``: launches the built artifact from an empty working
     directory with ``PYTHONPATH`` stripped, renders a real Windows Tk window,
     loads the bundled synthetic 504 case offline, verifies preview & revision
     invalidation & clear & clean exit 0, forbids absolute development paths in
     all visible widgets, never reads the real system clipboard, and inspects
     working/temporary directory writes.
- Headless controller/double regression (``run_headless_double_smoke``) is
  explicitly labeled ``headless_double_regression`` with
  ``counts_as_real_machine_evidence = False`` so test doubles can never be
  mistaken for real-machine desktop verification evidence.
"""

from __future__ import annotations

import argparse
from collections.abc import Iterable, Sequence
from dataclasses import dataclass
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import platform
import re
import shutil
import subprocess
import sys
import tempfile
import time
from typing import Any

from .contracts import EnvelopeFormat, SectionStatus
from .desktop_app import DesktopAppController, DesktopViewState, InlineDispatcher, create_tk_desktop_app

DESKTOP_ARTIFACT_NAME = "traceveil-desktop"
DESKTOP_SMOKE_FORMAT = "traceveil-v2-desktop-smoke-v1"
EVIDENCE_REAL_WINDOWS_TK = "real_windows_tk_artifact"
EVIDENCE_HEADLESS_DOUBLE = "headless_double_regression"

_DEPS_BLOCK_RE = re.compile(r"(?ms)^dependencies\s*=\s*\[(.*?)\]")


class _NoReadGuardClipboard:
    """Clipboard guard used in automated smoke runs: NEVER touches real OS clipboard."""

    def __init__(self) -> None:
        self.read_attempts = 0
        self.writes: list[str] = []

    def read_text(self) -> str:
        self.read_attempts += 1
        raise RuntimeError("clipboard_read_forbidden_during_smoke")

    def write_text(self, text: str) -> None:
        self.writes.append(text)


class _HeadlessSpyView:
    def __init__(self) -> None:
        self.states: list[DesktopViewState] = []

    def render(self, state: DesktopViewState) -> None:
        self.states.append(state)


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
    text = pyproject_path.read_text(encoding="utf-8", errors="replace")
    m = _DEPS_BLOCK_RE.search(text)
    if m is None:
        return False
    inner = m.group(1).strip()
    return inner == ""


def check_build_script_config(repo_root: Path | str) -> dict[str, Any]:
    """Tier 1: Verify separate build script, runtime dep boundary, and host capabilities."""
    root = Path(repo_root)
    build_script = root / "scripts/build_windows_desktop.py"
    pyproject = root / "pyproject.toml"
    is_windows = sys.platform == "win32"
    tk_avail = importlib.util.find_spec("tkinter") is not None
    pyinstaller_spec = importlib.util.find_spec("PyInstaller")
    pyinstaller_ver: str | None = None
    if pyinstaller_spec is not None:
        try:
            import PyInstaller  # type: ignore[import-not-found]

            pyinstaller_ver = getattr(PyInstaller, "__version__", "unknown")
        except Exception:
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


def run_headless_double_smoke() -> dict[str, Any]:
    """Headless test-double regression ONLY (explicitly NOT real-machine evidence)."""
    clipboard = _NoReadGuardClipboard()
    view = _HeadlessSpyView()
    controller = DesktopAppController(
        clipboard,
        view=view,
        dispatcher=InlineDispatcher(),
    )
    loaded = controller.load_demo(run_verify=True)
    demo_ok = (
        loaded.privacy_status is SectionStatus.PASS
        and loaded.utility_status is SectionStatus.PASS
        and loaded.coverage_status is SectionStatus.PASS
        and loaded.can_copy
        and loaded.can_save
        and bool(loaded.preview_text.strip())
    )
    rev_before = loaded.input_revision
    invalidated = controller.edit_question("修改问题以验证无头修订失效")
    invalidation_ok = (
        invalidated.input_revision > rev_before
        and not invalidated.can_copy
        and not invalidated.can_save
    )
    cleared = controller.clear()
    clear_ok = (
        cleared.preview_text == ""
        and not cleared.can_copy
        and len(cleared.source_labels) == 0
    )
    controller.close()
    return {
        "format": DESKTOP_SMOKE_FORMAT,
        "version": 1,
        "evidence_level": EVIDENCE_HEADLESS_DOUBLE,
        "counts_as_real_machine_evidence": False,
        "ok": bool(demo_ok and invalidation_ok and clear_ok and clipboard.read_attempts == 0),
        "demo_loaded": demo_ok,
        "revision_invalidation_verified": invalidation_ok,
        "clear_verified": clear_ok,
        "clipboard_reads": clipboard.read_attempts,
    }


def _collect_tk_visible_texts(root: Any) -> list[str]:
    texts: list[str] = []
    try:
        texts.append(str(root.title()))
    except Exception:
        pass

    def _walk(widget: Any) -> None:
        cls = widget.winfo_class()
        if cls in ("Text",):
            try:
                texts.append(str(widget.get("1.0", "end-1c")))
            except Exception:
                pass
        elif cls in ("TEntry", "Entry"):
            try:
                texts.append(str(widget.get()))
            except Exception:
                pass
        else:
            try:
                txt = widget.cget("text")
                if txt:
                    texts.append(str(txt))
            except Exception:
                pass
        for child in widget.winfo_children():
            _walk(child)

    _walk(root)
    return texts


def _find_copy_button(root: Any) -> Any | None:
    def _walk(widget: Any) -> Any | None:
        if widget.winfo_class() in ("TButton", "Button"):
            try:
                if "复制" in str(widget.cget("text")):
                    return widget
            except Exception:
                pass
        for child in widget.winfo_children():
            found = _walk(child)
            if found is not None:
                return found
        return None

    return _walk(root)


def _find_button_by_text(root: Any, text: str) -> Any | None:
    def _walk(widget: Any) -> Any | None:
        if widget.winfo_class() in ("TButton", "Button"):
            try:
                if str(widget.cget("text")) == text:
                    return widget
            except Exception:
                pass
        for child in widget.winfo_children():
            found = _walk(child)
            if found is not None:
                return found
        return None

    return _walk(root)


def _find_entry_widgets(root: Any) -> list[Any]:
    out: list[Any] = []

    def _walk(widget: Any) -> None:
        if widget.winfo_class() in ("TEntry", "Entry"):
            out.append(widget)
        for child in widget.winfo_children():
            _walk(child)

    _walk(root)
    return out


def _find_text_widgets(root: Any) -> list[Any]:
    out: list[Any] = []

    def _walk(widget: Any) -> None:
        if widget.winfo_class() == "Text":
            out.append(widget)
        for child in widget.winfo_children():
            _walk(child)

    _walk(root)
    return out


def _button_is_disabled(button: Any) -> bool:
    if button is None:
        return True
    if hasattr(button, "instate"):
        try:
            return bool(button.instate(["disabled"]))
        except Exception:
            pass
    try:
        return str(button.cget("state")) == "disabled"
    except Exception:
        return True


def _detect_leaked_dev_paths(texts: Iterable[str], forbidden_paths: Sequence[str]) -> list[str]:
    needles: list[str] = []
    for raw in forbidden_paths:
        s = raw.strip()
        if not s:
            continue
        needles.append(s.lower())
        needles.append(s.replace("\\", "/").lower())
        needles.append(s.replace("/", "\\").lower())
    # Always guard common local dev path shapes.
    for static_needle in ("src\\traceveil", "src/traceveil", "c:\\users\\", "c:/users/"):
        needles.append(static_needle)
    unique_needles = tuple(dict.fromkeys(needles))

    leaked: list[str] = []
    for text in texts:
        low = text.lower()
        for needle in unique_needles:
            if needle in low and needle not in leaked:
                leaked.append(needle)
    return leaked


def run_desktop_entrypoint(argv: Sequence[str] | None = None) -> int:
    """Canonical Windows desktop entrypoint (normal GUI or real-window --smoke-verify)."""
    parser = argparse.ArgumentParser(
        prog=DESKTOP_ARTIFACT_NAME,
        description="TraceVeil V2 Windows desktop workbench",
    )
    parser.add_argument(
        "--smoke-verify",
        dest="smoke_verify",
        default=None,
        help="Run deterministic real-window Tk smoke verification and write JSON report to this path.",
    )
    parser.add_argument(
        "--forbid-path",
        dest="forbid_paths",
        action="append",
        default=[],
        help="Development path substring forbidden from appearing in any visible UI widget.",
    )
    parser.add_argument(
        "--withdraw",
        action="store_true",
        help="Create real Tk window withdrawn (off-screen) during smoke verification.",
    )
    args = parser.parse_args(list(argv) if argv is not None else None)

    if args.smoke_verify is None:
        root, _controller = create_tk_desktop_app(withdraw=False)
        root.mainloop()  # type: ignore[attr-defined]
        return 0

    report_path = Path(args.smoke_verify)
    clipboard = _NoReadGuardClipboard()
    started = time.perf_counter()
    root = None
    controller = None
    try:
        root, controller = create_tk_desktop_app(
            clipboard=clipboard,
            withdraw=bool(args.withdraw),
        )
        root.update()  # type: ignore[attr-defined]
        tk_window_created = bool(root.winfo_exists()) and str(root.winfo_class()) == "Tk"  # type: ignore[attr-defined]
        window_title = str(root.title())  # type: ignore[attr-defined]
        copy_btn = _find_copy_button(root)
        save_btn = _find_button_by_text(root, "另存已验文件")
        retry_btn = _find_button_by_text(root, "重试上次导出")
        load_btn = _find_button_by_text(root, "加载 504 合成示例")
        clear_btn = _find_button_by_text(root, "清空")
        entries = _find_entry_widgets(root)
        text_widgets = _find_text_widgets(root)
        initial_copy_disabled = _button_is_disabled(copy_btn)
        initial_save_disabled = _button_is_disabled(save_btn)
        initial_retry_disabled = _button_is_disabled(retry_btn)

        # Step 1: Load bundled synthetic 504 demo offline (without source repo).
        if load_btn is None:
            raise RuntimeError("load_demo_button_missing")
        load_btn.invoke()
        loaded = controller.state
        root.update()  # type: ignore[attr-defined]
        preview_widget_text = (
            str(text_widgets[-1].get("1.0", "end-1c")) if text_widgets else ""
        )
        demo_loaded_offline = (
            loaded.privacy_status is SectionStatus.PASS
            and loaded.utility_status is SectionStatus.PASS
            and loaded.coverage_status is SectionStatus.PASS
            and loaded.can_copy
            and loaded.can_save
        )
        preview_populated = (
            bool(loaded.preview_text.strip())
            and preview_widget_text == loaded.preview_text
            and "traceveil-share-v1" in preview_widget_text
            and "DEMO_ONLY_NOT_A_CREDENTIAL" not in preview_widget_text
            and "r-17" not in preview_widget_text
            and not _button_is_disabled(copy_btn)
        )
        texts_after_load = _collect_tk_visible_texts(root)

        # Step 2: Mutate question -> verify revision invalidation disables export & Tk button.
        rev_before = loaded.input_revision
        if not entries:
            raise RuntimeError("question_entry_missing")
        entries[0].delete(0, "end")
        entries[0].insert(0, "验证真机窗口修订失效与按钮置灰")
        invalidated = controller.state
        root.update()  # type: ignore[attr-defined]
        revision_invalidation_verified = (
            invalidated.input_revision > rev_before
            and not invalidated.can_copy
            and not invalidated.can_save
            and _button_is_disabled(copy_btn)
            and _button_is_disabled(save_btn)
            and _button_is_disabled(retry_btn)
        )
        texts_after_edit = _collect_tk_visible_texts(root)

        # Step 3: Clear all state -> verify empty preview & disabled export.
        if clear_btn is None:
            raise RuntimeError("clear_button_missing")
        clear_btn.invoke()
        cleared = controller.state
        root.update()  # type: ignore[attr-defined]
        preview_after_clear = (
            str(text_widgets[-1].get("1.0", "end-1c")) if text_widgets else ""
        )
        clear_verified = (
            cleared.preview_text == ""
            and preview_after_clear == ""
            and not cleared.can_copy
            and len(cleared.source_labels) == 0
            and _button_is_disabled(copy_btn)
        )
        texts_after_clear = _collect_tk_visible_texts(root)

        all_visible_texts = texts_after_load + texts_after_edit + texts_after_clear
        leaked_dev_paths = _detect_leaked_dev_paths(all_visible_texts, args.forbid_paths)

        controller.close()
        root.destroy()  # type: ignore[attr-defined]
        root = None

        elapsed = time.perf_counter() - started
        ok = bool(
            tk_window_created
            and initial_copy_disabled
            and initial_save_disabled
            and initial_retry_disabled
            and demo_loaded_offline
            and preview_populated
            and revision_invalidation_verified
            and clear_verified
            and clipboard.read_attempts == 0
            and not leaked_dev_paths
        )
        payload = {
            "format": DESKTOP_SMOKE_FORMAT,
            "version": 1,
            "evidence_level": EVIDENCE_REAL_WINDOWS_TK,
            "counts_as_real_machine_evidence": bool(sys.platform == "win32" and tk_window_created),
            "ok": ok,
            "platform": platform.platform(),
            "python_version": platform.python_version(),
            "frozen_executable": bool(getattr(sys, "frozen", False)),
            "tk_window_created": tk_window_created,
            "window_title": window_title,
            "initial_copy_disabled": initial_copy_disabled,
            "initial_save_disabled": initial_save_disabled,
            "initial_retry_disabled": initial_retry_disabled,
            "demo_loaded_offline": demo_loaded_offline,
            "preview_populated": preview_populated,
            "preview_bytes": len(loaded.preview_text.encode("utf-8")),
            "revision_invalidation_verified": revision_invalidation_verified,
            "clear_verified": clear_verified,
            "clipboard_reads": clipboard.read_attempts,
            "leaked_dev_paths": leaked_dev_paths,
            "elapsed_seconds": round(elapsed, 3),
        }
        report_path.parent.mkdir(parents=True, exist_ok=True)
        report_path.write_text(
            json.dumps(payload, ensure_ascii=False, indent=2) + "\n",
            encoding="utf-8",
        )
        return 0 if ok else 1
    except Exception as exc:
        if controller is not None:
            try:
                controller.close()
            except Exception:
                pass
        if root is not None:
            try:
                root.destroy()  # type: ignore[attr-defined]
            except Exception:
                pass
        err_payload = {
            "format": DESKTOP_SMOKE_FORMAT,
            "version": 1,
            "evidence_level": EVIDENCE_REAL_WINDOWS_TK,
            "counts_as_real_machine_evidence": False,
            "ok": False,
            "error_type": type(exc).__name__,
        }
        try:
            report_path.parent.mkdir(parents=True, exist_ok=True)
            report_path.write_text(
                json.dumps(err_payload, ensure_ascii=False, indent=2) + "\n",
                encoding="utf-8",
            )
        except OSError:
            pass
        return 2


def build_windows_desktop_artifact(
    repo_root: Path | str,
    output_dir: Path | str,
    *,
    mode: str = "auto",
) -> DesktopArtifactBuildResult:
    """Tier 2: Build reproducible Windows desktop artifact strictly outside ``repo_root``."""
    if sys.platform != "win32":
        raise RuntimeError("Windows desktop artifact build requires a Windows host.")

    root = Path(repo_root).resolve()
    out = Path(output_dir).resolve()
    out.mkdir(parents=True, exist_ok=True)

    cfg = check_build_script_config(root)
    chosen = cfg["recommended_mode"] if mode == "auto" else mode
    if chosen not in ("pyinstaller", "venv_launcher"):
        raise ValueError(f"Unsupported desktop build mode: {chosen!r}")

    started = time.perf_counter()
    if chosen == "pyinstaller":
        if not cfg["pyinstaller_available"]:
            raise RuntimeError("PyInstaller is not installed in this Python environment.")
        with tempfile.TemporaryDirectory(prefix="traceveil-win-build-") as stage_raw:
            stage = Path(stage_raw)
            src_stage = stage / "src"
            shutil.copytree(
                root / "src",
                src_stage,
                ignore=shutil.ignore_patterns("__pycache__", "*.pyc", "*.pyo"),
            )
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
            env = os.environ.copy()
            env["PYTHONDONTWRITEBYTECODE"] = "1"
            cmd = [
                sys.executable,
                "-m",
                "PyInstaller",
                "--noconfirm",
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
                env=env,
                capture_output=True,
                text=True,
                timeout=180,
            )
            if proc.returncode != 0:
                raise RuntimeError(
                    f"PyInstaller build failed (exit {proc.returncode}): {proc.stderr[-800:]}"
                )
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
        clean_copy = stage / "project"
        clean_copy.mkdir(parents=True, exist_ok=True)
        for name in ("pyproject.toml", "README.md", "LICENSE"):
            shutil.copy2(root / name, clean_copy / name)
        shutil.copytree(
            root / "src",
            clean_copy / "src",
            ignore=shutil.ignore_patterns("__pycache__", "*.pyc"),
        )
        wheelhouse = stage / "dist"
        wheelhouse.mkdir(parents=True, exist_ok=True)
        subprocess.run(
            [
                sys.executable,
                "-m",
                "build",
                "--wheel",
                "--no-isolation",
                "--outdir",
                str(wheelhouse),
                str(clean_copy),
            ],
            check=True,
            capture_output=True,
            text=True,
            timeout=120,
        )
        wheels = sorted(wheelhouse.glob("*.whl"))
        if len(wheels) != 1:
            raise RuntimeError("Expected exactly one built wheel in isolated fallback.")
        wheel_path = wheels[0]
        venv_dir = out / "venv_desktop"
        subprocess.run(
            [sys.executable, "-m", "venv", str(venv_dir)],
            check=True,
            capture_output=True,
            text=True,
            timeout=120,
        )
        venv_python = venv_dir / "Scripts/python.exe"
        subprocess.run(
            [
                str(venv_python),
                "-m",
                "pip",
                "install",
                "--no-deps",
                "--no-index",
                str(wheel_path),
            ],
            check=True,
            capture_output=True,
            text=True,
            timeout=120,
        )
        launcher = out / f"{DESKTOP_ARTIFACT_NAME}.cmd"
        launcher.write_text(
            "@echo off\r\n"
            "set PYTHONDONTWRITEBYTECODE=1\r\n"
            '"%~dp0venv_desktop\\Scripts\\python.exe" -m traceveil.v2.desktop_bundle %*\r\n',
            encoding="ascii",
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
        out_report = Path(report_path).resolve() if report_path is not None else (probe / "smoke_report.json")

        env = os.environ.copy()
        for key in ("PYTHONPATH", "PYTHONHOME", "VIRTUAL_ENV"):
            env.pop(key, None)
        env["PYTHONDONTWRITEBYTECODE"] = "1"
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
            text=True,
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


if __name__ == "__main__":
    raise SystemExit(run_desktop_entrypoint())
