"""Installed Tk desktop entry point and its opt-in real-window smoke check."""

from __future__ import annotations

import argparse
from collections.abc import Iterable, Sequence
import json
from pathlib import Path
import platform
import sys
import time
from typing import Any

from .contracts import SectionStatus
from .desktop_app import DesktopAppController, DesktopViewState, InlineDispatcher, create_tk_desktop_app

DESKTOP_ARTIFACT_NAME = "traceveil-desktop"
DESKTOP_SMOKE_FORMAT = "traceveil-v2-desktop-smoke-v1"
EVIDENCE_REAL_WINDOWS_TK = "real_windows_tk_artifact"
EVIDENCE_HEADLESS_DOUBLE = "headless_double_regression"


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



if __name__ == "__main__":
    raise SystemExit(run_desktop_entrypoint())
