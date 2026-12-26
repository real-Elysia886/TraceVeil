"""Installed Tk desktop entry point and its opt-in real-window smoke check."""

from __future__ import annotations

import argparse
from collections.abc import Iterable, Sequence
import json
from pathlib import Path
import platform
import sys
from tempfile import TemporaryDirectory
import time
from typing import Any

from .contracts import ContractError, InputKind, SectionStatus
from .safe_io import write_exclusive_bytes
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


def _wait_for_brief(root, dialog) -> None:
    limit = time.monotonic() + 10
    while _button_is_disabled(dialog.refresh_btn) and time.monotonic() < limit:
        root.update()
        time.sleep(0.005)
    if _button_is_disabled(dialog.refresh_btn):
        raise RuntimeError('brief_dispatch_timeout')


def _check_brief_dialog(root: Any, controller: DesktopAppController, clipboard: _NoReadGuardClipboard,
                        *, withdraw: bool) -> tuple[Any, list[str]]:
    """Exercise the packaged dialog through its normal dispatcher without touching the OS clipboard."""
    launcher = _find_button_by_text(root, 'AI / Issue 摘要')
    if _button_is_disabled(launcher):
        raise RuntimeError('brief_launcher_missing')
    launcher.invoke()
    dialog = controller._view._brief
    if withdraw:
        dialog.window.withdraw()

    _wait_for_brief(root, dialog)
    data = dialog.preview.payload
    if (not data or not data.endswith(b'| S1#1 | S2#1 | `TimeoutError` | 42 |\n')
            or any(s in data for s in (b'r-17', b'r-28', b'RetryOK', b'demo_user'))
            or dialog.text.get('1.0', 'end-1c').encode('utf-8') != data):
        raise RuntimeError('brief_preview_failed')
    visible = _collect_tk_visible_texts(dialog.window)
    dialog.copy_btn.invoke()
    if clipboard.writes != [data.decode('utf-8')]:
        raise RuntimeError('brief_copy_failed')
    with TemporaryDirectory(prefix='traceveil-dialog-') as folder:
        saved = Path(folder) / 'handoff.md'
        dialog.save_picker = lambda: saved
        dialog.save_btn.invoke()
        if saved.read_bytes() != data:
            raise RuntimeError('brief_save_failed')
        for number, path in ((42, saved), (88, saved.with_name('edited.md'))):
            if number != 42:
                write_exclusive_bytes(path, data.replace(b'| 42 |', b'| 88 |'))
            dialog.run(path)
            _wait_for_brief(root, dialog)
            expected = '所选文件复验通过' if number == 42 else 'brief_answer_mismatch'
            if (expected not in dialog.message.get() or dialog.preview.payload is not None
                    or _button_is_disabled(dialog.reply_btn) != (number != 42)
                    or not _button_is_disabled(dialog.copy_btn) or not _button_is_disabled(dialog.save_btn)
                    or dialog.text.get('1.0', 'end-1c')):
                raise RuntimeError('brief_disk_audit_failed')
    dialog.refresh_btn.invoke()
    _wait_for_brief(root, dialog)
    if dialog.preview.payload != data:
        raise RuntimeError('brief_regeneration_failed')
    dialog.table_btn.invoke()
    _wait_for_brief(root, dialog)
    if b'| Evidence |' not in (dialog.preview.payload or b''):
        raise RuntimeError('reply_request_missing')
    dialog.reply_btn.invoke()
    child = dialog.reply
    if withdraw:
        child.window.withdraw()

    def verify_reply(expected: str) -> None:
        if child.result is not None or child.text.tag_ranges('issue') or child.text.tag_ranges('issue_cell'):
            raise RuntimeError('reply_stale')
        child.check_btn.invoke()
        limit = time.monotonic() + 10
        while child.result is None and time.monotonic() < limit:
            root.update()
            time.sleep(0.005)
        if child.result is None or child.result.reason != expected:
            raise RuntimeError('reply_result_failed')
        visible.extend(_collect_tk_visible_texts(child.window))

    child.correct_btn.invoke()
    verify_reply('reply_verified')
    # Simulate an actual edit, including stale marker removal. The offending
    # value must be visible in the local cell and absent from the report.
    child.wrong_btn.invoke()
    verify_reply('reply_fact_mismatch')
    spans = child.text.tag_ranges('issue_cell')
    if len(spans) != 2 or child.text.get(*spans) != '88' or 'Line' not in child.detail.get():
        raise RuntimeError('reply_cell_failed')
    if child.result.reply_line != 3 or not child.text.tag_ranges('issue'):
        raise RuntimeError('reply_position_failed')
    start = str(spans[0])
    child.text.delete(*spans)
    root.update()
    if child.result is not None or child.text.tag_ranges('issue_cell') or child.text.tag_ranges('issue'):
        raise RuntimeError('reply_edit_not_revoked')
    child.text.insert(start, '42')
    root.update()
    verify_reply('reply_verified')
    valid = child.text.get('1.0', 'end-1c')
    child.replace(valid.replace('TimeoutError', 'OtherEvent').replace('| 42 |', '| `77` |'))
    verify_reply('reply_fact_mismatch')
    marks = child.text.tag_ranges('issue_cell')
    if (len(marks) != 4 or [child.text.get(a, b) for a, b in zip(marks[::2], marks[1::2])] != ['OtherEvent', '`77`']
            or child.result.reply_columns != ('Event', 'Line')):
        raise RuntimeError('reply_quoted_columns_failed')
    child.replace(valid.replace('S1#1->S2#1', '`S1#1->S2#1, S1#1->S2#1`'))
    verify_reply('reply_unknown_format')
    marked = child.text.tag_ranges('issue_cell')
    if (len(marked) != 2 or child.text.get(*marked) != '`S1#1->S2#1, S1#1->S2#1`'
            or 'Evidence' not in child.detail.get() or child.result.exit_code != 3):
        raise RuntimeError('reply_reference_cell_failed')
    child.replace(valid.replace('S1#1->S2#1', '`S1#1 → S2#1`').replace('| 42 |', '| `42` |'))
    verify_reply('reply_verified')
    return dialog, visible


class _SmokePicker:
    """Only the smoke run can pick this single synthetic temporary file."""

    path: Path | None = None

    def pick_files(self) -> tuple[Path, ...]:
        return (self.path,) if self.path else ()


def _check_import_menu(root, controller, picker: _SmokePicker) -> list[str]:
    """Exercise the packaged codecs, including the native CJK modules."""
    from .ingest import SOURCE_ENCODINGS

    view = controller._view
    original = ('{"request_id":"synthetic-01","user":"内部用户甲","status":504}\r\n'
                '{"req":"synthetic-01","event":"TimeoutError","line":42}\r\n')
    visible = []
    with TemporaryDirectory(prefix='traceveil-codecs-') as folder:
        for index, encoding in enumerate(SOURCE_ENCODINGS[1:]):
            picker.path = Path(folder) / f'{encoding}.jsonl'
            raw = original.encode(encoding)
            write_exclusive_bytes(picker.path, raw)
            view.encoding_menu.invoke(index)
            root.update()
            loaded = controller.session.sources
            if (len(loaded) != 1 or loaded[0].raw_text != original or controller.state.raw_view_visible
                    or not controller.run_prepare_sync().approved or picker.path.read_bytes() != raw):
                raise RuntimeError('source_encoding_failed')
            visible.extend(_collect_tk_visible_texts(root))
        _find_button_by_text(root, '选择文件').invoke()
        if controller.state.can_copy or controller.state.can_save or controller.session.sources:
            raise RuntimeError('invalid_encoding_not_revoked')
        picker.path = None
    if any('内部用户甲' in t or 'synthetic-01' in t for t in visible):
        raise RuntimeError('raw_source_visible')
    controller.clear()
    return visible


def _check_reloaded_files(root, controller: DesktopAppController, first: str, second: str, *, withdraw: bool) -> list[str]:
    """An incomplete original prevents approval but cannot erase an independent conflict."""
    view = controller._view
    original = controller.run_prepare_sync().snapshot.payload_bytes
    view.brief_btn.invoke()
    initial = view._brief
    if withdraw:
        initial.window.withdraw()
    _wait_for_brief(root, initial)
    data = initial.preview.payload
    if not data or b'| 42 |' not in data or not initial.preview.can_check_reply:
        raise RuntimeError('recheck_baseline_failed')
    controller.edit_source(1, first + second.replace('"req":"private-beta",', ''))
    root.update()
    if initial.preview.can_check_reply or initial.preview.payload or initial.window.winfo_exists():
        raise RuntimeError('recheck_snapshot_not_revoked')
    visible = []
    for code, old in ((3, original), (1, original.replace(b'TimeoutError', b'RetryOK'))):
        result = controller.audit_external_candidate(old)
        root.update()
        label = view.clue_var.get()
        if (result.exit_code != code or 'S2#2' not in label or (code == 1 and 'S2#1' not in label)
                or controller.state.can_copy or controller.state.can_save or controller.state.preview_text):
            raise RuntimeError('recheck_old_share_failed')
        visible.extend(_collect_tk_visible_texts(root))
    view.brief_btn.invoke()
    dialog = view._brief
    if withdraw:
        dialog.window.withdraw()
    _wait_for_brief(root, dialog)
    with TemporaryDirectory(prefix='traceveil-recheck-') as folder:
        for name, payload, issue in (('baseline', data, 'missing_request_id'),
                                     ('edited', data.replace(b'| 42 |', b'| 88 |'), 'brief_diagnostic_changed'),
                                     ('duplicate', data + data.splitlines(keepends=True)[-1], 'brief_invalid_rows')):
            path = Path(folder) / (name + '.md')
            write_exclusive_bytes(path, payload)
            dialog.run(path)
            _wait_for_brief(root, dialog)
            message = dialog.message.get() + dialog.detail.get()
            if (issue not in message or 'S2#2' not in message or (name == 'edited' and 'S2#1' not in message)
                    or dialog.preview.can_check_reply or dialog.preview.payload or dialog.text.get('1.0', 'end-1c')
                    or not all(_button_is_disabled(b) for b in (dialog.copy_btn, dialog.save_btn, dialog.reply_btn))
                    or path.read_bytes() != payload):
                raise RuntimeError('recheck_old_brief_failed')
            visible.extend(_collect_tk_visible_texts(dialog.window))
    controller.edit_source(1, first + second)
    return visible


def _check_evidence_recovery(root, controller: DesktopAppController, *, withdraw: bool) -> list[str]:
    """Drive the installed UI from incomplete sources through a new valid snapshot."""
    view = controller._view
    gateway = '{"req":"private-alpha","status":504}\n{"req":"private-beta","status":504}\n'
    first = '{"req":"private-alpha","event":"TimeoutError","line":42}\n'
    second = '{"req":"private-beta","event":"ConnectionError","line":88}\n'
    controller.add_pasted_source(gateway, declared_kind=InputKind.REQUEST_JSONL)
    controller.add_pasted_source(first, declared_kind=InputKind.REQUEST_JSONL)
    controller.set_http_status(504)
    visible = []
    def require_gap(location: str) -> None:
        result = controller.run_prepare_sync()
        root.update()
        if (result.exit_code != 3 or location not in view.clue_var.get()
                or not any(location in row for row in view.review_list.get(0, 'end'))
                or view.preview_text.get('1.0', 'end-1c')
                or not _button_is_disabled(view.copy_btn) or not _button_is_disabled(view.save_btn)):
            raise RuntimeError('missing_evidence_not_located')
        visible.extend(_collect_tk_visible_texts(root))
        visible.extend(view.review_list.get(0, 'end'))

    def require_recovery() -> None:
        repaired = controller.run_prepare_sync()
        root.update()
        if (not repaired.approved or _button_is_disabled(view.copy_btn) or _button_is_disabled(view.save_btn)
                or view.review_list.size() or controller.state.next_step_guidance):
            raise RuntimeError('evidence_recovery_failed')
        visible.extend(_collect_tk_visible_texts(root))

    require_gap('S1#2')
    controller.edit_source(1, first + second.replace(',"line":88', ''))
    require_gap('S2#2')
    controller.edit_source(1, first + second.replace('private-beta', '[REDACTED]'))
    require_gap('S2#2')
    if '占位符' not in view.clue_var.get():
        raise RuntimeError('placeholder_not_explained')
    controller.edit_source(1, first + second)
    require_recovery()
    visible.extend(_check_reloaded_files(root, controller, first, second, withdraw=withdraw))
    require_recovery()
    controller.clear()
    trace = ('Traceback (most recent call last):\n  File "/private/code.py", line 12, in run\n'
             "    import requests\nModuleNotFoundError: No module named 'requests'\n")
    connector = 'During handling of the above exception, another exception occurred:\n'
    controller.add_pasted_source(trace + connector + trace.replace('requests', 'private_hidden'),
                                 declared_kind=InputKind.PYTHON_TRACEBACK)
    controller.set_allowed_modules('requests')
    require_gap('S1#9')
    controller.edit_source(0, trace)
    require_recovery()
    controller.edit_source(0, trace.replace('requests', 'toolshed.sub'))
    controller.set_allowed_modules('toolshed.sub')
    require_recovery()
    if any(raw in t for raw in ('private-alpha', 'private-beta', 'private_hidden', '/private/code.py') for t in visible):
        raise RuntimeError('raw_source_visible')
    controller.clear()
    return visible


def _write_smoke_report(path: Path, report: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    write_exclusive_bytes(path, (json.dumps(report, ensure_ascii=False, indent=2) + '\n').encode('utf-8'))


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
    if report_path.exists() or report_path.is_symlink():
        return 2
    clipboard = _NoReadGuardClipboard()
    started = time.perf_counter()
    root = None
    controller = None
    try:
        picker = _SmokePicker()
        root, controller = create_tk_desktop_app(
            clipboard=clipboard,
            file_picker=picker,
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
        brief, brief_texts = _check_brief_dialog(root, controller, clipboard, withdraw=bool(args.withdraw))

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
            and not brief.window.winfo_exists()
            and not brief.reply.window.winfo_exists()
            and not brief.preview.can_check_reply
            and brief.preview.payload is None
            and brief.preview.copy() == 'brief_stale'
            and len(clipboard.writes) == 1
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

        all_visible_texts = texts_after_load + brief_texts + texts_after_edit + texts_after_clear
        all_visible_texts.extend(_check_import_menu(root, controller, picker))
        all_visible_texts.extend(_check_evidence_recovery(root, controller, withdraw=args.withdraw))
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
            "brief_roundtrip_verified": True,
            "brief_tamper_rejected": True,
            "reply_verified": True,
            "wrong_reply_located": True,
            "wrong_cell_located": True,
            "reply_edit_recovered": True,
            "reply_format_recovered": True,
            "duplicate_with_gap_rejected": True,
            "encoded_imports_verified": True,
            "evidence_recovery_verified": True,
            "placeholder_recovery_verified": True,
            "old_file_recheck_verified": True,
            "dotted_import_verified": True,
            "preview_bytes": len(loaded.preview_text.encode("utf-8")),
            "revision_invalidation_verified": revision_invalidation_verified,
            "clear_verified": clear_verified,
            "clipboard_reads": clipboard.read_attempts,
            "leaked_dev_paths": leaked_dev_paths,
            "elapsed_seconds": round(elapsed, 3),
        }
        _write_smoke_report(report_path, payload)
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
            _write_smoke_report(report_path, err_payload)
        except (OSError, ContractError):
            pass
        return 2



if __name__ == "__main__":
    raise SystemExit(run_desktop_entrypoint())
