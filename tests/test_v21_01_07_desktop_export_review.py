"""V21-01-07 desktop export and manual-review closure tests."""

from __future__ import annotations

from pathlib import Path
import tempfile
import time
import unittest
from unittest import mock

from traceveil.v2.contracts import ContractError, FindingCategory, InputKind, Location, PolicyAction, TextSpan
from traceveil.v2.desktop_app import DesktopAppController, create_tk_desktop_app
from traceveil.v2.desktop_bundle import run_headless_double_smoke
from traceveil.v2.policy import ManualAnnotation
from traceveil.v2.service import audit_candidate


class _Clipboard:
    def __init__(self, fail: bool = False) -> None:
        self.fail = fail
        self.writes: list[str] = []
        self.attempts = 0

    def write_text(self, text: str) -> None:
        self.attempts += 1
        if self.fail:
            self.fail = False
            raise PermissionError("private")
        self.writes.append(text)


class V210107DesktopExportReviewTests(unittest.TestCase):
    def test_same_snapshot_copy_and_save_bytes_and_retry(self):
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / "verified.md"
            clipboard = _Clipboard()
            controller = DesktopAppController(clipboard)
            controller.load_demo(run_verify=True)
            snapshot = controller.active_snapshot
            assert snapshot is not None
            expected = snapshot.payload_bytes

            copied = controller.copy_verified_snapshot_detailed(confirmed=True)
            saved = controller.save_verified_snapshot(target, confirmed=True)
            self.assertTrue(copied.ok)
            self.assertTrue(saved.ok)
            self.assertEqual(clipboard.writes[0].encode("utf-8"), expected)
            self.assertEqual(target.read_bytes(), expected)

            failing = _Clipboard(fail=True)
            controller = DesktopAppController(failing)
            controller.load_demo(run_verify=True)
            failed = controller.copy_verified_snapshot_detailed(confirmed=True)
            self.assertFalse(failed.ok)
            self.assertEqual(failed.code, "clipboard_write_error")
            retried = controller.retry_last_export()
            self.assertTrue(retried.ok)
            self.assertEqual(len(failing.writes), 1)

    def test_save_cancel_existing_and_input_paths_never_overwrite(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            existing = root / "existing.md"
            existing.write_bytes(b"KEEP")
            source = root / "source.txt"
            source.write_text("status=504 error=TimeoutError line=42\n", encoding="utf-8")
            controller = DesktopAppController(_Clipboard(), file_picker=type("P", (), {"pick_files": lambda self: [source]})())
            controller.select_explicit_files(declared_kinds=[InputKind.TERMINAL_TEXT])
            controller.load_demo(run_verify=True)
            # load_demo clears explicit paths before export checks.
            self.assertTrue(controller.save_verified_snapshot(existing, confirmed=True).ok is False)
            self.assertEqual(existing.read_bytes(), b"KEEP")

            controller = DesktopAppController(_Clipboard(), file_picker=type("P", (), {"pick_files": lambda self: [source]})())
            controller.select_explicit_files(declared_kinds=[InputKind.TERMINAL_TEXT])
            controller.run_prepare_sync()
            # A review/failed source cannot be exported, and the source itself is never overwritten.
            result = controller.save_verified_snapshot(source, confirmed=True)
            self.assertFalse(result.ok)
            self.assertEqual(source.read_text(encoding="utf-8"), "status=504 error=TimeoutError line=42\n")

    def test_high_risk_keep_is_forbidden_and_manual_remove_requires_recheck(self):
        controller = DesktopAppController(_Clipboard())
        controller.add_pasted_source("status=504 error=TimeoutError line=42\nSYNTH_UNKNOWN_NOTE\n")
        self.assertEqual(controller.run_prepare_sync().exit_code, 3)
        issue = next(item for item in controller.state.actionable_issues if item.can_manual_remove)
        assert issue.source is not None and issue.record is not None and issue.line is not None
        assert issue.span_start is not None and issue.span_end is not None
        with self.assertRaises(ContractError):
            controller.add_manual_annotation(
                ManualAnnotation(
                    location=Location(issue.source, issue.record, issue.line, TextSpan(0, 5)),
                    action=PolicyAction.KEEP,
                    category=FindingCategory.CREDENTIAL,
                )
            )
        controller.add_manual_removal(
            source=issue.source,
            record=issue.record,
            line=issue.line,
            start=issue.span_start,
            end=issue.span_end,
        )
        self.assertFalse(controller.state.can_copy)
        self.assertEqual(controller.run_prepare_sync().exit_code, 0)
        self.assertTrue(controller.state.can_copy)

    def test_real_tk_export_and_review_buttons_are_wired(self):
        try:
            import tkinter as tk
            from tkinter import ttk
        except Exception as exc:  # pragma: no cover
            self.skipTest(str(exc))
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / "button.md"
            clipboard = _Clipboard()
            try:
                root, controller = create_tk_desktop_app(
                    clipboard=clipboard,
                    save_picker=lambda: target,
                    withdraw=True,
                )
            except tk.TclError as exc:  # pragma: no cover
                self.skipTest(str(exc))
            try:
                buttons = {}

                def walk(widget):
                    for child in widget.winfo_children():
                        if isinstance(child, ttk.Button):
                            buttons[str(child.cget("text"))] = child
                        walk(child)

                walk(root)
                for label in ("手动删除选中段", "附加遮盖选中段", "另存已验文件", "重试上次导出"):
                    self.assertIn(label, buttons)
                buttons["加载 504 合成示例"].invoke()
                root.update()
                self.assertTrue(controller.state.can_copy)
                buttons["复制已验快照"].invoke()
                buttons["另存已验文件"].invoke()
                root.update()
                self.assertEqual(len(clipboard.writes), 1)
                self.assertEqual(target.read_bytes(), clipboard.writes[0].encode("utf-8"))
                buttons["清空"].invoke()
                root.update()
                self.assertFalse(controller.state.can_copy)
            finally:
                try:
                    controller.close()
                    root.destroy()
                except Exception:
                    pass

    def test_real_tk_review_save_and_external_audit_flow(self):
        try:
            import tkinter as tk
            from tkinter import ttk
        except Exception as exc:  # pragma: no cover
            self.skipTest(str(exc))
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / "audited.md"
            clipboard = _Clipboard()
            try:
                root, controller = create_tk_desktop_app(
                    clipboard=clipboard,
                    save_picker=lambda: target,
                    withdraw=True,
                )
            except tk.TclError as exc:  # pragma: no cover
                self.skipTest(str(exc))
            try:
                buttons = {}
                texts = []
                combos = []
                labels = []

                def walk(widget):
                    for child in widget.winfo_children():
                        if isinstance(child, ttk.Button):
                            buttons[str(child.cget("text"))] = child
                        if isinstance(child, tk.Text):
                            texts.append(child)
                        if isinstance(child, ttk.Combobox):
                            combos.append(child)
                        try:
                            if child.winfo_class() in ("Label", "TLabel"):
                                labels.append(str(child.cget("text")))
                        except Exception:
                            pass
                        walk(child)

                walk(root)
                self.assertIn("unknown", tuple(combos[0].cget("values")))
                self.assertTrue(buttons["另存已验文件"].instate(["disabled"]))
                self.assertTrue(buttons["重试上次导出"].instate(["disabled"]))
                self.assertTrue(any("剪贴板" in label for label in labels))

                controller.load_demo(run_verify=True)
                root.update()
                buttons["复制已验快照"].invoke()
                buttons["另存已验文件"].invoke()
                root.update()
                self.assertTrue(target.is_file())
                external = audit_candidate(
                    controller.session.sources,
                    target.read_bytes(),
                    question=controller.session.question,
                    allowed_basenames={"client.py"},
                    synthetic_demo=True,
                )
                self.assertEqual(external.exit_code, 0)

                # A failed save keeps the valid snapshot available for retry.
                failing = Path(tmp) / "permission.md"
                controller.save_verified_snapshot(
                    failing,
                    confirmed=True,
                    opener=lambda *_args: (_ for _ in ()).throw(PermissionError("private")),
                )
                self.assertTrue(controller.state.can_save)
                controller.edit_question("changed")
                self.assertFalse(controller.state.can_save)
                self.assertFalse(controller.retry_last_export().ok)
            finally:
                try:
                    controller.close()
                    root.destroy()
                except Exception:
                    pass

    def test_real_tk_mask_selection_on_second_line_uses_absolute_offsets(self):
        try:
            import tkinter as tk
            from tkinter import ttk
        except Exception as exc:  # pragma: no cover
            self.skipTest(str(exc))
        raw = (
            "status=504 error=TimeoutError line=42\n"
            "status=200 error=RetryOK line=88\n"
        )
        try:
            root, controller = create_tk_desktop_app(clipboard=_Clipboard(), withdraw=True)
        except tk.TclError as exc:  # pragma: no cover
            self.skipTest(str(exc))
        try:
            buttons = {}
            texts = []

            def walk(widget):
                for child in widget.winfo_children():
                    if isinstance(child, ttk.Button):
                        buttons[str(child.cget("text"))] = child
                    if isinstance(child, tk.Text):
                        texts.append(child)
                    walk(child)

            walk(root)
            source_text = texts[0]
            source_text.insert("1.0", raw)
            root.update()
            source_text.tag_add("sel", "2.25", "2.32")
            root.update()
            self.assertEqual(controller.state.source_kinds, (InputKind.TERMINAL_TEXT,))
            self.assertEqual(controller.run_prepare_sync().exit_code, 0)

            # No review-list item is selected, so the button must consume the
            # explicit source_text selection and translate Tk's line-relative
            # columns into absolute raw-text offsets.
            buttons["附加遮盖选中段"].invoke()
            root.update()
            outcome = controller.run_prepare_sync()
            self.assertEqual(outcome.exit_code, 0)
            snapshot = controller.active_snapshot
            assert snapshot is not None
            payload = snapshot.payload_bytes.decode("utf-8")
            self.assertIn("TimeoutError", payload)
            self.assertIn("RetryOK", payload)
            self.assertNotIn('"line":88', payload)
        finally:
            try:
                controller.close()
                root.destroy()
            except Exception:
                pass

    def test_real_tk_clear_resets_kind_and_allows_empty_window_review_save_audit(self):
        try:
            import tkinter as tk
            from tkinter import ttk
        except Exception as exc:  # pragma: no cover
            self.skipTest(str(exc))
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / "cleared-window.md"
            clipboard = _Clipboard()
            try:
                root, controller = create_tk_desktop_app(
                    clipboard=clipboard,
                    save_picker=lambda: target,
                    withdraw=True,
                )
            except tk.TclError as exc:  # pragma: no cover
                self.skipTest(str(exc))
            try:
                buttons = {}
                texts = []
                combos = []
                listboxes = []

                def walk(widget):
                    for child in widget.winfo_children():
                        if isinstance(child, ttk.Button):
                            buttons[str(child.cget("text"))] = child
                        if isinstance(child, tk.Text):
                            texts.append(child)
                        if isinstance(child, ttk.Combobox):
                            combos.append(child)
                        if isinstance(child, tk.Listbox):
                            listboxes.append(child)
                        walk(child)

                def wait_for_prepare() -> None:
                    deadline = time.monotonic() + 8

                    def poll() -> None:
                        if not controller.state.busy or time.monotonic() >= deadline:
                            root.quit()
                        else:
                            root.after(10, poll)

                    root.after(10, poll)
                    root.mainloop()
                    self.assertFalse(controller.state.busy, controller.state.status_banner)

                walk(root)
                buttons["加载 504 合成示例"].invoke()
                root.update()
                buttons["清空"].invoke()
                root.update()
                self.assertEqual(combos[0].get(), InputKind.UNKNOWN.value)

                raw = "status=504 error=TimeoutError line=42\nUNKNOWN_NOTE_LINE2\n"
                texts[0].insert("1.0", raw)
                root.update()
                self.assertEqual(controller.state.source_kinds, (InputKind.TERMINAL_TEXT,))
                buttons["重新核验"].invoke()
                wait_for_prepare()
                root.update()
                self.assertEqual(controller.state.exit_code, 3)
                self.assertTrue(listboxes[1].size() > 0)
                buttons["手动删除选中段"].invoke()
                root.update()
                buttons["重新核验"].invoke()
                wait_for_prepare()
                root.update()
                self.assertEqual(controller.state.exit_code, 0)
                buttons["复制已验快照"].invoke()
                buttons["另存已验文件"].invoke()
                root.update()
                self.assertTrue(target.is_file())
                self.assertEqual(target.read_bytes(), clipboard.writes[-1].encode("utf-8"))
                external = audit_candidate(
                    controller.session.sources,
                    target.read_bytes(),
                    question=controller.session.question,
                    allowed_basenames={"client.py"},
                    manual_annotations=controller.session._manual_annotations,
                    synthetic_demo=False,
                )
                self.assertEqual(external.exit_code, 0)
            finally:
                try:
                    controller.close()
                    root.destroy()
                except Exception:
                    pass

    def test_required_terminal_diagnostic_cannot_be_deleted_to_fake_pass(self):
        controller = DesktopAppController(_Clipboard())
        raw = "status=504 error=TimeoutError line=42\n"
        controller.add_pasted_source(raw, declared_kind=InputKind.TERMINAL_TEXT)
        self.assertEqual(controller.run_prepare_sync().exit_code, 0)
        controller.add_manual_removal(source=1, record=1, line=1, start=0, end=len(raw.rstrip("\n")))
        self.assertEqual(controller.run_prepare_sync().exit_code, 3)
        self.assertFalse(controller.state.can_copy)

    def test_headless_smoke_still_reports_non_real_evidence(self):
        smoke = run_headless_double_smoke()
        self.assertTrue(smoke["ok"])
        self.assertFalse(smoke["counts_as_real_machine_evidence"])
        self.assertEqual(smoke["clipboard_reads"], 0)


if __name__ == "__main__":
    unittest.main()
