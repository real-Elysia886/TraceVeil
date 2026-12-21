"""Real Tk widget regression tests for V21-01-01.

All clipboard activity is intercepted in memory.  These tests never read or write
the operating system clipboard.
"""

from __future__ import annotations

import time
import unittest

from traceveil.v2.contracts import MAX_LINE_BYTES
from traceveil.v2.desktop_app import create_tk_desktop_app


class _MemoryClipboard:
    def __init__(self) -> None:
        self.writes: list[str] = []
        self.read_attempts = 0

    def write_text(self, text: str) -> None:
        self.writes.append(text)

    def read_text(self) -> str:
        self.read_attempts += 1
        raise AssertionError("clipboard reads are forbidden in this test")


def _walk(widget):
    for child in widget.winfo_children():
        yield child
        yield from _walk(child)


class V210101DesktopTests(unittest.TestCase):
    def _open(self):
        try:
            import tkinter as tk
        except ImportError as exc:
            self.skipTest(f"Tk display is unavailable: {exc}")
        clipboard = _MemoryClipboard()
        try:
            root, controller = create_tk_desktop_app(clipboard=clipboard, withdraw=True)
        except tk.TclError as exc:
            self.skipTest(f"Tk display is unavailable: {exc}")
        root.update()
        widgets = list(_walk(root))
        buttons = {w.cget("text"): w for w in widgets if w.winfo_class() == "TButton"}
        source = next(w for w in widgets if w.winfo_class() == "Text")
        preview = [w for w in widgets if w.winfo_class() == "Text"][1]
        question = next(w for w in widgets if w.winfo_class() == "TEntry")
        return tk, root, controller, clipboard, buttons, source, preview, question

    def _close(self, root, controller):
        controller.close()
        try:
            root.destroy()
        except Exception:
            pass

    def test_real_question_edit_revokes_old_snapshot_and_preview_is_read_only(self):
        tk, root, controller, clipboard, buttons, source, preview, question = self._open()
        try:
            self.assertEqual(clipboard.read_attempts, 0)
            buttons["加载 504 合成示例"].invoke()
            root.update()
            self.assertTrue(controller.state.can_copy)
            prior_revision = controller.state.input_revision
            prior_preview = preview.get("1.0", "end-1c")
            self.assertTrue(prior_preview)

            question.insert("end", " changed")
            root.update()
            self.assertGreater(controller.state.input_revision, prior_revision)
            self.assertFalse(controller.state.can_copy)
            self.assertFalse(controller.state.can_save)
            self.assertEqual(controller.state.preview_text, "")
            self.assertEqual(preview.get("1.0", "end-1c"), "")
            self.assertTrue(buttons["复制已验快照"].instate(["disabled"]))

            preview.insert("end", "forged")
            root.update()
            self.assertEqual(preview.get("1.0", "end-1c"), "")
            self.assertNotEqual(preview.get("1.0", "end-1c"), prior_preview)

            buttons["复制已验快照"].invoke()
            root.update()
            self.assertEqual(clipboard.writes, [])
        finally:
            self._close(root, controller)

    def test_empty_window_accepts_live_source_edits_and_edits_never_copy_stale_text(self):
        _, root, controller, clipboard, buttons, source, preview, question = self._open()
        try:
            self.assertEqual(clipboard.read_attempts, 0)
            self.assertEqual(controller.state.source_labels, ())
            source.insert("1.0", "status=500 error=ValueError line=19")
            root.update()
            self.assertEqual(len(controller.state.source_labels), 1)
            self.assertEqual(controller.state.active_raw_text, "status=500 error=ValueError line=19")
            self.assertFalse(controller.state.can_copy)
            self.assertFalse(controller.state.can_save)
            self.assertEqual(controller.state.preview_text, "")

            source.delete("1.0", "end")
            root.update()
            self.assertEqual(len(controller.state.source_labels), 1)
            self.assertEqual(controller.state.active_raw_text, "")
            self.assertFalse(controller.state.can_copy)

            buttons["加载 504 合成示例"].invoke()
            root.update()
            self.assertTrue(controller.state.can_copy)
            if controller.state.raw_view_visible:
                buttons["按需查看/隐藏原文"].invoke()
                root.update()
                self.assertEqual(str(source.cget("state")), "disabled")
            buttons["按需查看/隐藏原文"].invoke()
            root.update()
            self.assertEqual(str(source.cget("state")), "normal")
            source.insert("end", "\nstatus=500 error=ValueError line=19")
            root.update()
            self.assertFalse(controller.state.can_copy)
            self.assertFalse(controller.state.can_save)
            self.assertEqual(controller.state.preview_text, "")
            self.assertTrue(buttons["复制已验快照"].instate(["disabled"]))
            buttons["复制已验快照"].invoke()
            root.update()
            self.assertEqual(clipboard.writes, [])
        finally:
            self._close(root, controller)

    def test_invalid_and_cleared_raw_edits_revoke_an_approved_snapshot(self):
        _, root, controller, clipboard, buttons, source, preview, question = self._open()
        try:
            buttons["加载 504 合成示例"].invoke()
            root.update()
            self.assertTrue(controller.state.can_copy)
            buttons["按需查看/隐藏原文"].invoke()
            root.update()
            self.assertEqual(str(source.cget("state")), "normal")

            source.insert("end", "\n" + ("X" * (MAX_LINE_BYTES + 1)))
            root.update()
            self.assertFalse(controller.state.can_copy)
            self.assertFalse(controller.state.can_save)
            self.assertIsNone(controller.active_snapshot)
            self.assertEqual(controller.state.preview_text, "")
            self.assertIn("内容无效", controller.state.status_banner)
            buttons["复制已验快照"].invoke()
            root.update()
            self.assertEqual(clipboard.writes, [])

            source.delete("1.0", "end")
            root.update()
            self.assertFalse(controller.state.can_copy)
            self.assertFalse(controller.state.can_save)
            self.assertEqual(controller.state.active_raw_text, "")
            self.assertEqual(preview.get("1.0", "end-1c"), "")
            buttons["复制已验快照"].invoke()
            root.update()
            self.assertEqual(clipboard.writes, [])
        finally:
            self._close(root, controller)

    def test_reverification_copies_only_new_snapshot_and_late_result_cannot_restore_old_one(self):
        _, root, controller, clipboard, buttons, source, preview, question = self._open()
        try:
            buttons["加载 504 合成示例"].invoke()
            root.update()
            old_snapshot = controller.active_snapshot
            self.assertIsNotNone(old_snapshot)

            old_token, old_worker = controller.begin_prepare_task()
            old_outcome = old_worker()
            original_question = question.get()
            question.delete(0, "end")
            question.insert(0, original_question)
            root.update()
            self.assertFalse(controller.state.can_copy)
            self.assertFalse(controller.apply_prepare_result(old_token, old_outcome))
            self.assertFalse(controller.state.can_copy)

            buttons["重新核验"].invoke()
            deadline = time.monotonic() + 10

            def _wait_for_prepare() -> None:
                if not controller.state.busy or time.monotonic() >= deadline:
                    root.quit()
                else:
                    root.after(10, _wait_for_prepare)

            root.after(10, _wait_for_prepare)
            root.mainloop()
            self.assertTrue(controller.state.can_copy)
            self.assertIsNot(controller.active_snapshot, old_snapshot)
            expected = controller.active_snapshot.payload_bytes
            self.assertIn(original_question.encode("utf-8"), expected)
            buttons["复制已验快照"].invoke()
            root.update()
            self.assertEqual(len(clipboard.writes), 1)
            self.assertEqual(clipboard.writes[0].encode("utf-8"), expected)
            self.assertEqual(preview.get("1.0", "end-1c").encode("utf-8"), expected)

            buttons["清空"].invoke()
            root.update()
            self.assertFalse(controller.state.can_copy)
            self.assertFalse(controller.state.can_save)
            self.assertEqual(controller.state.preview_text, "")
            self.assertEqual(preview.get("1.0", "end-1c"), "")
            self.assertEqual(len(clipboard.writes), 1)
        finally:
            self._close(root, controller)


if __name__ == "__main__":
    unittest.main()
