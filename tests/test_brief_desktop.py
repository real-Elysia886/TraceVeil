"""Revision safety and real widget tests for the optional brief workbench."""

from pathlib import Path
import tempfile
import time
import unittest
from unittest.mock import patch

from traceveil.v2.desktop_app import DesktopAppController, create_tk_desktop_app
from traceveil.v2.contracts import InputKind


GROUPED = Path(__file__).resolve().parents[1] / 'examples/grouped_http'


def _load_grouped(controller):
    controller.clear()
    for service in ('alpha', 'beta'):
        for role in ('gateway', 'app'):
            raw = (GROUPED / f'{service}-{role}.jsonl').read_text(encoding='utf-8')
            controller.add_pasted_source(raw, declared_kind=InputKind.REQUEST_JSONL)
    controller.set_http_status(502)


class _Clipboard:
    def __init__(self):
        self.writes = []

    def write_text(self, text):
        self.writes.append(text)


class _Queue:
    def __init__(self):
        self.callbacks = []

    def dispatch(self, callback):
        self.callbacks.append(callback)


class DesktopBriefTests(unittest.TestCase):
    def setUp(self):
        self.clip = _Clipboard()
        self.controller = DesktopAppController(self.clip)
        self.controller.load_demo(run_verify=False)
        self.queue = _Queue()
        self.results = []

    def prepare(self, preview, lang='zh', **kwargs):
        thread = preview.start(lang, self.queue, self.results.append, **kwargs)
        thread.join(10)
        self.assertFalse(thread.is_alive())
        return self.queue.callbacks.pop()

    def test_late_worker_after_change_cannot_revive_a_brief(self):
        preview = self.controller.brief_preview()
        finish = self.prepare(preview)
        self.controller.edit_question('private title')
        finish()
        self.assertIsNone(preview.payload)
        self.assertEqual(self.results[-1].issue.code, 'brief_stale')
        self.assertEqual(preview.copy(), 'brief_stale')
        self.assertFalse(self.clip.writes)

    def test_latest_language_and_current_policy_only(self):
        preview = self.controller.brief_preview()
        older = self.prepare(preview)
        current = self.prepare(preview, 'en')
        current()
        older()
        self.assertEqual(len(self.results), 1)
        self.assertIn(b'diagnostic brief', preview.payload)
        self.assertEqual(preview.copy(), 'copied')
        self.assertEqual(self.clip.writes[0].encode(), preview.payload)
        self.controller.set_http_status(502)
        self.assertEqual(preview.copy(), 'brief_stale')
        self.assertEqual(len(self.clip.writes), 1)

    def test_output_identity_and_disk_recheck(self):
        with tempfile.TemporaryDirectory() as root:
            target = Path(root) / 'brief.md'
            preview = self.controller.brief_preview()
            self.prepare(preview)()
            self.assertEqual(preview.save(target), 'saved')
            self.assertEqual(target.read_bytes(), preview.payload)
            self.assertEqual(preview.save(target), 'output_exists')
            self.prepare(preview, candidate=target)()
            self.assertEqual(self.results[-1].exit_code, 0)
            self.assertIsNone(preview.payload)
            target.write_bytes(target.read_bytes().replace(b'42', b'88'))
            self.prepare(preview, candidate=target)()
            self.assertEqual(self.results[-1].exit_code, 1)
            self.assertIsNone(preview.payload)
            self.controller.clear()
            self.assertEqual(preview.save(target), 'brief_stale')

    def test_cannot_ignore_local_policy_or_invalid_query(self):
        self.controller.session.set_policy(source_scopes={1: 'private'})
        self.prepare(self.controller.brief_preview())()
        self.assertEqual(self.results[-1].issue.code, 'brief_unsupported_policy')
        self.controller.set_http_status('five')
        self.prepare(self.controller.brief_preview())()
        self.assertEqual(self.results[-1].issue.code, 'brief_invalid_input')
        self.controller.clear()
        self.controller.add_pasted_source('x', declared_kind=InputKind.TERMINAL_TEXT)
        self.prepare(self.controller.brief_preview())()
        self.assertEqual(self.results[-1].issue.code, 'incompatible_query_fields')

    def test_layout_selection_invalidates_grants_and_never_falls_back(self):
        _load_grouped(self.controller)
        preview = self.controller.brief_preview()
        self.assertTrue(preview.supports_layout)
        self.prepare(preview, layout_path=GROUPED / 'layout.json')()
        self.assertEqual(self.results[-1].answer_count, 3)
        self.assertIn('S4 → 组2', preview.layout_summary)
        self.assertIn(b'S4#1', preview.payload)
        old = self.prepare(preview, 'en')
        failed = self.prepare(preview, layout_path=GROUPED / 'missing.json')
        self.assertIsNone(preview.payload)
        self.assertEqual(preview.copy(), 'brief_stale')
        old()
        failed()
        self.assertEqual(self.results[-1].issue.code, 'http_layout_read_error')
        self.assertNotIn('missing', preview.layout_summary)
        self.prepare(preview)()
        self.assertEqual(self.results[-1].issue.code, 'invalid_http_layout')
        self.assertIsNone(preview.payload)
        late = self.prepare(preview, layout_path=GROUPED / 'layout.json')
        preview.reset_layout()
        late()
        self.assertIsNone(preview.payload)
        self.assertIn('默认字段', preview.layout_summary)
        self.prepare(preview)()
        self.assertNotEqual(self.results[-1].exit_code, 0)

    def test_layout_is_a_snapshot_and_is_reused_by_disk_verification(self):
        with tempfile.TemporaryDirectory() as path:
            saved = Path(path) / 'case.md'
            cfg = Path(path) / 'private.json'
            cfg.write_bytes((GROUPED / 'layout.json').read_bytes())
            _load_grouped(self.controller)
            preview = self.controller.brief_preview()
            self.prepare(preview, layout_path=cfg)()
            self.assertEqual(preview.save(cfg), 'output_is_input')
            self.assertEqual(preview.save(saved), 'saved')
            cfg.write_bytes(b'{}')
            self.prepare(preview, candidate=saved)()
            self.assertEqual(self.results[-1].exit_code, 0)
            self.assertIsNone(preview.payload)
            self.prepare(preview, layout_path=cfg)()
            self.assertEqual(self.results[-1].issue.code, 'invalid_http_layout')
            self.assertIsNone(preview.payload)
            self.assertIsNone(self.controller.brief_preview().payload)

    def test_real_dialog_loads_grouped_layout_rechecks_and_resets(self):
        try:
            import tkinter as tk
        except ImportError:
            self.skipTest('Tk unavailable')
        try:
            root, controller = create_tk_desktop_app(withdraw=True, clipboard=self.clip)
        except tk.TclError:
            self.skipTest('Tk display unavailable')
        self.addCleanup(root.destroy)
        _load_grouped(controller)
        controller._view.brief_btn.invoke()
        dialog = controller._view._brief
        dialog.window.withdraw()

        def wait_ready():
            limit = time.monotonic() + 5
            while str(dialog.refresh_btn['state']) == 'disabled' and time.monotonic() < limit:
                root.update()
                time.sleep(.01)
            self.assertEqual(str(dialog.refresh_btn['state']), 'normal')

        wait_ready()
        self.assertEqual(str(dialog.save_btn['state']), 'disabled')
        with patch('tkinter.filedialog.askopenfilename', return_value=str(GROUPED / 'layout.json')):
            dialog.layout_btn.invoke()
        wait_ready()
        self.assertIn('3 条答案', dialog.message.get())
        self.assertIn('S4 → 组2', dialog.layout_label.get())
        self.assertEqual(str(dialog.save_btn['state']), 'normal')
        dialog.default_btn.invoke()
        self.assertEqual(str(dialog.save_btn['state']), 'disabled')
        self.assertEqual(dialog.text.get('1.0', 'end-1c'), '')
        wait_ready()
        self.assertEqual(str(dialog.copy_btn['state']), 'disabled')
        self.assertEqual(self.clip.writes, [])
        dialog.close()

    def test_close_discards_queued_replies(self):
        preview = self.controller.brief_preview()
        apply = self.prepare(preview)
        preview.close()
        apply()
        self.assertFalse(self.results)
        self.assertIsNone(preview.payload)

    def test_real_buttons_preview_copy_save_and_revoke(self):
        try:
            import tkinter as tk
        except ImportError:
            self.skipTest('Tk unavailable')
        with tempfile.TemporaryDirectory() as rootdir:
            out = Path(rootdir) / 'issue.md'
            try:
                root, app = create_tk_desktop_app(withdraw=True, clipboard=self.clip, save_picker=lambda: out)
            except tk.TclError:
                self.skipTest('Tk display unavailable')
            self.addCleanup(root.destroy)
            self.assertEqual(str(app._view.brief_btn['state']), 'disabled')
            app.load_demo(run_verify=False)
            app._view.brief_btn.invoke()
            dialog = app._view._brief
            dialog.window.withdraw()
            deadline = time.monotonic() + 5
            while dialog.preview.payload is None and time.monotonic() < deadline:
                root.update()
                time.sleep(.01)
            self.assertIsNotNone(dialog.preview.payload, dialog.detail.get())
            dialog.copy_btn.invoke()
            dialog.save_btn.invoke()
            self.assertEqual(self.clip.writes, [dialog.text.get('1.0', 'end-1c')])
            self.assertEqual(out.read_bytes(), self.clip.writes[0].encode())
            self.assertNotIn('r-17', self.clip.writes[0])
            app.edit_question('change')
            root.update()
            self.assertFalse(dialog.window.winfo_exists())
            self.assertIsNone(dialog.preview.payload)


    def test_reply_callbacks_require_same_edit_language_and_revision(self):
        data = (b'| HTTP | Event | Line | Requests | Evidence |\n| --- | --- | --- | --- | --- |\n'
                b'| 504 | TimeoutError | 42 | 1 | S1#1->S2#1 |\n')
        preview = self.controller.brief_preview()
        verified = []

        def run(reply=data):
            thread = preview.start_reply(reply, self.queue, verified.append)
            self.assertIsNotNone(thread)
            thread.join(5)
            self.assertFalse(thread.is_alive())
            return self.queue.callbacks.pop()

        self.assertIsNone(preview.start_reply(data, self.queue, verified.append))
        self.prepare(preview, ask_table=True)()
        stale = run()
        preview.cancel_reply()
        stale()
        self.assertFalse(verified)
        stale = run(data + b'example')
        latest = run()
        latest()
        stale()
        self.assertEqual([r.reason for r in verified], ['reply_verified'])
        stale = run()
        self.prepare(preview, 'en')()
        stale()
        stale = run()
        self.controller.edit_question('new title')
        stale()
        self.assertFalse(preview.can_check_reply)
        self.assertEqual(len(verified), 1)
        self.assertFalse(self.clip.writes)

    def test_reply_against_disk_snapshot_with_grouped_layout_grants_no_copy(self):
        _load_grouped(self.controller)
        preview = self.controller.brief_preview()
        self.prepare(preview, layout_path=GROUPED / 'layout.json', ask_table=True)()
        data = (b'| HTTP | Event | Line | Requests | Evidence |\n| --- | --- | --- | --- | --- |\n'
                b'| 502 | TimeoutError | 42 | 1 | S1#1->S2#1 |\n'
                b'| 502 | ValueError | 88 | 1 | S3#1->S4#1 |\n'
                b'| 502 | ReadTimeout | 43 | 1 | S1#1->S2#2 |\n')
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / 'brief.md'
            self.assertEqual(preview.save(path), 'saved')
            self.prepare(preview, candidate=path, ask_table=True)()
            self.assertTrue(preview.can_check_reply)
            path.write_bytes(b'changed')
            for reply, result in ((data, 'reply_verified'), (data.replace(b'S4#1', b'S2#1'), 'reply_unknown_reference')):
                preview.start_reply(reply, self.queue, self.results.append).join(5)
                self.queue.callbacks.pop()()
                self.assertEqual(self.results[-1].reason, result)
                self.assertEqual(preview.copy(), 'brief_stale')
                self.assertIsNone(preview.payload)
            self.prepare(preview, candidate=path, ask_table=True)()
            self.assertFalse(preview.can_check_reply)
            self.assertFalse(self.clip.writes)

    def test_reply_window_invalidates_results_and_preserves_manual_input(self):
        try:
            import tkinter as tk
        except ImportError:
            self.skipTest('Tk unavailable')
        try:
            root, app = create_tk_desktop_app(withdraw=True, clipboard=self.clip)
        except tk.TclError:
            self.skipTest('Tk display unavailable')
        self.addCleanup(root.destroy)

        def wait_for(predicate):
            deadline = time.monotonic() + 5
            while not predicate() and time.monotonic() < deadline:
                root.update()
                time.sleep(.01)
            self.assertTrue(predicate())

        app.load_demo(run_verify=False)
        app._view.brief_btn.invoke()
        dialog = app._view._brief
        dialog.window.withdraw()
        wait_for(lambda: dialog.preview.can_check_reply)
        dialog.table_btn.invoke()
        self.assertEqual(str(dialog.reply_btn['state']), 'disabled')
        wait_for(lambda: dialog.preview.can_check_reply)
        self.assertIn(b'| Evidence |', dialog.preview.payload)
        dialog.reply_btn.invoke()
        child = dialog.reply
        child.window.withdraw()
        self.assertEqual(str(child.check_btn['state']), 'disabled')
        child.correct_btn.invoke()
        correct = child.text.get('1.0', 'end-1c')
        child.check_btn.invoke()
        wait_for(lambda: child.result is not None)
        self.assertEqual(child.result.reason, 'reply_verified')
        child.text.insert('end', 'This is a private answer')
        root.update()
        self.assertIsNone(child.result)
        self.assertEqual(str(child.wrong_btn['state']), 'disabled')
        child.check_btn.invoke()
        wait_for(lambda: child.result is not None)
        self.assertEqual(child.result.reason, 'reply_unverified_text')
        child.replace(correct.ljust(65536) + '\n' + 'secret')
        child.check_btn.invoke()
        wait_for(lambda: child.result is not None)
        self.assertEqual(child.result.reason, 'reply_unreadable')
        child.replace('')
        child.wrong_btn.invoke()
        child.check_btn.invoke()
        wait_for(lambda: child.result is not None)
        self.assertEqual(child.result.reason, 'reply_fact_mismatch')
        self.assertEqual(str(child.text.tag_ranges('issue')[0]), '3.0')
        self.assertIn('S1#1->S2#1', child.message.get())
        self.assertIn('Line', child.detail.get())
        self.assertEqual(child.text.get(*child.text.tag_ranges('issue_cell')), '88')
        child.replace(correct.replace('42', '`77`').replace('TimeoutError', 'OtherEvent'))
        self.assertFalse(child.text.tag_ranges('issue_cell'))
        child.check_btn.invoke()
        wait_for(lambda: child.result is not None)
        cells = child.text.tag_ranges('issue_cell')
        self.assertEqual([child.text.get(a, b) for a, b in zip(cells[::2], cells[1::2])], ['OtherEvent', '`77`'])
        child.text.insert('end', 'edited')
        root.update()
        self.assertFalse(child.text.tag_ranges('issue_cell'))
        self.assertFalse(child.text.tag_ranges('issue'))
        self.assertIsNone(child.result)
        dialog.copy_btn.invoke()
        self.assertEqual([dialog.preview.payload.decode()], self.clip.writes)
        dialog.refresh_btn.invoke()
        self.assertFalse(child.window.winfo_exists())
        self.assertIsNone(child.result)
        wait_for(lambda: dialog.preview.can_check_reply)
        dialog.reply_btn.invoke()
        child = dialog.reply
        child.window.withdraw()
        self.assertEqual(child.text.get('1.0', 'end-1c'), '')
        app.clear()
        root.update()
        self.assertFalse(child.window.winfo_exists())
