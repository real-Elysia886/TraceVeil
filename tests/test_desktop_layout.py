"""Actual Tk geometry, review details and intentional multi-source pastes."""

from pathlib import Path
from tempfile import TemporaryDirectory
import time
import unittest
from unittest.mock import patch

from traceveil.v2.contracts import InputKind
from traceveil.v2.desktop_app import create_tk_desktop_app
from traceveil.v2.desktop_bundle import _NoReadGuardClipboard
from traceveil.v2.desktop_layout import fit_window


class SizingTests(unittest.TestCase):
    def test_larger_type_increases_bounds_without_exceeding_screen(self):
        from unittest.mock import Mock
        window = Mock()
        window.winfo_screenwidth.return_value = 1366
        window.winfo_screenheight.return_value = 768
        for dpi in (96, 120, 144, 192):
            window.winfo_fpixels.return_value = dpi
            fit_window(window, (1040, 680), (830, 520))
            mw, mh = window.minsize.call_args.args
            w, h = map(int, window.geometry.call_args.args[0].split('x'))
            self.assertTrue(830 <= mw <= w < 1366)
            self.assertTrue(520 <= mh <= h <= 676)
            self.assertEqual(mw > 830, dpi > 96)


class DesktopLayoutTests(unittest.TestCase):
    def setUp(self):
        try:
            import tkinter as tk
        except ImportError:
            self.skipTest('Tk unavailable')
        self.clipboard = _NoReadGuardClipboard()
        try:
            self.root, self.app = create_tk_desktop_app(clipboard=self.clipboard, withdraw=True)
        except tk.TclError:
            self.skipTest('Tk display unavailable')
        self.addCleanup(self.root.destroy)
        self.view = self.app._view
        self.root.update()

    def test_verdict_and_notice_visible_in_short_window_with_and_without_issues(self):
        root, v = self.root, self.view
        root.attributes('-alpha', 0)
        root.deiconify()
        for geometry in ('1040x680', '900x600', '830x520', '1280x720'):
            root.geometry(geometry + '+0+0')
            for review in (False, True):
                self.app.load_demo()
                if review:
                    self.app.clear()
                    self.app.add_pasted_source('status=504 error=TimeoutError line=42\nUNKNOWN_NOTE_LINE2\n',
                                               declared_kind=InputKind.TERMINAL_TEXT)
                    self.app.run_prepare_sync()
                root.update()
                self.assertEqual(bool(v.review_list.winfo_ismapped()), review)
                if review:
                    self.assertGreater(v.review_list.size(), 0)
                else:
                    self.assertTrue(all('通过' in label.cget('text') for label in v.check_labels))
                for item in (*v.check_labels, v._notice, v.source_text, v.preview_text, v.save_btn, v.brief_btn,
                             v.paste_btn, v.copy_btn, v.retry_btn, v.details_btn):
                    with self.subTest(geometry=geometry, kind=item.winfo_class(), review=review):
                        self.assertTrue(item.winfo_ismapped())
                        self.assertGreater(item.winfo_height(), 10)
                        bottom = item.winfo_rooty() - root.winfo_rooty() + item.winfo_height()
                        self.assertLessEqual(bottom, root.winfo_height())
                        if item is v._notice:
                            self.assertGreaterEqual(item.winfo_height(), item.winfo_reqheight())

    def test_details_and_status_expire_when_question_changes(self):
        self.app.load_demo()
        v = self.view
        self.assertIn('42', v.clue_var.get())
        v.details_btn.invoke()
        details = v._details
        details.withdraw()
        self.assertTrue(details.winfo_exists())
        self.app.edit_question('new')
        self.assertFalse(details.winfo_exists())
        self.assertNotIn('42', v.clue_var.get())
        self.assertTrue(all('未核验' in var.get() for var in (v.privacy_var, v.utility_var, v.coverage_var)))
        self.assertFalse(self.clipboard.writes)

    def _draft(self, text=''):
        self.view.paste_btn.invoke()
        draft = self.view._draft
        draft.window.withdraw()
        self.assertEqual(draft.text.get('1.0', 'end-1c'), '')
        draft.text.insert('1.0', text)
        return draft

    def test_pastes_are_separate_and_hidden_until_explicitly_revealed(self):
        v = self.view
        first = '{"request_id":"private_gateway","status":504}\n'
        second = '{"req":"private_gateway","event":"TimeoutError","line":42}\n'
        self.app.load_demo()
        old = self.app.active_snapshot
        self._draft('do not add').close()
        self.assertIs(old, self.app.active_snapshot)
        self._draft(first).confirm.invoke()
        self.assertFalse(self.app.session.synthetic_demo)
        self.assertIsNone(self.app.active_snapshot)
        self.assertEqual(self.app.state.source_kinds, (InputKind.REQUEST_JSONL,))
        self.assertFalse(self.app.state.raw_view_visible)
        self._draft(second).confirm.invoke()
        self.assertFalse(self.app.state.raw_view_visible)
        self.assertNotIn('private_gateway', v.source_text.get('1.0', 'end-1c'))
        self.assertEqual([s.raw_text for s in self.app.session.sources], [first, second])
        self.assertTrue(self.app.run_prepare_sync().approved)
        v.brief_btn.invoke()
        brief = v._brief
        brief.window.withdraw()
        limit = time.monotonic()+5
        while not brief.preview.payload and time.monotonic() < limit:
            self.root.update()
            time.sleep(.01)
        self.assertIn(b'| S1#1 | S2#1 |', brief.preview.payload)
        self.assertNotIn(b'private_gateway', brief.preview.payload)
        self.assertEqual(self.clipboard.read_attempts, 0)
        self.assertFalse(self.clipboard.writes)
        with TemporaryDirectory() as tmp:
            self.assertEqual(brief.preview.save(Path(tmp)/'brief.md'), 'saved')
        self.app.clear()
        self.assertFalse(brief.window.winfo_exists())

    def test_invalid_or_abandoned_pastes_cannot_damage_prior_work(self):
        self.app.load_demo()
        original = self.app.active_snapshot
        draft = self._draft('  ')
        draft.submit()
        self.assertTrue(draft.problem.get())
        with patch('traceveil.v2.desktop_app.MAX_TOTAL_INPUT_BYTES', 8):
            draft.text.insert('end', 'SENSITIVE')
            draft.submit()
            self.assertTrue(draft.current)
            self.assertNotIn('SENSITIVE', draft.problem.get())
        self.assertIs(self.app.active_snapshot, original)
        self.app.clear()
        self.assertFalse(draft.window.winfo_exists())
        draft.submit()
        self.assertFalse(self.app.state.source_labels)
        for i in range(5):
            self._draft('status=504 error=TimeoutError line=42').submit()
        self.assertTrue(self.view.paste_btn.instate(['disabled']))
        self.assertEqual(len(self.app.session.sources), 5)
        self.app.remove_source(0)
        self.assertFalse(self.view.paste_btn.instate(['disabled']))
        self.assertEqual(self.clipboard.read_attempts, 0)
