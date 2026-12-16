"""Tests for V2-04-04: desktop real-service controller, manual review, and revision gating."""

from __future__ import annotations

from pathlib import Path
import threading
import unittest

from traceveil.v2.contracts import (
    ContractError,
    FindingCategory,
    InputKind,
    Location,
    PolicyAction,
    TextSpan,
)
from traceveil.v2.demo_sample import BUNDLED_CASE504_DIR, DEMO_QUESTION
from traceveil.v2.desktop_app import (
    DesktopAppController,
    DesktopViewState,
    create_tk_desktop_app,
)
from traceveil.v2.ingest import file_input, paste_input, read_sources
from traceveil.v2.policy import ManualAnnotation
from traceveil.v2.service import prepare_candidate


class _FakeClipboard:
    def __init__(self) -> None:
        self.writes: list[str] = []

    def write_text(self, text: str) -> None:
        self.writes.append(text)


class _FakeFilePicker:
    def __init__(self, paths: list[Path]) -> None:
        self.paths = paths
        self.calls = 0

    def pick_files(self) -> list[Path]:
        self.calls += 1
        return list(self.paths)


class _SpyView:
    def __init__(self) -> None:
        self.states: list[DesktopViewState] = []

    def render(self, state: DesktopViewState) -> None:
        self.states.append(state)


class V20404DesktopAppTests(unittest.TestCase):
    def test_v2_04_04_controller_matches_core_service_exit_codes_for_demo_and_paste(self):
        clip = _FakeClipboard()
        picker = _FakeFilePicker([BUNDLED_CASE504_DIR / "gateway.jsonl", BUNDLED_CASE504_DIR / "app.jsonl"])
        ctrl = DesktopAppController(clip, file_picker=picker)
        # Zero clipboard reads/writes and zero file-picker calls on startup!
        self.assertEqual(picker.calls, 0)
        self.assertEqual(clip.writes, [])
        self.assertFalse(ctrl.state.can_copy)

        # 1. Synthetic 504 demo runs through the exact same PrepareSession as core service!
        ctrl.load_demo(run_verify=True)
        core_sources = read_sources(
            [
                file_input(BUNDLED_CASE504_DIR / "gateway.jsonl", declared_kind=InputKind.REQUEST_JSONL),
                file_input(BUNDLED_CASE504_DIR / "app.jsonl", declared_kind=InputKind.REQUEST_JSONL),
            ],
            question=DEMO_QUESTION,
        )
        core_out = prepare_candidate(
            core_sources,
            question=DEMO_QUESTION,
            allowed_basenames={"client.py"},
            synthetic_demo=True,
        )
        self.assertEqual(ctrl.state.exit_code, core_out.exit_code)
        self.assertEqual(ctrl.state.exit_code, 0)
        self.assertTrue(ctrl.state.can_copy)
        # Raw source text stays hidden by default until explicitly requested on demand.
        self.assertNotIn("DEMO_ONLY_NOT_A_CREDENTIAL", ctrl.state.active_raw_text)
        ctrl.set_raw_view_visible(True)
        self.assertIn("DEMO_ONLY_NOT_A_CREDENTIAL", ctrl.state.active_raw_text)
        self.assertTrue(ctrl.state.can_copy)

        # 2. Pasted terminal sample with unknown prose matches core service exit 3, then manual removal -> exit 0!
        ctrl.clear()
        term_text = "status=504 error=TimeoutError line=42\nSYNTH_UNKNOWN_DESKTOP_NOTE\n"
        ctrl.add_pasted_source(term_text, declared_kind=InputKind.TERMINAL_TEXT)
        self.assertFalse(ctrl.state.can_copy)
        ctrl.run_prepare_sync()
        core_term_out = prepare_candidate(
            read_sources([paste_input(term_text, declared_kind=InputKind.TERMINAL_TEXT)])
        )
        self.assertEqual(ctrl.state.exit_code, core_term_out.exit_code)
        self.assertEqual(ctrl.state.exit_code, 3)
        self.assertFalse(ctrl.state.can_copy)
        # Actionable unsupported segment provides coordinates and guidance!
        uncovered = [i for i in ctrl.state.actionable_issues if i.can_manual_remove]
        self.assertTrue(uncovered)
        item = uncovered[0]
        assert item.source is not None and item.record is not None and item.line is not None
        assert item.span_start is not None and item.span_end is not None

        # High-risk items CANNOT be ignored / marked KEEP!
        with self.assertRaises(ContractError) as ctx:
            ctrl.add_manual_annotation(
                ManualAnnotation(
                    location=Location(source=1, record=1, line=1, span=TextSpan(0, 5)),
                    action=PolicyAction.KEEP,
                    category=FindingCategory.CREDENTIAL,
                )
            )
        self.assertEqual(ctx.exception.code, "high_risk_keep_forbidden")

        # Manually deleting the uncovered span and re-verifying transitions cleanly to exit 0!
        ctrl.add_manual_removal(
            source=item.source,
            record=item.record,
            line=item.line,
            start=item.span_start,
            end=item.span_end,
        )
        ctrl.run_prepare_sync()
        self.assertEqual(ctrl.state.exit_code, 0)
        self.assertTrue(ctrl.state.can_copy)
        self.assertNotIn("SYNTH_UNKNOWN_DESKTOP_NOTE", ctrl.state.preview_text)

    def test_v2_04_04_out_of_order_requests_edit_title_delete_source_and_close_never_show_stale_verdict(self):
        clip = _FakeClipboard()
        spy = _SpyView()
        ctrl = DesktopAppController(clip, view=spy)

        # Round 1: clean demo -> begin task A (do NOT apply yet!).
        ctrl.load_demo(run_verify=False)
        tok1, worker1 = ctrl.begin_prepare_task()
        outcome1 = worker1()
        self.assertEqual(outcome1.exit_code, 0)

        # Before round 1 returns, user edits title -> immediately revokes approval and increments revision!
        ctrl.edit_question("Changed question mid-flight")
        self.assertFalse(ctrl.state.can_copy)

        # Round 2: user deletes source 2 (breaking 504 app source) and runs task B -> exit 3!
        ctrl.remove_source(1)
        tok2, worker2 = ctrl.begin_prepare_task()
        outcome2 = worker2()
        self.assertEqual(outcome2.exit_code, 3)
        self.assertTrue(ctrl.apply_prepare_result(tok2, outcome2))
        self.assertEqual(ctrl.state.exit_code, 3)
        self.assertFalse(ctrl.state.can_copy)

        # Now stale Round 1 (exit 0) finishes OUT OF ORDER -> MUST be rejected!
        self.assertFalse(ctrl.apply_prepare_result(tok1, outcome1))
        self.assertEqual(ctrl.state.exit_code, 3)
        self.assertFalse(ctrl.state.can_copy)
        self.assertFalse(ctrl.copy_verified_snapshot())
        self.assertEqual(clip.writes, [])

        # Real background worker thread completion before close -> delivers cleanly!
        done = threading.Event()
        class _EventDispatcher:
            def dispatch(self, cb):
                cb()
                done.set()

        ctrl_async = DesktopAppController(clip, view=spy, dispatcher=_EventDispatcher())
        ctrl_async.load_demo(run_verify=False)
        t = ctrl_async.run_prepare_async()
        t.join(timeout=5.0)
        self.assertTrue(done.wait(timeout=5.0))
        self.assertEqual(ctrl_async.state.exit_code, 0)
        self.assertTrue(ctrl_async.state.can_copy)

        # Window close drops any late worker completion without rendering!
        tok_late, worker_late = ctrl_async.begin_prepare_task()
        late_outcome = worker_late()
        renders_before_close = len(spy.states)
        ctrl_async.close()
        self.assertFalse(ctrl_async.apply_prepare_result(tok_late, late_outcome))
        self.assertEqual(len(spy.states), renders_before_close)
        self.assertFalse(ctrl_async.copy_verified_snapshot())

    def test_v2_04_04_real_tk_window_smoke_with_fake_clipboard(self):
        try:
            import tkinter as tk
        except Exception as exc:  # pragma: no cover
            self.skipTest(f"tkinter unavailable: {exc}")

        clip = _FakeClipboard()
        try:
            root, ctrl = create_tk_desktop_app(clipboard=clip, withdraw=True)
        except tk.TclError as exc:  # pragma: no cover
            self.skipTest(f"headless display unavailable: {exc}")

        try:
            self.assertFalse(ctrl.state.can_copy)
            ctrl.load_demo(run_verify=True)
            root.update_idletasks()
            self.assertTrue(ctrl.state.can_copy)
            self.assertTrue(ctrl.copy_verified_snapshot())
            self.assertEqual(len(clip.writes), 1)
            ctrl.edit_question("Edited in Tk")
            root.update_idletasks()
            self.assertFalse(ctrl.state.can_copy)
            ctrl.close()
        finally:
            try:
                root.destroy()
            except Exception:
                pass


if __name__ == "__main__":
    unittest.main()
