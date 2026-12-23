"""Tests for V2-04-04: desktop real-service controller, manual review, and revision gating."""

from __future__ import annotations

from pathlib import Path
import tempfile
import threading
import unittest
from unittest import mock

from traceveil.v2.adapter_jsonl import DEFAULT_REQUEST_CONFIG
from traceveil.v2.contracts import (
    ContractError,
    FindingCategory,
    InputKind,
    LocalDiagnosticQuery,
    Location,
    MAX_LINE_BYTES,
    MAX_TOTAL_INPUT_BYTES,
    PolicyAction,
    QueryKind,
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
from traceveil.v2.service import PrepareSession, prepare_candidate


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
    def test_external_error_invalidates_export_and_cancels_pending_work(self):
        ctrl = DesktopAppController(_FakeClipboard())
        ctrl.load_demo()
        with self.assertRaises(ContractError):
            ctrl.audit_external_candidate(None)
        self.assertIsNone(ctrl.active_snapshot)
        self.assertFalse(ctrl.state.can_save or ctrl.state.can_copy)
        token, worker = ctrl.begin_prepare_task()
        with self.assertRaises(ContractError):
            ctrl.audit_external_candidate(None)
        self.assertFalse(ctrl.apply_prepare_result(token, worker()))
        self.assertFalse(ctrl.state.busy)

    def test_replacement_drops_previous_coordinates_and_source_scope(self):
        ctrl = DesktopAppController(_FakeClipboard())
        ctrl.add_pasted_source("abc\n", declared_kind=InputKind.TERMINAL_TEXT)
        ctrl.add_manual_removal(source=1, record=1, line=1, start=0, end=3)
        ctrl.confirm_field_binding(source_scopes={1: "scope"})
        ctrl.add_pasted_source("other\n", declared_kind=InputKind.TERMINAL_TEXT)
        self.assertEqual(len(ctrl.session.manual_annotations), 1)
        self.assertEqual(ctrl.session.source_scopes, {1: "scope"})
        ctrl.remove_source(0)
        self.assertEqual(ctrl.session.manual_annotations, ())
        self.assertEqual(ctrl.session.source_scopes, {})
        self.assertFalse(ctrl.run_prepare_sync().approved)

    def test_review_valid_title_edit_revokes_approved_snapshot(self):
        ctrl = DesktopAppController(_FakeClipboard())
        ctrl.load_demo()
        self.assertTrue(ctrl.state.can_copy)

        state = ctrl.edit_question("Which request timed out?")

        self.assertFalse(state.can_copy or state.can_save)
        self.assertIsNone(ctrl.active_snapshot)

    def test_review_invalid_title_edit_revokes_snapshot_and_blocks_reverification(self):
        clipboard = _FakeClipboard()
        ctrl = DesktopAppController(clipboard)
        ctrl.load_demo()
        self.assertTrue(ctrl.state.can_copy)

        state = ctrl.edit_question("x" * (MAX_LINE_BYTES + 1))

        self.assertEqual(state.question_error, "line_limit_exceeded")
        self.assertFalse(state.can_copy or state.can_save)
        self.assertEqual(state.preview_text, "")
        self.assertIsNone(ctrl.active_snapshot)
        self.assertFalse(ctrl.copy_verified_snapshot())
        self.assertEqual(ctrl.run_prepare_sync().exit_code, 2)
        self.assertEqual(clipboard.writes, [])

        ctrl.edit_question("Valid question?")
        self.assertEqual(ctrl.run_prepare_sync().exit_code, 0)
        self.assertTrue(ctrl.state.can_copy)

    def test_rejected_combined_input_never_reuses_a_previous_question(self):
        clipboard = _FakeClipboard()
        ctrl = DesktopAppController(clipboard)
        ctrl.load_demo()
        old = ctrl.active_snapshot
        used = sum(source.byte_length for source in ctrl.session.sources)
        draft = ("x" * (MAX_LINE_BYTES - 1) + "\n") + "z" * (MAX_TOTAL_INPUT_BYTES - used - MAX_LINE_BYTES + 1)
        state = ctrl.edit_question(draft)
        self.assertEqual(state.question_text, draft)
        self.assertEqual(state.question_error, "input_limit_exceeded")
        self.assertFalse(ctrl.session.is_snapshot_valid(old))
        self.assertEqual(ctrl.session.prepare_now().exit_code, 2)
        self.assertFalse(ctrl.copy_verified_snapshot())
        with tempfile.TemporaryDirectory() as directory:
            target = Path(directory) / "never-created.md"
            self.assertFalse(ctrl.save_verified_snapshot(target).ok)
            self.assertFalse(target.exists())
        self.assertEqual(clipboard.writes, [])
        ctrl.edit_question("Valid restored title")
        self.assertTrue(ctrl.run_prepare_sync().approved)
        self.assertIn("Valid restored title", ctrl.state.preview_text)

    def test_worker_is_bound_to_original_session_and_captured_inputs(self):
        ctrl = DesktopAppController(_FakeClipboard())
        other = DesktopAppController(_FakeClipboard())
        for controller in (ctrl, other):
            controller.load_demo(run_verify=False)
        first, first_worker = ctrl.begin_prepare_task()
        foreign, foreign_worker = other.begin_prepare_task()
        self.assertEqual(first.run_id, foreign.run_id)
        foreign_outcome = foreign_worker()
        self.assertFalse(ctrl.apply_prepare_result(foreign, foreign_outcome))
        self.assertFalse(ctrl.apply_prepare_result(first, foreign_outcome))
        ctrl.remove_source(1)
        ctrl.confirm_field_binding(request_fields=("rid",))
        ctrl.set_http_status(503)
        earlier = first_worker()
        self.assertTrue(earlier.approved)
        self.assertEqual(earlier.report.metrics.source_count, 2)
        self.assertFalse(ctrl.apply_prepare_result(first, earlier))
        self.assertFalse(ctrl.state.can_copy)

    def test_invalid_query_blocks_the_session_until_the_query_is_fixed(self):
        ctrl = DesktopAppController(_FakeClipboard())
        ctrl.load_demo()
        ctrl.set_http_status("bad")
        self.assertEqual(ctrl.state.query_summary, "查询条件无效")
        ctrl.edit_question("Is this a timeout?")
        self.assertEqual(ctrl.session.prepare_now().exit_code, 2)
        self.assertFalse(ctrl.copy_verified_snapshot())
        ctrl.set_http_status(504)
        self.assertTrue(ctrl.run_prepare_sync().approved)

    def test_direct_session_prepare_and_clear_resynchronize_controller_state(self):
        ctrl = DesktopAppController(_FakeClipboard())
        ctrl.load_demo()
        first = ctrl.active_snapshot
        self.assertTrue(ctrl.state.can_copy)
        outcome = ctrl.session.prepare_now()
        self.assertTrue(outcome.approved)
        self.assertTrue(ctrl.state.can_copy)
        self.assertIs(ctrl.active_snapshot, outcome.snapshot)
        ctrl.session.clear()
        state = ctrl.state
        self.assertEqual(state.source_labels, ())
        self.assertFalse(state.can_copy or state.can_save)
        self.assertIsNone(ctrl.active_snapshot)
        self.assertFalse(ctrl.session.is_snapshot_valid(first))

    def test_direct_session_clear_then_controller_edit_hides_previous_raw_source(self):
        ctrl = DesktopAppController(_FakeClipboard())
        ctrl.load_demo()
        ctrl.set_raw_view_visible(True)
        ctrl.session.clear()

        state = ctrl.edit_question("new question")
        self.assertEqual(state.question_text, "new question")
        self.assertEqual(state.source_labels, ())
        self.assertFalse(state.raw_view_visible)
        self.assertEqual(state.active_raw_text, "")
        self.assertEqual(state.preview_text, "")
        self.assertFalse(state.can_copy or state.can_save)

    def test_empty_session_clear_forgets_query_drafts_before_the_next_edit(self):
        ctrl = DesktopAppController(_FakeClipboard())
        ctrl.set_input_kind(InputKind.REQUEST_JSONL)
        ctrl.set_raw_view_visible(True)
        ctrl.set_allowed_modules("old_module")
        ctrl.set_http_status(503)
        ctrl.set_query_mode(QueryKind.MISSING_MODULE)
        self.assertEqual(ctrl.query.allowed_modules, {"old_module"})

        ctrl.session.clear()
        state = ctrl.set_query_mode(QueryKind.MISSING_MODULE)
        self.assertEqual(ctrl.query.allowed_modules, frozenset())
        self.assertEqual(state.modules_input_text, "")
        self.assertEqual(state.status_input_text, "504")
        self.assertIs(state.input_kind, InputKind.UNKNOWN)
        self.assertFalse(state.raw_view_visible)

    def test_same_size_session_replacement_hides_raw_text_and_keeps_only_current_paths(self):
        with tempfile.TemporaryDirectory() as directory:
            paths = [Path(directory) / name for name in ("a.txt", "b.txt")]
            for path in paths:
                path.write_text("status=504 error=Timeout line=42\n", encoding="utf-8")
            ctrl = DesktopAppController(_FakeClipboard(), file_picker=_FakeFilePicker(paths))
            ctrl.select_explicit_files(declared_kinds=[InputKind.TERMINAL_TEXT])
            ctrl.set_raw_view_visible(True)
            replacement, = read_sources([
                paste_input("status=503 error=Other line=77\n", declared_kind=InputKind.TERMINAL_TEXT),
            ])
            ctrl.session.set_sources((replacement, ctrl.session.sources[1]))

            state = ctrl.state
            self.assertEqual(state.source_labels, (replacement.label, "已选来源 2"))
            self.assertFalse(state.raw_view_visible)
            self.assertNotIn("Other", state.active_raw_text)
            self.assertNotIn("Timeout", state.active_raw_text)
            self.assertEqual(ctrl.set_raw_view_visible(True).active_raw_text, replacement.raw_text)
            self.assertTrue(ctrl.run_prepare_sync().approved)
            self.assertEqual(ctrl.save_verified_snapshot(paths[1]).code, "output_is_input")
            self.assertEqual(ctrl.save_verified_snapshot(paths[0]).code, "output_exists")

    def test_direct_session_query_updates_controls_and_preserves_invalid_drafts(self):
        ctrl = DesktopAppController(_FakeClipboard())
        ctrl.session.set_query(LocalDiagnosticQuery(QueryKind.HTTP_STATUS, status_filter=503))
        self.assertEqual(ctrl.state.status_input_text, "503")
        self.assertEqual(ctrl.set_http_status("bad").status_input_text, "bad")
        ctrl.session.set_query(LocalDiagnosticQuery(QueryKind.MISSING_MODULE, allowed_modules=frozenset({"pkg"})))
        self.assertEqual(ctrl.state.modules_input_text, "pkg")
        self.assertEqual(ctrl.set_allowed_modules("bad-name").modules_input_text, "bad-name")

    def test_direct_session_prepare_cannot_replay_previous_snapshot_export(self):
        ctrl = DesktopAppController(_FakeClipboard())
        ctrl.load_demo()
        with tempfile.TemporaryDirectory() as directory:
            existing = Path(directory) / "existing.md"
            existing.write_bytes(b"keep")
            self.assertTrue(ctrl.save_verified_snapshot(existing).can_retry)

            outcome = ctrl.session.prepare_now()
            self.assertTrue(outcome.approved)
            self.assertIsNone(ctrl.state.last_export_result)
            target = Path(directory) / "new.md"
            self.assertEqual(ctrl.retry_last_export(dest_path=target).code, "no_retry_pending")
            self.assertFalse(target.exists())
            self.assertEqual(ctrl.state.preview_text, outcome.snapshot.to_text())

    def test_sync_prepare_worker_failure_clears_busy_without_leaking_exception(self):
        ctrl = DesktopAppController(_FakeClipboard())
        ctrl.add_pasted_source("status=504 error=TimeoutError line=42\n", declared_kind=InputKind.TERMINAL_TEXT)
        with mock.patch.object(PrepareSession, "run_for_token", side_effect=RuntimeError("boom")):
            outcome = ctrl.run_prepare_sync()
        self.assertEqual(outcome.exit_code, 2)
        self.assertFalse(ctrl.state.busy)
        self.assertFalse(ctrl.state.can_copy)
        self.assertNotIn("boom", ctrl.last_report.to_public_json())

    def test_async_worker_failure_clears_busy_and_revokes_approval(self):
        ctrl = DesktopAppController(_FakeClipboard())
        ctrl.load_demo()
        self.assertTrue(ctrl.state.can_copy)
        with mock.patch.object(PrepareSession, "run_for_token", side_effect=RuntimeError("private text")):
            worker = ctrl.run_prepare_async()
            worker.join(timeout=5)
        self.assertFalse(worker.is_alive())
        self.assertFalse(ctrl.state.busy)
        self.assertFalse(ctrl.state.can_copy or ctrl.state.can_save)
        self.assertEqual(ctrl.state.exit_code, 2)
        self.assertIn("internal_error", ctrl.last_report.coverage.reason_codes)
        self.assertNotIn("private text", ctrl.last_report.to_public_json())

    def test_invalid_profile_cannot_break_worker_error_reporting_or_restore_approval(self):
        ctrl = DesktopAppController(_FakeClipboard())
        ctrl.load_demo()
        ctrl.session.set_profile("unknown_private_profile")

        outcome = ctrl.run_prepare_sync()
        self.assertEqual(outcome.exit_code, 2)
        self.assertFalse(ctrl.state.busy or ctrl.state.can_copy or ctrl.state.can_save)
        self.assertEqual(outcome.report.profile, "request")
        self.assertIn("unsupported_profile", outcome.report.coverage.reason_codes)
        self.assertNotIn("unknown_private_profile", outcome.report.to_public_json())
        for invalid_profile in ("", 0, []):
            with self.subTest(profile=invalid_profile):
                ctrl.session.set_profile(invalid_profile)
                outcome = ctrl.run_prepare_sync()
                self.assertEqual(outcome.exit_code, 2)
                self.assertFalse(ctrl.state.busy or ctrl.state.can_copy or ctrl.state.can_save)
                self.assertIn("unsupported_profile", outcome.report.coverage.reason_codes)
                self.assertEqual(ctrl.session.profile, invalid_profile)
        ctrl.session.set_profile("request")
        self.assertTrue(ctrl.run_prepare_sync().approved)

    def test_retry_does_not_export_a_different_run(self):
        ctrl = DesktopAppController(_FakeClipboard())
        ctrl.load_demo()
        with tempfile.TemporaryDirectory() as directory:
            target = Path(directory) / "existing.md"
            target.write_bytes(b"unchanged")
            self.assertTrue(ctrl.save_verified_snapshot(target).can_retry)
            ctrl.run_prepare_sync()
            retry = Path(directory) / "new.md"
            self.assertFalse(ctrl.retry_last_export(dest_path=retry).ok)
            self.assertFalse(retry.exists())
            self.assertEqual(target.read_bytes(), b"unchanged")

    def test_review_latest_same_revision_run_wins_and_completion_is_consumed(self):
        ctrl = DesktopAppController(_FakeClipboard())
        ctrl.load_demo(run_verify=False)
        first, run_first = ctrl.begin_prepare_task()
        earlier = run_first()
        self.assertTrue(earlier.approved)
        second, run_second = ctrl.begin_prepare_task()
        newest = run_second()
        self.assertTrue(newest.approved)

        self.assertEqual(first.input_revision, second.input_revision)
        self.assertEqual(first.policy_revision, second.policy_revision)
        self.assertNotEqual(first.run_id, second.run_id)
        self.assertFalse(ctrl.apply_prepare_result(second, earlier))
        self.assertTrue(ctrl.apply_prepare_result(second, newest))
        self.assertFalse(ctrl.apply_prepare_result(first, earlier))
        self.assertFalse(ctrl.apply_prepare_result(second, newest))
        self.assertIs(ctrl.active_snapshot, newest.snapshot)

    def test_review_clearing_session_resets_field_binding_before_demo_reload(self):
        ctrl = DesktopAppController(_FakeClipboard())
        ctrl.confirm_field_binding(request_fields=("rid",))
        self.assertEqual(ctrl.session.config.request_fields, ("rid",))

        ctrl.clear()
        self.assertEqual(ctrl.session.config.request_fields, DEFAULT_REQUEST_CONFIG.request_fields)
        ctrl.load_demo()

        self.assertEqual(ctrl.state.exit_code, 0)
        self.assertTrue(ctrl.state.can_copy)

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
