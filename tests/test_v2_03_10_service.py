"""Tests for V2-03-10: end-to-end prepare/audit service and immutable snapshots."""

from __future__ import annotations

import json
from pathlib import Path
import unittest
from unittest import mock

from traceveil.v2 import project as project_mod
from traceveil.v2 import render as render_mod
from traceveil.v2.contracts import (
    ContractError,
    EnvelopeFormat,
    FindingCategory,
    InputKind,
    Location,
    PolicyAction,
    SectionStatus,
    TextSpan,
)
from traceveil.v2.ingest import file_input, paste_input, read_sources
from traceveil.v2.policy import ManualAnnotation
from traceveil.v2.service import (
    PrepareSession,
    VerifiedSnapshot,
    audit_candidate,
    prepare_candidate,
)

PROJECT = Path(__file__).resolve().parents[1]
CASE504 = PROJECT / "src/traceveil/v2/data/case504"

CLEAN_TRACEBACK = (
    "Traceback (most recent call last):\n"
    '  File "/home/demo_user/shop/client.py", line 42, in fetch_order\n'
    '    return call_upstream()\n'
    '  File "/home/demo_user/shop/http_pool.py", line 88, in call_upstream\n'
    '    raise TimeoutError("gateway timed out")\n'
    "TimeoutError: gateway timed out\n"
)


class V20310ServiceTests(unittest.TestCase):
    def test_unc_identities_removed_from_questions_and_checked_against_final_bytes(self):
        path = r"\\labstore\builds\Users\demo_user\worker.py"
        request = json.dumps({"req": "req-active", "status": 504, "file": path})
        samples = (
            (InputKind.REQUEST_JSONL, request + '\n{"req":"req-active","event":"TimeoutError","line":42}\n'),
            (InputKind.PYTHON_TRACEBACK, CLEAN_TRACEBACK.replace("/home/demo_user/shop/client.py", path)),
            (InputKind.TERMINAL_TEXT, f"status=504 path={path}\n"),
        )
        for kind, text in samples:
            for fmt in EnvelopeFormat:
                with self.subTest(kind=kind, fmt=fmt):
                    sources = read_sources([paste_input(text, declared_kind=kind)])
                    options = {"allowed_basenames": {"worker.py"}}
                    result = prepare_candidate(
                        sources, envelope_format=fmt, question=f'Why demo_user on labstore at "{path}"?', **options,
                    )
                    self.assertTrue(result.approved, result.report.to_public_json())
                    payload = result.snapshot.payload_bytes
                    self.assertEqual(audit_candidate(sources, payload, **options).exit_code, 0)
                    for part in (b"labstore", b"builds", b"demo_user"):
                        self.assertNotIn(part, payload)
                    if kind is not InputKind.TERMINAL_TEXT:
                        self.assertIn(b'"file":"worker.py"', payload)
                    for residual in (b"LABSTORE", rb"demo_\u0075ser"):
                        modified = payload.replace(b"Why", b"Why " + residual)
                        audited = audit_candidate(sources, modified, **options)
                        self.assertIs(audited.report.privacy.status, SectionStatus.FAIL)
                        self.assertEqual(audited.exit_code, 1)
                        self.assertNotIn("labstore", audited.report.to_public_json().lower())
                        self.assertNotIn("demo_user", audited.report.to_public_json())

    def test_unc_and_local_frames_with_same_basename_keep_independent_file_ids(self):
        raw = (
            "Traceback (most recent call last):\n"
            '  File "/srv/projects/client.py", line 3, in outer\n'
            r'  File "\\srv\projects\client.py", line 9, in inner' "\n"
            "TimeoutError: timed out\n"
        )
        sources = read_sources([paste_input(raw, declared_kind=InputKind.PYTHON_TRACEBACK)])
        result = prepare_candidate(sources, envelope_format=EnvelopeFormat.JSONL, allowed_basenames={"client.py"})
        self.assertTrue(result.approved, result.report.to_public_json())
        rows = [json.loads(line) for line in result.snapshot.payload_bytes.splitlines()]
        self.assertNotEqual(rows[1]["fields"]["file_id"], rows[2]["fields"]["file_id"])
        rows[2]["fields"]["file_id"] = rows[1]["fields"]["file_id"]
        merged = "".join(json.dumps(row) + "\n" for row in rows).encode()
        checked = audit_candidate(sources, merged, allowed_basenames={"client.py"})
        self.assertIn("traceback_file_identity_merged", checked.report.utility.reason_codes)

    def test_request_gateway_with_file_metadata_uses_record_contract(self):
        sources = read_sources([
            paste_input(
                '{"req":"r-12345","status":504,"file":"hello.py"}\n'
                '{"req":"r-12345","event":"TimeoutError","line":22}\n',
                declared_kind=InputKind.REQUEST_JSONL,
            ),
        ])
        prepared = prepare_candidate(sources)
        self.assertTrue(prepared.approved, prepared.report.to_public_json())
        audited = audit_candidate(sources, prepared.snapshot.payload_bytes)
        self.assertEqual(audited.exit_code, 0, audited.report.to_public_json())

    def test_uncovered_request_metadata_blocks_prepare_and_independent_audit(self):
        def sources_with(**extra):
            gateway = {"request_id": "req-example", "status": 504, "id": "local-row", **extra}
            app = {"req": "req-example", "event": "Timeout", "line": 42}
            return read_sources([
                paste_input(json.dumps(row) + "\n", declared_kind=InputKind.REQUEST_JSONL)
                for row in (gateway, app)
            ])

        clean = prepare_candidate(sources_with())
        self.assertTrue(clean.approved)
        self.assertIsNotNone(clean.snapshot)
        for name, value in (
            ("user", {"email": "synthetic@example.invalid"}), ("host", 42), ("ip", []),
            ("file", False), ("file", "   "), ("User-Email", ""), ("ID", "unknown text"),
        ):
            with self.subTest(field=name, value=value):
                sources = sources_with(**{name: value})
                projection = project_mod.project_sources(sources)
                prepared = prepare_candidate(sources)
                audited = audit_candidate(sources, clean.snapshot.payload_bytes)
                code = "uncovered_free_text" if name == "ID" else "dropped_unapproved_field"
                self.assertIn(code, projection.reason_codes)
                self.assertIsNone(prepared.snapshot)
                for outcome in (prepared, audited):
                    self.assertEqual(outcome.exit_code, 3)
                    self.assertIs(outcome.report.coverage.status, SectionStatus.REVIEW)
                    self.assertIn(code, outcome.report.coverage.reason_codes)
                    self.assertEqual(outcome.report.metrics.uncovered_segments, 1)

    def test_prepare_now_releases_its_pending_token_when_verification_raises(self):
        session = PrepareSession()
        session.set_sources(self._case504_sources())
        self.assertTrue(session.prepare_now().approved)
        with mock.patch("traceveil.v2.service.prepare_candidate", side_effect=RuntimeError("worker failed")):
            with self.assertRaisesRegex(RuntimeError, "worker failed"):
                session.prepare_now()
        self.assertFalse(session.busy)
        self.assertIsNone(session.active_snapshot)
        self.assertTrue(session.prepare_now().approved)

    def _case504_sources(self):
        return read_sources(
            [
                file_input(CASE504 / "gateway.jsonl", declared_kind=InputKind.REQUEST_JSONL),
                file_input(CASE504 / "app.jsonl", declared_kind=InputKind.REQUEST_JSONL),
            ]
        )

    def test_v2_03_10_clean_traceback_blank_and_all_empty_request_ids_return_0_3_3(self):
        # 1. Clean traceback -> exit 0 with immutable VerifiedSnapshot!
        tb_sources = read_sources(
            [paste_input(CLEAN_TRACEBACK, declared_kind=InputKind.PYTHON_TRACEBACK)]
        )
        tb_out = prepare_candidate(
            tb_sources,
            question="Why did fetch_order raise TimeoutError?",
            allowed_basenames={"client.py", "http_pool.py"},
        )
        self.assertEqual(tb_out.exit_code, 0)
        self.assertTrue(tb_out.approved)
        self.assertIsInstance(tb_out.snapshot, VerifiedSnapshot)
        assert tb_out.snapshot is not None
        self.assertNotIn("demo_user", tb_out.snapshot.to_text())
        self.assertNotIn("/home/", tb_out.snapshot.to_text())

        # 2. Blank input -> exit 3, snapshot=None!
        blank_sources = read_sources(
            [paste_input("   \n\t\n", declared_kind=InputKind.TERMINAL_TEXT)]
        )
        blank_out = prepare_candidate(blank_sources)
        self.assertEqual(blank_out.exit_code, 3)
        self.assertFalse(blank_out.approved)
        self.assertIsNone(blank_out.snapshot)

        # Also zero sources -> exit 3, snapshot=None!
        empty_list_out = prepare_candidate(())
        self.assertEqual(empty_list_out.exit_code, 3)
        self.assertIsNone(empty_list_out.snapshot)

        # 3. All-empty request IDs -> exit 3, snapshot=None!
        empty_req_sources = read_sources(
            [
                paste_input('{"request_id":"","status":504}\n{"request_id":"","status":200}\n', declared_kind=InputKind.REQUEST_JSONL),
                paste_input('{"req":"","event":"TimeoutError","line":42}\n{"req":"","event":"RetryOK","line":88}\n', declared_kind=InputKind.REQUEST_JSONL),
            ]
        )
        empty_req_out = prepare_candidate(empty_req_sources)
        self.assertEqual(empty_req_out.exit_code, 3)
        self.assertFalse(empty_req_out.approved)
        self.assertIsNone(empty_req_out.snapshot)

    def test_v2_03_10_terminal_normal_append_unknown_and_manual_delete_return_0_3_0(self):
        # 1. Supported V2-02-04 terminal sample (clean diagnostic tokens + secret removed) -> 0!
        clean_term = "\x1b[31mstatus=504 error=TimeoutError line=42\x1b[0m Bearer SYNTH_TERM_SECRET_77\n"
        src_clean = read_sources([paste_input(clean_term, declared_kind=InputKind.TERMINAL_TEXT)])
        out_clean = prepare_candidate(src_clean)
        self.assertEqual(out_clean.exit_code, 0)
        self.assertIsNotNone(out_clean.snapshot)
        assert out_clean.snapshot is not None
        self.assertNotIn("SYNTH_TERM_SECRET_77", out_clean.snapshot.to_text())

        # 2. Append unknown prose segment -> 3 (REVIEW), snapshot=None!
        unknown_prose = "SYNTH_UNSUPPORTED_NOTE_ALPHA"
        with_unknown = clean_term + unknown_prose + "\n"
        src_unknown = read_sources([paste_input(with_unknown, declared_kind=InputKind.TERMINAL_TEXT)])
        out_unknown = prepare_candidate(src_unknown)
        self.assertEqual(out_unknown.exit_code, 3)
        self.assertIsNone(out_unknown.snapshot)

        # 3. Explicitly remove the unknown segment via ManualAnnotation -> 0!
        start = with_unknown.index(unknown_prose)
        end = start + len(unknown_prose)
        manual_remove = ManualAnnotation(
            location=Location(
                source=1,
                record=2,
                line=2,
                span=TextSpan(start=start, end=end),
            ),
            action=PolicyAction.REMOVE,
            category=FindingCategory.UNCOVERED_TEXT,
        )
        out_removed = prepare_candidate(src_unknown, manual_annotations=(manual_remove,))
        self.assertEqual(out_removed.exit_code, 0)
        self.assertIsNotNone(out_removed.snapshot)
        assert out_removed.snapshot is not None
        self.assertNotIn(unknown_prose, out_removed.snapshot.to_text())
        self.assertNotIn("SYNTH_TERM_SECRET_77", out_removed.snapshot.to_text())

    def test_v2_03_10_case504_final_byte_mutations_line_backfill_delete_a1_and_third_party_audit_independence(self):
        sources = self._case504_sources()
        prepared = prepare_candidate(
            sources,
            envelope_format=EnvelopeFormat.MARKDOWN,
            question="Why did r-17 fail on client.py?",
            allowed_basenames={"client.py"},
            synthetic_demo=True,
        )
        self.assertEqual(prepared.exit_code, 0)
        assert prepared.snapshot is not None
        clean_bytes = prepared.snapshot.payload_bytes
        clean_text = clean_bytes.decode("utf-8")

        # Third-party independent audit MUST NOT call project_sources or render_projection/render_candidate!
        with (
            mock.patch.object(project_mod, "project_sources", side_effect=AssertionError("generator forbidden")),
            mock.patch.object(render_mod, "render_projection", side_effect=AssertionError("renderer forbidden")),
            mock.patch.object(render_mod, "render_candidate", side_effect=AssertionError("renderer forbidden")),
        ):
            # Clean verified bytes -> 0!
            ok_audit = audit_candidate(sources, clean_bytes, allowed_basenames={"client.py"})
            self.assertEqual(ok_audit.exit_code, 0)

            # Mutation 1: ONLY mutate line 42 -> 88 in final bytes -> 1 (FAIL)!
            self.assertIn('"line":42', clean_text)
            mut_line_bytes = clean_text.replace('"line":42', '"line":88', 1).encode("utf-8")
            res_line = audit_candidate(sources, mut_line_bytes, allowed_basenames={"client.py"})
            self.assertEqual(res_line.exit_code, 1)

            # Mutation 2: ONLY backfill demo_user into header title/question in final bytes -> 1 (FAIL)!
            lines = clean_text.splitlines(keepends=True)
            header_idx = next(i for i, ln in enumerate(lines) if '"traceveil-share-v1"' in ln and '"profile"' in ln)
            header_obj = json.loads(lines[header_idx])
            header_obj["question"] = "Backfilled demo_user in title"
            lines[header_idx] = json.dumps(header_obj, ensure_ascii=False, separators=(",", ":")) + "\n"
            mut_backfill_bytes = "".join(lines).encode("utf-8")
            res_backfill = audit_candidate(sources, mut_backfill_bytes, allowed_basenames={"client.py"})
            self.assertEqual(res_backfill.exit_code, 1)

            # Mutation 3: ONLY delete record A1 (source=2, record=1) from final bytes -> 3 (REVIEW)!
            kept_lines = [
                ln for ln in clean_text.splitlines(keepends=True)
                if not ('"source":2,"record":1' in ln)
            ]
            self.assertEqual(len(kept_lines), len(clean_text.splitlines(keepends=True)) - 1)
            mut_del_a1_bytes = "".join(kept_lines).encode("utf-8")
            res_del_a1 = audit_candidate(sources, mut_del_a1_bytes, allowed_basenames={"client.py"})
            self.assertEqual(res_del_a1.exit_code, 3)

    def test_v2_03_10_revision_invalidation_and_stale_task_cannot_restore_approval(self):
        sources = self._case504_sources()
        session = PrepareSession()
        session.set_sources(sources, synthetic_demo=True)
        session.set_policy(allowed_basenames={"client.py"})
        session.set_question("Why did 504 happen?")

        first = session.prepare_now()
        self.assertEqual(first.exit_code, 0)
        assert first.snapshot is not None
        snap1 = first.snapshot
        self.assertTrue(session.is_snapshot_valid(snap1))

        # Editing question immediately invalidates snap1!
        session.set_question("Updated question?")
        self.assertIsNone(session.active_snapshot)
        self.assertFalse(session.is_snapshot_valid(snap1))

        # Re-prepare succeeds with new revision.
        second = session.prepare_now()
        self.assertEqual(second.exit_code, 0)
        assert second.snapshot is not None
        snap2 = second.snapshot
        self.assertTrue(session.is_snapshot_valid(snap2))

        # Changing policy (allowed_basenames / envelope format) immediately invalidates snap2!
        session.set_envelope_format(EnvelopeFormat.JSONL)
        self.assertIsNone(session.active_snapshot)
        self.assertFalse(session.is_snapshot_valid(snap2))

        # Stale/out-of-order async completion test:
        # Start task A on clean inputs (rev X), then BEFORE task A commits, edit sources to
        # blank/unapproved input (rev X+1) and commit task B (exit 3). When stale task A
        # completes later with exit 0, commit_prepare MUST return False and keep active_snapshot None!
        tok_stale_pass = session.begin_prepare()
        stale_pass_outcome = session.run_for_token(tok_stale_pass)
        self.assertEqual(stale_pass_outcome.exit_code, 0)
        self.assertIsNotNone(stale_pass_outcome.snapshot)

        # User modifies sources to invalid/unapproved blank input BEFORE stale task commits.
        session.set_sources(read_sources([paste_input("   \n", declared_kind=InputKind.TERMINAL_TEXT)]))
        tok_newer = session.begin_prepare()
        newer_outcome = session.run_for_token(tok_newer)
        self.assertEqual(newer_outcome.exit_code, 3)
        self.assertTrue(session.commit_prepare(tok_newer, newer_outcome))
        self.assertIsNone(session.active_snapshot)

        # Late arrival of stale exit-0 task MUST NOT restore approval!
        self.assertFalse(session.commit_prepare(tok_stale_pass, stale_pass_outcome))
        self.assertIsNone(session.active_snapshot)
        self.assertEqual(session.last_report.exit_code, 3)

        # Structural safeguard: VerifiedSnapshot refuses construction from non-PASS report!
        with self.assertRaises(ContractError):
            VerifiedSnapshot(
                envelope_format=EnvelopeFormat.JSONL,
                payload_bytes=b"abc",
                profile="terminal",
                input_revision=1,
                policy_revision=1,
                report=newer_outcome.report,
                record_count=1,
                byte_length=3,
            )


if __name__ == "__main__":
    unittest.main()
