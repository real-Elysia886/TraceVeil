"""Traceback boundary regressions for V21-01-03."""

from __future__ import annotations

import json
import unittest

from traceveil.v2.adapter_traceback import parse_python_traceback
from traceveil.v2.contracts import EnvelopeFormat, InputKind, SectionStatus
from traceveil.v2.ingest import paste_input, read_sources
from traceveil.v2.service import audit_candidate, prepare_candidate


_HEADER = "Traceback (most recent call last):\n"
_FRAME = '  File "/home/alice/app.py", line 7, in run\n'
_EXCEPTION = "ValueError: synthetic failure\n"
_CONTEXT = "During handling of the above exception, another exception occurred:"
_CAUSE = "The above exception was the direct cause of the following exception:"


def _source(text: str, source_id: int = 1):
    (source,) = read_sources([paste_input(text, declared_kind=InputKind.PYTHON_TRACEBACK)])
    if source_id == 1:
        return source
    from dataclasses import replace
    return replace(source, source_id=source_id, label=f"source-{source_id}")


def _repeated_traceback(count: int, *, trailing: str = "") -> str:
    return (
        _HEADER
        + _FRAME
        + f"  [Previous line repeated {count} more times]\n"
        + _EXCEPTION
        + trailing
    )


class V210103TracebackTests(unittest.TestCase):
    def test_context_and_cause_connectors_at_eof_or_without_complete_next_traceback_review(self):
        cases = (
            (_HEADER + _FRAME + _EXCEPTION + _CONTEXT + "\n\n", "context_eof"),
            (_HEADER + _FRAME + _EXCEPTION + _CAUSE + "\r\n\r\n", "cause_eof"),
            (_HEADER + _FRAME + _EXCEPTION + _CONTEXT + "\n" + _CAUSE + "\n", "consecutive"),
            (_HEADER + _FRAME + _EXCEPTION + _CONTEXT + "\n" + _HEADER + _FRAME, "missing_next_exception"),
            (_CONTEXT + "\n" + _HEADER + _FRAME + _EXCEPTION, "connector_before_first_traceback"),
            (_CAUSE + "\n" + _HEADER + _FRAME + _EXCEPTION, "cause_before_first_traceback"),
        )
        for text, label in cases:
            with self.subTest(case=label):
                source = _source(text)
                parsed = parse_python_traceback(source)
                self.assertEqual(parsed.status, SectionStatus.REVIEW)
                self.assertIn("dangling_exception_connector", parsed.reason_codes)
                outcome = prepare_candidate([source], envelope_format=EnvelopeFormat.JSONL)
                self.assertEqual(outcome.exit_code, 3)
                self.assertIsNone(outcome.snapshot)
                if label in {"context_eof", "cause_eof"}:
                    complete = _source(_HEADER + _FRAME + _EXCEPTION)
                    complete_outcome = prepare_candidate(
                        [complete], envelope_format=EnvelopeFormat.JSONL
                    )
                    assert complete_outcome.snapshot is not None
                    unchanged_audit = audit_candidate(
                        [source], complete_outcome.snapshot.payload_bytes
                    )
                    self.assertEqual(unchanged_audit.exit_code, 3)
                    changed = complete_outcome.snapshot.payload_bytes.replace(
                        b'"line":7', b'"line":8', 1
                    )
                    changed_audit = audit_candidate([source], changed)
                    self.assertEqual(changed_audit.exit_code, 1)

    def test_invalid_jsonl_error_takes_priority_over_traceback_review(self):
        invalid_jsonl = read_sources(
            [paste_input("{not valid json\n", declared_kind=InputKind.REQUEST_JSONL)]
        )[0]
        over_limit_traceback = _source(_repeated_traceback(501), source_id=2)
        outcome = prepare_candidate(
            [invalid_jsonl, over_limit_traceback],
            envelope_format=EnvelopeFormat.JSONL,
        )
        self.assertEqual(outcome.exit_code, 2, outcome.report.to_public_dict())
        self.assertIsNone(outcome.snapshot)

    def test_complete_exception_chain_still_passes_and_connector_is_consumed(self):
        text = (
            _HEADER + _FRAME + _EXCEPTION + _CONTEXT + "\n"
            + _HEADER + _FRAME + "TypeError: synthetic wrapper\n"
        )
        source = _source(text)
        parsed = parse_python_traceback(source)
        self.assertEqual(parsed.status, SectionStatus.PASS)
        self.assertNotIn("dangling_exception_connector", parsed.reason_codes)
        outcome = prepare_candidate([source], envelope_format=EnvelopeFormat.JSONL)
        self.assertEqual(outcome.exit_code, 0)
        assert outcome.snapshot is not None
        self.assertEqual(audit_candidate([source], outcome.snapshot.payload_bytes).exit_code, 0)

    def test_repeat_boundary_counts_and_refuses_to_silently_truncate_502_frames(self):
        for repeat_count, expected_frames in ((499, 500), (500, 501)):
            with self.subTest(repeat_count=repeat_count):
                source = _source(_repeated_traceback(repeat_count))
                parsed = parse_python_traceback(source)
                self.assertEqual(parsed.status, SectionStatus.PASS)
                self.assertEqual(len(parsed.frames), expected_frames)
                prepared = prepare_candidate([source], envelope_format=EnvelopeFormat.JSONL)
                self.assertEqual(prepared.exit_code, 0)
                assert prepared.snapshot is not None
                audited = audit_candidate([source], prepared.snapshot.payload_bytes)
                self.assertEqual(audited.exit_code, 0)

        over_limit = _source(_repeated_traceback(501))
        parsed_over = parse_python_traceback(over_limit)
        self.assertEqual(parsed_over.status, SectionStatus.REVIEW)
        self.assertIn("repeat_count_exceeds_expansion_limit", parsed_over.reason_codes)
        prepared_over = prepare_candidate([over_limit], envelope_format=EnvelopeFormat.JSONL)
        self.assertEqual(prepared_over.exit_code, 3)
        self.assertIsNone(prepared_over.snapshot)

    def test_independent_audit_rejects_candidate_with_501_frames_when_source_requires_502(self):
        valid_501 = _source(_repeated_traceback(500))
        prepared = prepare_candidate([valid_501], envelope_format=EnvelopeFormat.JSONL)
        self.assertEqual(prepared.exit_code, 0)
        assert prepared.snapshot is not None
        rows = [json.loads(line) for line in prepared.snapshot.payload_bytes.splitlines()]
        self.assertEqual(sum(row.get("kind") == "traceback_frame" for row in rows), 501)

        actual_502 = _source(_repeated_traceback(501))
        audited = audit_candidate([actual_502], prepared.snapshot.payload_bytes)
        self.assertEqual(audited.exit_code, 1, audited.report.to_public_dict())
        self.assertIn(
            "traceback_frame_count_mismatch",
            audited.report.to_public_dict()["sections"]["utility"]["reason_codes"],
        )

    def test_extreme_repeat_count_is_counted_without_expanding_unbounded_frames(self):
        small_source = _source(_repeated_traceback(500))
        small_outcome = prepare_candidate(
            [small_source], envelope_format=EnvelopeFormat.JSONL
        )
        assert small_outcome.snapshot is not None

        source = _source(_repeated_traceback(999_999_999))
        parsed = parse_python_traceback(source)
        self.assertEqual(parsed.status, SectionStatus.REVIEW)
        self.assertEqual(len(parsed.frames), 501)
        self.assertIn("repeat_count_exceeds_expansion_limit", parsed.reason_codes)
        outcome = prepare_candidate([source], envelope_format=EnvelopeFormat.JSONL)
        self.assertEqual(outcome.exit_code, 3)
        self.assertIsNone(outcome.snapshot)
        audited = audit_candidate([source], small_outcome.snapshot.payload_bytes)
        self.assertEqual(audited.exit_code, 1)


if __name__ == "__main__":
    unittest.main()
