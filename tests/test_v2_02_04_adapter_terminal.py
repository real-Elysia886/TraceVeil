"""Tests for V2-02-04: terminal text adapter, control sequences, coverage, and user question parity."""

from __future__ import annotations

import json
import unittest

from traceveil.v2.adapter_terminal import parse_terminal_source
from traceveil.v2.contracts import (
    FindingCategory,
    InputKind,
    Location,
    PolicyAction,
    SectionStatus,
    TextSpan,
)
from traceveil.v2.ingest import paste_input, read_sources
from traceveil.v2.policy import ManualAnnotation


def _term_source(text: str, kind: InputKind = InputKind.TERMINAL_TEXT):
    (src,) = read_sources([paste_input(text, declared_kind=kind)])
    return src


class V20204AdapterTerminalTests(unittest.TestCase):
    def _assert_non_overlapping_complete_coverage(self, text: str, segments):
        # Verify strictly non-overlapping spans and 100% non-whitespace coverage.
        covered = [False] * len(text)
        ordered = sorted(
            segments,
            key=lambda s: (s.location.span.start, s.location.span.end),
        )
        for left, right in zip(ordered, ordered[1:]):
            self.assertLessEqual(left.location.span.end, right.location.span.start)
        for seg in ordered:
            for idx in range(seg.location.span.start, seg.location.span.end):
                self.assertFalse(covered[idx], f"double covered index {idx}")
                covered[idx] = True
        for idx, ch in enumerate(text):
            if not ch.isspace():
                self.assertTrue(covered[idx], f"non-whitespace char {ch!r} at {idx} uncovered")

    def test_v2_02_04_minimal_supported_syntax_passes_and_manual_removal_clears_uncovered(self):
        clean_text = "status=504 error=TimeoutError line=42\r\n"
        res_clean = parse_terminal_source(_term_source(clean_text))
        self.assertEqual(res_clean.status, SectionStatus.PASS)
        self.assertEqual(res_clean.uncovered_segments, ())
        self.assertEqual(res_clean.diagnostic_field_count, 3)
        self.assertEqual(res_clean.records[0].public_fields, {"status": 504, "error": "TimeoutError", "line": 42})
        self._assert_non_overlapping_complete_coverage(clean_text, res_clean.segments)

        # Append unknown free prose -> REVIEW with explicit uncovered spans.
        with_unknown = "status=504 error=TimeoutError line=42\r\nunknown_business_note\r\n"
        res_unk = parse_terminal_source(_term_source(with_unknown))
        self.assertEqual(res_unk.status, SectionStatus.REVIEW)
        self.assertEqual(len(res_unk.uncovered_segments), 1)
        unk_span = res_unk.uncovered_segments[0].location.span
        assert unk_span is not None
        self.assertEqual(with_unknown[unk_span.start : unk_span.end], "unknown_business_note")

        # Explicitly delete the uncovered segment via ManualAnnotation -> returns PASS!
        manual = ManualAnnotation(
            location=Location(source=1, record=2, line=2, span=unk_span),
            action=PolicyAction.REMOVE,
            category=FindingCategory.UNCOVERED_TEXT,
        )
        res_fixed = parse_terminal_source(_term_source(with_unknown), manual_annotations=(manual,))
        self.assertEqual(res_fixed.status, SectionStatus.PASS)
        self.assertEqual(res_fixed.uncovered_segments, ())
        self._assert_non_overlapping_complete_coverage(with_unknown, res_fixed.segments)

    def test_v2_02_04_emoji_crlf_tabs_ansi_colors_and_unknown_messages_cover_without_overlap(self):
        raw = "\x1b[31mstatus=504\x1b[0m\t合成日志🙂\terror=TimeoutError\tline=42\r\n"
        res = parse_terminal_source(_term_source(raw))
        self.assertEqual(res.status, SectionStatus.REVIEW)
        self.assertEqual(res.control_sequence_count, 2)
        self.assertEqual(res.diagnostic_field_count, 3)
        self.assertEqual(len(res.uncovered_segments), 1)
        self._assert_non_overlapping_complete_coverage(raw, res.segments)

        unk = res.uncovered_segments[0]
        assert unk.location.span is not None
        self.assertEqual(raw[unk.location.span.start : unk.location.span.end], "合成日志🙂")

        # Public report never echoes ANSI codes or raw unknown prose.
        pub = json.dumps(res.to_public_dict(), ensure_ascii=False)
        self.assertNotIn("合成日志🙂", pub)
        self.assertNotIn("\x1b", pub)

    def test_v2_02_04_user_question_receives_identical_checks_as_body(self):
        clean_body = "status=504 error=TimeoutError line=42\n"
        # Question with ANSI sequence + unknown text -> flagged identically.
        q = "\x1b[32mSYNTH_QUESTION_NOTE\x1b[0m status=504"
        res = parse_terminal_source(_term_source(clean_body), question=q)
        self.assertEqual(res.status, SectionStatus.REVIEW)
        self.assertIn("question_uncovered_segment", res.reason_codes)
        self.assertEqual(res.control_sequence_count, 2)
        self.assertEqual(len(res.uncovered_segments), 1)
        self.assertTrue(res.uncovered_segments[0].in_question)
        self._assert_non_overlapping_complete_coverage(q, res.question_segments)

        # Removing the unknown span in question makes it pass cleanly.
        q_span = res.uncovered_segments[0].location.span
        assert q_span is not None
        res_ok = parse_terminal_source(
            _term_source(clean_body),
            question=q,
            question_removals=((q_span.start, q_span.end),),
        )
        self.assertEqual(res_ok.status, SectionStatus.PASS)
        self.assertEqual(res_ok.uncovered_segments, ())

    def test_v2_02_04_blank_input_cannot_pass_and_structured_formats_never_downgrade(self):
        for blank in ("", "   ", "\r\n\t\n"):
            with self.subTest(blank=repr(blank)):
                res = parse_terminal_source(_term_source(blank))
                self.assertEqual(res.status, SectionStatus.REVIEW)
                self.assertIn("empty_input", res.reason_codes)

        for structured_kind in (InputKind.REQUEST_JSONL, InputKind.PYTHON_TRACEBACK):
            with self.subTest(kind=structured_kind):
                res = parse_terminal_source(
                    _term_source("status=504 error=TimeoutError line=42\n", kind=structured_kind)
                )
                self.assertEqual(res.status, SectionStatus.ERROR)
                self.assertIn("structured_format_downgrade_forbidden", res.reason_codes)


if __name__ == "__main__":
    unittest.main()
