"""V21-02-03 regressions for conservative structured terminal log rows."""

from __future__ import annotations

import json
import re
import unittest

from traceveil.v2.adapter_terminal import parse_terminal_source
from traceveil.v2.bench_families_extra import generate_terminal_and_insufficient_families
from traceveil.v2.bench_runner import DEFAULT_BENCH_SEED, run_benchmark_suite
from traceveil.v2.contracts import EnvelopeFormat, InputKind, SectionStatus
from traceveil.v2.desktop_app import DesktopAppController
from traceveil.v2.ingest import paste_input, read_sources
from traceveil.v2.service import audit_candidate, prepare_candidate


def _terminal_source(text: str):
    (source,) = read_sources([paste_input(text, declared_kind=InputKind.TERMINAL_TEXT)])
    return source


def _validation_terminal_cases():
    return tuple(
        case
        for case in generate_terminal_and_insufficient_families(seed=DEFAULT_BENCH_SEED)
        if case.split == "validation" and case.category == "terminal"
    )


class _ClipboardSink:
    def write_text(self, _text: str) -> None:
        pass


class V210203TerminalAnsiTests(unittest.TestCase):
    def _assert_complete_non_overlapping_partition(self, text: str, segments) -> None:
        covered = [0] * len(text)
        ordered = sorted(
            (segment for segment in segments if segment.location.span is not None),
            key=lambda segment: (segment.location.span.start, segment.location.span.end),
        )
        for previous, current in zip(ordered, ordered[1:]):
            self.assertLessEqual(previous.location.span.end, current.location.span.start)
        for segment in ordered:
            span = segment.location.span
            self.assertGreater(span.end, span.start)
            self.assertEqual(segment.raw_text, text[span.start : span.end])
            for index in range(span.start, span.end):
                covered[index] += 1
        for index, char in enumerate(text):
            if not char.isspace():
                self.assertEqual(covered[index], 1, f"{char!r} at source offset {index}")

    def test_default_validation_terminal_cases_prepare_and_audit_without_residuals(self):
        cases = _validation_terminal_cases()
        self.assertEqual(len(cases), 10)

        for case in cases:
            with self.subTest(case=case.case_id):
                source = _terminal_source(case.sources[0])
                prepared = prepare_candidate(
                    [source],
                    envelope_format=EnvelopeFormat.JSONL,
                    profile="terminal",
                )
                self.assertEqual(prepared.exit_code, 0, prepared.report.to_public_dict())
                self.assertIsNotNone(prepared.snapshot)
                payload = prepared.snapshot.payload_bytes
                audited = audit_candidate([source], payload, profile="terminal")
                self.assertEqual(audited.exit_code, 0, audited.report.to_public_dict())

                decoded = payload.decode("utf-8")
                self.assertNotIn("\x1b", decoded)
                for span in case.sensitive_spans:
                    original = case.sources[span.source - 1][span.start : span.end]
                    self.assertNotIn(original, decoded)

                rows = [json.loads(line) for line in decoded.splitlines()]
                terminal_records = [
                    row for row in rows[1:] if row.get("kind") == "terminal_line"
                ]
                self.assertTrue(terminal_records)
                self.assertTrue(
                    any(
                        {"status", "error", "line"}.issubset(row.get("fields", {}))
                        for row in terminal_records
                    )
                )

        validation = run_benchmark_suite("validation", seed=DEFAULT_BENCH_SEED)
        family = validation["group_e"]["by_family"]["val_term_ansi"]
        self.assertEqual(family["case_count"], 10)
        self.assertEqual(family["supported_completed"], 10)
        self.assertEqual(family["exact_query_matches"], 10)
        self.assertEqual(validation["group_e"]["overall"]["supported_completed"], 20)
        self.assertEqual(validation["group_e"]["overall"]["exact_query_matches"], 20)
        self.assertEqual(validation["group_e"]["overall"]["cases_with_any_residual"], 0)

    def test_structured_tsv_variants_are_policy_dropped_at_exact_unicode_offsets(self):
        variants = (
            ("\x1b[38;5;196mERROR\x1b[0m", "再試行 日本語🙂", "\r\n"),
            ("\x1b[1mWARN\x1b[0m", "재시도 한국어🙂", "\n"),
            ("[INFO]", "English message with spaces 🙂", "\r\n"),
            ("\x1b[38:5:196mFATAL\x1b[0m", "Retrying with 中文🙂", "\n"),
            ("CRITICAL", "再接続 中文🙂", "\n"),
        )
        for index, (level, message, newline) in enumerate(variants):
            with self.subTest(level=level, message=message, newline=repr(newline)):
                status = 500 + index
                raw = f"{level}\t{message}\tstatus={status} error=GatewayTimeout line={40 + index}{newline}"
                source = _terminal_source(raw)
                parsed = parse_terminal_source(source)
                self.assertIs(parsed.status, SectionStatus.PASS)
                self._assert_complete_non_overlapping_partition(raw, parsed.segments)

                dropped = [seg for seg in parsed.segments if seg.kind == "dropped_non_diagnostic"]
                self.assertEqual(len(dropped), 2)
                spans_by_text = {seg.raw_text: seg.location.span for seg in dropped}
                self.assertEqual(raw[slice(spans_by_text[message].start, spans_by_text[message].end)], message)
                level_text = re.sub(r"\x1b\[[0-?]*[ -/]*[@-~]", "", level)
                self.assertIn(level_text, spans_by_text)
                self.assertTrue(all(seg.drop_reason == "structured_tsv_non_diagnostic" for seg in dropped))

                public_result = parsed.to_public_dict()
                self.assertEqual(public_result["dropped_non_diagnostic_count"], 2)
                self.assertEqual(
                    public_result["dropped_non_diagnostic_policy"],
                    "structured_tsv_non_diagnostic",
                )
                self.assertIn("structured_terminal_non_diagnostic_dropped", public_result["reason_codes"])
                serialized = json.dumps(public_result, ensure_ascii=False)
                self.assertNotIn(message, serialized)
                self.assertNotIn("\x1b", serialized)

                prepared = prepare_candidate(
                    [source], envelope_format=EnvelopeFormat.JSONL, profile="terminal"
                )
                self.assertEqual(prepared.exit_code, 0, prepared.report.to_public_dict())
                output = prepared.snapshot.payload_bytes.decode("utf-8")
                self.assertNotIn(message, output)
                self.assertNotIn(level_text, output)
                self.assertNotIn("\x1b", output)
                self.assertIn(
                    "structured_terminal_non_diagnostic_dropped",
                    prepared.report.coverage.reason_codes,
                )
                self.assertTrue(
                    any(
                        issue.code == "structured_terminal_non_diagnostic_dropped"
                        and issue.severity == "info"
                        for issue in prepared.report.issues
                    )
                )
                report_json = json.dumps(prepared.report.to_public_dict(), ensure_ascii=False)
                self.assertNotIn(message, report_json)
                self.assertNotIn("\x1b", report_json)

    def test_sensitive_message_content_is_scanned_before_safe_text_is_dropped(self):
        secret = "SYNTH_SECRET_PASSWORD_772"
        raw = (
            "\x1b[1mERROR\x1b[0m\tretrying password="
            f"{secret} in 日本語🙂\tstatus=502 error=TimeoutError line=42\r\n"
        )
        source = _terminal_source(raw)
        parsed = parse_terminal_source(source)
        self.assertIs(parsed.status, SectionStatus.PASS)
        self.assertTrue(any(seg.kind == "sensitive" and secret in seg.raw_text for seg in parsed.segments))
        self._assert_complete_non_overlapping_partition(raw, parsed.segments)

        prepared = prepare_candidate(
            [source], envelope_format=EnvelopeFormat.JSONL, profile="terminal"
        )
        self.assertEqual(prepared.exit_code, 0, prepared.report.to_public_dict())
        payload = prepared.snapshot.payload_bytes.decode("utf-8")
        self.assertNotIn(secret, payload)
        self.assertNotIn("retrying", payload)
        self.assertNotIn("\x1b", payload)
        self.assertEqual(audit_candidate([source], prepared.snapshot.payload_bytes).exit_code, 0)

    def test_sensitive_windows_path_inside_message_is_removed_without_skipping_privacy_scan(self):
        path = "C:\\Users\\demo_alice\\shop\\client.py"
        raw = (
            "\x1b[38;5;39mINFO\x1b[0m\tretrying path="
            f"{path} 日本語🙂\tstatus=503 error=GatewayTimeout line=53\r\n"
        )
        source = _terminal_source(raw)
        parsed = parse_terminal_source(source)
        self.assertIs(parsed.status, SectionStatus.PASS)
        sensitive_text = "".join(
            segment.raw_text
            for segment in sorted(
                (seg for seg in parsed.segments if seg.kind == "sensitive"),
                key=lambda seg: seg.location.span.start,
            )
        )
        self.assertIn(path, sensitive_text)
        self._assert_complete_non_overlapping_partition(raw, parsed.segments)

        prepared = prepare_candidate(
            [source], envelope_format=EnvelopeFormat.JSONL, profile="terminal"
        )
        self.assertEqual(prepared.exit_code, 0, prepared.report.to_public_dict())
        payload = prepared.snapshot.payload_bytes.decode("utf-8")
        self.assertNotIn(path, payload)
        self.assertNotIn("retrying", payload)
        report_json = json.dumps(prepared.report.to_public_dict(), ensure_ascii=False)
        self.assertNotIn(path, report_json)
        self.assertEqual(audit_candidate([source], prepared.snapshot.payload_bytes).exit_code, 0)

    def test_unclosed_high_risk_block_inside_message_is_reviewed_and_never_exported(self):
        raw = (
            "ERROR\tmessage -----BEGIN PRIVATE KEY----- MII_SYNTH_UNCLOSED"
            "\tstatus=502 error=TimeoutError line=42\n"
        )
        source = _terminal_source(raw)
        parsed = parse_terminal_source(source)
        self.assertIs(parsed.status, SectionStatus.REVIEW)
        self.assertIn("unclosed_high_risk_block", parsed.reason_codes)
        self.assertTrue(any(issue.code == "unclosed_high_risk_block" for issue in parsed.issues))
        prepared = prepare_candidate(
            [source], envelope_format=EnvelopeFormat.JSONL, profile="terminal"
        )
        self.assertIn(prepared.exit_code, (1, 3))
        self.assertIs(prepared.report.coverage.status, SectionStatus.REVIEW)
        self.assertIsNone(prepared.snapshot)

    def test_unknown_rows_and_diagnostic_noise_remain_review_with_precise_spans(self):
        cases = (
            ("ERROR\tmessage\n", ("ERROR", "message")),
            ("UNKNOWN\tmessage\tstatus=502 error=TimeoutError line=42\n", ("UNKNOWN", "message")),
            ("ERROR\tmessage\tstatus=502 error=TimeoutError extra\n", ("ERROR", "message", "extra")),
            (
                "ERROR\tmessage\tstatus=502 error=TimeoutError line=42 mystery=free\n",
                ("ERROR", "message", "mystery=free"),
            ),
            ("path=unknown_prose\n", ("path=unknown_prose",)),
            (
                "ERROR\tpath=unknown_prose\tstatus=502 error=TimeoutError line=42\n",
                ("ERROR", "path=unknown_prose"),
            ),
        )
        for raw, unknown_tokens in cases:
            with self.subTest(raw=raw):
                parsed = parse_terminal_source(_terminal_source(raw))
                self.assertIs(parsed.status, SectionStatus.REVIEW)
                actual = {
                    segment.raw_text
                    for segment in parsed.uncovered_segments
                    if not segment.in_question
                }
                self.assertTrue(set(unknown_tokens).issubset(actual), actual)
                self.assertFalse(any(seg.kind == "dropped_non_diagnostic" for seg in parsed.segments))

    def test_message_column_cannot_hide_supported_diagnostic_tokens(self):
        raw = (
            "ERROR\tstatus=504 error=RealError line=99\t"
            "status=200 error=RetryOK line=42\r\n"
        )
        parsed = parse_terminal_source(_terminal_source(raw))
        self.assertIs(parsed.status, SectionStatus.REVIEW)
        self.assertFalse(any(seg.kind == "dropped_non_diagnostic" for seg in parsed.segments))
        self.assertEqual(
            [record.public_fields for record in parsed.records if record.kind.value == "terminal_line"],
            [
                {"status": 504, "error": "RealError", "line": 99},
                {"status": 200, "error": "RetryOK", "line": 42},
            ],
        )
        prepared = prepare_candidate(
            [_terminal_source(raw)], envelope_format=EnvelopeFormat.JSONL, profile="terminal"
        )
        self.assertEqual(prepared.exit_code, 3)
        self.assertIsNone(prepared.snapshot)

    def test_ansi_wrapped_message_diagnostic_cannot_be_silently_dropped(self):
        raw = (
            "ERROR\t\x1b[31mstatus=504\x1b[0m\t"
            "status=200 error=RetryOK line=42\r\n"
        )
        parsed = parse_terminal_source(_terminal_source(raw))
        self.assertIs(parsed.status, SectionStatus.REVIEW)
        self.assertFalse(any(segment.kind == "dropped_non_diagnostic" for segment in parsed.segments))
        status_values = [
            record.public_fields["status"]
            for record in parsed.records
            if record.kind.value == "terminal_line" and "status" in record.public_fields
        ]
        self.assertEqual(status_values, [504, 200])

    def test_earliest_sensitive_label_separator_prevents_mixed_separator_bypass(self):
        token = "path:a=b"
        raw = f"ERROR\t{token}\tstatus=502 error=TimeoutError line=42\r\n"
        parsed = parse_terminal_source(_terminal_source(raw))
        self.assertIs(parsed.status, SectionStatus.REVIEW)
        self.assertFalse(any(segment.kind == "dropped_non_diagnostic" for segment in parsed.segments))
        self.assertTrue(
            any(
                segment.kind == "uncovered" and segment.raw_text == token
                for segment in parsed.uncovered_segments
            )
        )

        detected_credential = "foo=bar"
        raw_credential = (
            "ERROR\tpassword:foo=bar\tstatus=502 error=TimeoutError line=42\r\n"
        )
        credential_source = _terminal_source(raw_credential)
        credential_parse = parse_terminal_source(credential_source)
        self.assertIs(credential_parse.status, SectionStatus.PASS)
        self.assertTrue(
            any(
                segment.kind == "sensitive" and detected_credential in segment.raw_text
                for segment in credential_parse.segments
            )
        )
        prepared = prepare_candidate(
            [credential_source],
            envelope_format=EnvelopeFormat.JSONL,
            profile="terminal",
        )
        self.assertEqual(prepared.exit_code, 0, prepared.report.to_public_dict())
        self.assertNotIn(detected_credential, prepared.snapshot.payload_bytes.decode("utf-8"))

    def test_colon_sensitive_key_labels_cannot_bypass_unknown_value_review(self):
        raw_path = "ERROR\tpath:unknown_prose\tstatus=502 error=TimeoutError line=42\n"
        path_parse = parse_terminal_source(_terminal_source(raw_path))
        self.assertIs(path_parse.status, SectionStatus.REVIEW)
        self.assertFalse(any(seg.kind == "dropped_non_diagnostic" for seg in path_parse.segments))
        self.assertTrue(
            any(
                segment.kind == "uncovered" and segment.raw_text == "path:unknown_prose"
                for segment in path_parse.uncovered_segments
            )
        )

        for label, value in (("password", "plain_secret_val"), ("api_key", "plainval")):
            with self.subTest(label=label):
                raw_variants = (
                    f"ERROR\t{label}:{value}\tstatus=502 error=TimeoutError line=42\n",
                    f"ERROR\t{label}={value}\tstatus=502 error=TimeoutError line=42\n",
                )
                for raw in raw_variants:
                    source = _terminal_source(raw)
                    parsed = parse_terminal_source(source)
                    self.assertIs(parsed.status, SectionStatus.PASS)
                    self.assertTrue(any(seg.kind == "sensitive" and value in seg.raw_text for seg in parsed.segments))
                    prepared = prepare_candidate(
                        [source], envelope_format=EnvelopeFormat.JSONL, profile="terminal"
                    )
                    self.assertEqual(prepared.exit_code, 0, prepared.report.to_public_dict())
                    self.assertNotIn(value, prepared.snapshot.payload_bytes.decode("utf-8"))

    def test_whitespace_around_ansi_dropped_ranges_does_not_inflate_drop_count(self):
        raw = (
            "  \x1b[31mERROR\x1b[0m  \t  告警消息🙂  \t"
            "status=502 error=TimeoutError line=42\r\n"
        )
        parsed = parse_terminal_source(_terminal_source(raw))
        self.assertIs(parsed.status, SectionStatus.PASS)
        dropped = [segment for segment in parsed.segments if segment.kind == "dropped_non_diagnostic"]
        self.assertEqual(len(dropped), 2)
        self.assertEqual(parsed.dropped_non_diagnostic_count, 2)
        self.assertTrue(all(segment.raw_text.strip() for segment in dropped))
        self.assertTrue(all(segment.drop_reason == "structured_tsv_non_diagnostic" for segment in dropped))
        self._assert_complete_non_overlapping_partition(raw, parsed.segments)

    def test_info_drop_reason_remains_in_report_but_not_actionable_review_list(self):
        raw = "ERROR\tretry message\tstatus=502 error=TimeoutError line=42\r\n"
        controller = DesktopAppController(_ClipboardSink())
        controller.add_pasted_source(raw, declared_kind=InputKind.TERMINAL_TEXT)
        prepared = controller.run_prepare_sync()

        self.assertEqual(prepared.exit_code, 0, prepared.report.to_public_dict())
        self.assertTrue(controller.state.can_copy)
        self.assertIn(
            "structured_terminal_non_diagnostic_dropped",
            prepared.report.coverage.reason_codes,
        )
        self.assertTrue(
            any(
                issue.code == "structured_terminal_non_diagnostic_dropped"
                and issue.severity == "info"
                for issue in prepared.report.issues
            )
        )
        self.assertFalse(
            any(
                issue.code == "structured_terminal_non_diagnostic_dropped"
                for issue in controller.state.actionable_issues
            )
        )

    def test_known_free_text_red_line_and_question_text_stay_uncovered(self):
        legacy_shape = "\x1b[31mstatus=504\x1b[0m\t合成日志🙂\terror=TimeoutError\tline=42\r\n"
        legacy = parse_terminal_source(_terminal_source(legacy_shape))
        self.assertIs(legacy.status, SectionStatus.REVIEW)
        self.assertTrue(
            any(
                seg.raw_text == "合成日志🙂" and seg.kind == "uncovered"
                for seg in legacy.uncovered_segments
            )
        )
        self.assertFalse(any(seg.kind == "dropped_non_diagnostic" for seg in legacy.segments))

        source = _terminal_source("status=502 error=TimeoutError line=42\n")
        question = "ERROR\tmessage\tstatus=502"
        questioned = parse_terminal_source(source, question=question)
        self.assertIs(questioned.status, SectionStatus.REVIEW)
        self.assertTrue(
            any(
                seg.in_question and seg.kind == "uncovered" and seg.raw_text == "ERROR"
                for seg in questioned.question_segments
            )
        )
        self.assertFalse(any(seg.kind == "dropped_non_diagnostic" for seg in questioned.question_segments))


if __name__ == "__main__":
    unittest.main()
