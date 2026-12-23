"""Tests for V2-03-05: independent external candidate parser & source alignment."""

from __future__ import annotations

import json
from pathlib import Path
import unittest
from unittest import mock

from traceveil.v2 import contracts, demo_sample
from traceveil.v2.candidate_parser import parse_external_candidate
from traceveil.v2.contracts import EnvelopeFormat, MAX_CANDIDATE_BYTES, SectionStatus


DATA_DIR = Path(__file__).resolve().parents[1] / "src/traceveil/v2/data"
FROZEN_MD = DATA_DIR / "demo_share_v1.md"
FROZEN_JSONL = DATA_DIR / "demo_share_v1.jsonl"
EXPECTED_504_POSITIONS = ((1, 1), (1, 2), (2, 1), (2, 2))


class V20305CandidateParserTests(unittest.TestCase):
    def test_header_containers_and_null_question_cannot_pass_or_crash(self):
        lines = FROZEN_MD.read_text(encoding="utf-8").splitlines()
        index = next(i for i, line in enumerate(lines) if line.startswith("{"))
        header = json.loads(lines[index])
        for field, value, code in (
            ("format", {}, "unsupported_format"), ("profile", ["request"], "unsupported_profile"),
            ("question", None, "invalid_question"), ("query", "default", "unexpected_field"),
        ):
            with self.subTest(field=field):
                lines[index] = json.dumps({**header, field: value})
                payload = "\n".join(lines).encode()
                result = parse_external_candidate(payload)
                self.assertEqual(result.status, SectionStatus.REVIEW)
                self.assertIn(code, result.reason_codes)
                self.assertEqual(result.raw_text, payload.decode())

    def test_escaped_lone_surrogate_produces_a_fixed_candidate_error(self):
        for mapping, raw in (
            ("auto", FROZEN_JSONL.read_bytes().replace(b'"question":"', b'"question":"\\ud800')),
            ("external-jsonl-v1", b'{"req":"\\ud800","status":504}'),
        ):
            with self.subTest(mapping=mapping):
                result = parse_external_candidate(raw, external_mapping=mapping)
                self.assertIs(result.status, SectionStatus.ERROR)
                self.assertIn("invalid_utf8", result.reason_codes)

    def test_nonfinite_or_unpaired_unicode_in_unmapped_metadata_cannot_pass(self):
        for extra, code in (
            (rb'"debug":[1e999]', "nonfinite_json_number"),
            (rb'"debug":["\ud800"]', "invalid_utf8"),
            (rb'"\uDC00":"value"', "invalid_utf8"),
        ):
            with self.subTest(extra=extra):
                raw = b'{"req":"alias","status":504,' + extra + b'}'
                parsed = parse_external_candidate(raw)
                self.assertIs(parsed.status, SectionStatus.ERROR)
                self.assertIn(code, parsed.reason_codes)
        valid = rb'{"req":"alias","status":504,"debug":["\ud83d\ude80","\\ud800"]}'
        self.assertIs(parse_external_candidate(valid).status, SectionStatus.PASS)

    def test_unknown_native_field_types_require_review_but_remain_scannable(self):
        header, first, *_ = FROZEN_JSONL.read_bytes().splitlines()
        obj = json.loads(first)
        obj["fields"]["status"] = True
        payload = header + b"\n" + json.dumps(obj).encode()
        parsed = parse_external_candidate(payload)
        self.assertEqual(parsed.status, SectionStatus.REVIEW)
        self.assertIn("invalid_field_type", parsed.reason_codes)
        self.assertIs(parsed.records[0].fields["status"], True)

    def test_v2_03_05_parses_frozen_markdown_and_jsonl_independently_of_renderer(self):
        md_bytes = FROZEN_MD.read_bytes()
        jsonl_bytes = FROZEN_JSONL.read_bytes()

        # Even if rendering / generation helpers raise unconditionally, parser must still work.
        with (
            mock.patch.object(
                contracts, "serialize_candidate", side_effect=RuntimeError("renderer disabled")
            ),
            mock.patch.object(
                demo_sample,
                "generate_demo_share_sample",
                side_effect=RuntimeError("generator disabled"),
            ),
        ):
            parsed_md = parse_external_candidate(md_bytes, expected_positions=EXPECTED_504_POSITIONS)
            parsed_jsonl = parse_external_candidate(
                jsonl_bytes, expected_positions=EXPECTED_504_POSITIONS
            )

        for label, result, fmt in (
            ("markdown", parsed_md, EnvelopeFormat.MARKDOWN),
            ("jsonl", parsed_jsonl, EnvelopeFormat.JSONL),
        ):
            with self.subTest(envelope=label):
                self.assertEqual(result.status, SectionStatus.PASS)
                self.assertEqual(result.envelope_format, fmt)
                self.assertEqual(result.profile, "demo_504")
                self.assertTrue(result.synthetic_demo)
                self.assertEqual(result.aligned_positions, EXPECTED_504_POSITIONS)
                self.assertEqual(result.missing_positions, ())
                self.assertEqual(result.unexpected_positions, ())
                self.assertEqual(len(result.records), 4)
                self.assertEqual(result.records[2].fields["event"], "TimeoutError")
                self.assertEqual(result.records[2].fields["line"], 42)
                self.assertIsNotNone(result.raw_text)

    def test_v2_03_05_deleting_a1_returns_review_with_missing_position(self):
        lines = FROZEN_JSONL.read_text(encoding="utf-8").splitlines(keepends=True)
        # Line 0 is header, 1=G1, 2=G2, 3=A1, 4=A2 -> delete A1 (index 3).
        without_a1 = "".join(lines[:3] + lines[4:]).encode("utf-8")
        result = parse_external_candidate(without_a1, expected_positions=EXPECTED_504_POSITIONS)
        self.assertEqual(result.status, SectionStatus.REVIEW)
        self.assertIn("missing_source_record", result.reason_codes)
        self.assertEqual(result.missing_positions, ((2, 1),))
        self.assertEqual(result.aligned_positions, ((1, 1), (1, 2), (2, 2)))

    def test_v2_03_05_duplicating_g1_returns_review(self):
        lines = FROZEN_JSONL.read_text(encoding="utf-8").splitlines(keepends=True)
        # Duplicate G1 (index 1).
        duplicated = "".join([lines[0], lines[1], lines[1]] + lines[2:]).encode("utf-8")
        result = parse_external_candidate(duplicated, expected_positions=EXPECTED_504_POSITIONS)
        self.assertEqual(result.status, SectionStatus.REVIEW)
        self.assertIn("duplicate_position", result.reason_codes)
        self.assertNotIn((1, 1), result.aligned_positions)

    def test_v2_03_05_swapping_a1_and_a2_returns_review(self):
        lines = FROZEN_JSONL.read_text(encoding="utf-8").splitlines(keepends=True)
        swapped = "".join([lines[0], lines[1], lines[2], lines[4], lines[3]]).encode("utf-8")
        result = parse_external_candidate(swapped, expected_positions=EXPECTED_504_POSITIONS)
        self.assertEqual(result.status, SectionStatus.REVIEW)
        self.assertIn("unsorted_records", result.reason_codes)
        self.assertEqual(result.aligned_positions, ())

    def test_v2_03_05_changed_version_returns_review_while_retaining_raw_text(self):
        text = FROZEN_MD.read_text(encoding="utf-8").replace('"version":1', '"version":2', 1)
        result = parse_external_candidate(
            text.encode("utf-8"), expected_positions=EXPECTED_504_POSITIONS
        )
        self.assertEqual(result.status, SectionStatus.REVIEW)
        self.assertIn("unsupported_version", result.reason_codes)
        self.assertEqual(result.raw_text, text)

    def test_v2_03_05_extra_title_or_prose_returns_review_and_preserves_text_for_residual_scan(self):
        sentinel_title = "# Incident for SYNTHETIC_USER_LEAK\n"
        prefixed = (sentinel_title + FROZEN_MD.read_text(encoding="utf-8")).encode("utf-8")
        result = parse_external_candidate(prefixed, expected_positions=EXPECTED_504_POSITIONS)
        self.assertEqual(result.status, SectionStatus.REVIEW)
        self.assertIn("extra_envelope_prose", result.reason_codes)
        self.assertIn("SYNTHETIC_USER_LEAK", result.raw_text or "")
        self.assertTrue(any("SYNTHETIC_USER_LEAK" in line for line in result.extra_prose_lines))
        # Public dict and repr never leak raw prose or sentinel values.
        self.assertNotIn("SYNTHETIC_USER_LEAK", json.dumps(result.to_public_dict()))
        self.assertNotIn("SYNTHETIC_USER_LEAK", repr(result))

        # Trailing prose after closing fence also returns review and retains prose.
        trailing = (FROZEN_MD.read_text(encoding="utf-8") + "trailing note SYNTHETIC_NOTE\n").encode(
            "utf-8"
        )
        res_trail = parse_external_candidate(trailing, expected_positions=EXPECTED_504_POSITIONS)
        self.assertEqual(res_trail.status, SectionStatus.REVIEW)
        self.assertIn("extra_envelope_prose", res_trail.reason_codes)
        self.assertTrue(any("SYNTHETIC_NOTE" in line for line in res_trail.extra_prose_lines))

    def test_v2_03_05_valid_third_party_plain_text_returns_review(self):
        third_party = b"Some external sanitizer output:\nrequest=ANON_1 status=504\n"
        result = parse_external_candidate(third_party, expected_positions=EXPECTED_504_POSITIONS)
        self.assertEqual(result.status, SectionStatus.REVIEW)
        self.assertIn("unsupported_candidate_format", result.reason_codes)
        self.assertIsNone(result.envelope_format)
        self.assertEqual(result.raw_text, third_party.decode("utf-8"))

    def test_pretty_printed_third_party_json_is_reviewed_as_one_document(self):
        payload = json.dumps(
            {
                "request_id": "EXTERNAL_REQUEST_123",
                "status": 504,
                "details": {"message": "gateway timeout"},
            },
            indent=2,
        ).encode("utf-8")
        result = parse_external_candidate(payload, external_mapping="auto")
        self.assertIs(result.status, SectionStatus.REVIEW)
        self.assertIn("unsupported_candidate_format", result.reason_codes)
        self.assertNotIn("invalid_json", result.reason_codes)
        self.assertFalse(result.external_mapped)

    def test_v2_03_05_corrupted_utf8_and_declared_syntax_errors_return_error(self):
        # Corrupted UTF-8 bytes -> ERROR (exit 2).
        bad_utf8 = FROZEN_JSONL.read_bytes() + b"\xff\xfe"
        res_utf8 = parse_external_candidate(bad_utf8, expected_positions=EXPECTED_504_POSITIONS)
        self.assertEqual(res_utf8.status, SectionStatus.ERROR)
        self.assertIn("invalid_utf8", res_utf8.reason_codes)

        # Declared traceveil-share-v1 with broken JSON syntax -> ERROR.
        broken_json = (
            FROZEN_JSONL.read_text(encoding="utf-8").splitlines()[0] + "\n{BROKEN_JSON\n"
        ).encode("utf-8")
        res_json = parse_external_candidate(broken_json)
        self.assertEqual(res_json.status, SectionStatus.ERROR)
        self.assertIn("invalid_json", res_json.reason_codes)

        # Duplicate JSON key inside declared format -> ERROR.
        dup_key = (
            FROZEN_JSONL.read_text(encoding="utf-8").splitlines()[0]
            + '\n{"source":1,"record":1,"kind":"request_gateway","fields":{"status":504,"status":200}}\n'
        ).encode("utf-8")
        res_dup = parse_external_candidate(dup_key)
        self.assertEqual(res_dup.status, SectionStatus.ERROR)
        self.assertIn("duplicate_json_key", res_dup.reason_codes)

        # Unclosed fence under declared Markdown heading -> ERROR.
        unclosed = "\n".join(FROZEN_MD.read_text(encoding="utf-8").splitlines()[:-1]).encode("utf-8")
        res_unclosed = parse_external_candidate(unclosed)
        self.assertEqual(res_unclosed.status, SectionStatus.ERROR)
        self.assertIn("unclosed_envelope_fence", res_unclosed.reason_codes)

        # Oversized candidate bytes -> ERROR.
        res_big = parse_external_candidate(b"x" * (MAX_CANDIDATE_BYTES + 1))
        self.assertEqual(res_big.status, SectionStatus.ERROR)
        self.assertIn("candidate_too_large", res_big.reason_codes)


if __name__ == "__main__":
    unittest.main()
