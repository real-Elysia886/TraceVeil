"""Tests for V2-03-04: traceveil-share-v1 final candidate serializer."""

from __future__ import annotations

from pathlib import Path
import unittest

from traceveil.v2.candidate_parser import parse_external_candidate
from traceveil.v2.contracts import (
    MAX_CANDIDATE_BYTES,
    SHARE_FORMAT,
    ContractError,
    EnvelopeFormat,
    InputKind,
    RecordKind,
    SectionStatus,
    ShareHeader,
    ShareRecord,
)
from traceveil.v2.ingest import file_input, read_sources
from traceveil.v2.project import project_sources
from traceveil.v2.render import render_candidate, render_projection

PROJECT = Path(__file__).resolve().parents[1]
CASE504 = PROJECT / "src/traceveil/v2/data/case504"


class V20304RenderTests(unittest.TestCase):
    def test_v2_03_04_deterministic_byte_snapshots_and_independent_roundtrip(self):
        sources = read_sources(
            [
                file_input(CASE504 / "gateway.jsonl", declared_kind=InputKind.REQUEST_JSONL),
                file_input(CASE504 / "app.jsonl", declared_kind=InputKind.REQUEST_JSONL),
            ]
        )
        projection = project_sources(
            sources,
            question="Why did r-17 return 504 on client.py?",
            allowed_basenames={"client.py"},
        )
        self.assertEqual(projection.status, SectionStatus.PASS)

        for fmt in (EnvelopeFormat.MARKDOWN, EnvelopeFormat.JSONL):
            with self.subTest(envelope=str(fmt)):
                r1 = render_projection(projection, envelope_format=fmt, revision=1)
                r2 = render_projection(projection, envelope_format=fmt, revision=1)
                # Identical projection produces identical byte snapshots, UTF-8 LF only, no BOM.
                self.assertEqual(r1.payload_bytes, r2.payload_bytes)
                self.assertEqual(r1.render_count, 1)
                self.assertFalse(r1.payload_bytes.startswith(b"\xef\xbb\xbf"))
                self.assertNotIn(b"\r", r1.payload_bytes)
                self.assertEqual(r1.to_text().encode("utf-8"), r1.payload_bytes)

                # Output contains no local summary, raw path, or secret.
                decoded = r1.to_text()
                for forbidden in (
                    "DEMO_ONLY_NOT_A_CREDENTIAL",
                    "demo_user",
                    "/home/",
                    "r-17",
                    "r-28",
                    "effective_entities",
                    "dispositions",
                ):
                    self.assertNotIn(forbidden, decoded)

                # Independent V2-03-05 parser restores exact allowed projection & positions.
                parsed = parse_external_candidate(
                    r1.payload_bytes,
                    expected_positions={(1, 1), (1, 2), (2, 1), (2, 2)},
                )
                self.assertEqual(parsed.status, SectionStatus.PASS)
                self.assertEqual(parsed.envelope_format, fmt)
                self.assertEqual(parsed.extra_prose_lines, ())
                self.assertEqual(len(parsed.records), 4)
                self.assertEqual(
                    [(rec.source, rec.record, rec.kind) for rec in parsed.records],
                    [(rec.source, rec.record, str(rec.kind)) for rec in projection.records],
                )

    def test_v2_03_04_question_fences_angle_brackets_controls_and_synthetic_secrets_do_not_escape(self):
        dirty_question = (
            "Check ```jsonl\n````` <script>alert(1)</script> \x1b[31mRED\x1b[0m\x07 "
            "Bearer SYNTH_SECRET_TOKEN_99999 /home/alice_dev/secret/app.py "
            "alice@corp.example"
        )
        header = ShareHeader(
            format=SHARE_FORMAT,
            version=1,
            profile="request",
            question=dirty_question,
        )
        records = (
            ShareRecord(
                source=1,
                record=1,
                kind=RecordKind.REQUEST_GATEWAY,
                fields={"request": "REQ-0001", "status": 504},
            ),
        )
        rendered = render_candidate(header, records, envelope_format=EnvelopeFormat.MARKDOWN)
        # Dynamic backtick fence must strictly exceed the 5-backtick run inside question (>= 6).
        self.assertIsNotNone(rendered.fence_length)
        assert rendered.fence_length is not None
        self.assertGreaterEqual(rendered.fence_length, 6)

        text = rendered.to_text()
        self.assertNotIn("\r", text)
        self.assertNotIn("\x1b", text)
        self.assertNotIn("\x07", text)
        self.assertNotIn("<script>", text)
        self.assertNotIn("</script>", text)
        self.assertNotIn("SYNTH_SECRET_TOKEN_99999", text)
        self.assertNotIn("/home/alice_dev/secret/", text)
        self.assertNotIn("alice@corp.example", text)
        self.assertIn("\\u003cscript\\u003e", text)

        # Single controlled content block: independent parser succeeds with ZERO extra prose lines!
        parsed = parse_external_candidate(
            rendered.payload_bytes,
            expected_positions={(1, 1)},
        )
        self.assertEqual(parsed.status, SectionStatus.PASS)
        self.assertEqual(parsed.envelope_format, EnvelopeFormat.MARKDOWN)
        self.assertEqual(parsed.extra_prose_lines, ())
        self.assertEqual(len(parsed.records), 1)
        self.assertEqual(parsed.records[0].fields["status"], 504)

    def test_v2_03_04_exact_8mib_accepted_and_8mib_plus_1_rejected(self):
        base_records = (
            ShareRecord(
                source=1,
                record=1,
                kind=RecordKind.REQUEST_GATEWAY,
                fields={"request": "REQ-0001", "status": 504},
            ),
        )
        for fmt in (EnvelopeFormat.JSONL, EnvelopeFormat.MARKDOWN):
            with self.subTest(envelope=str(fmt)):
                probe = render_candidate(
                    ShareHeader(format=SHARE_FORMAT, version=1, profile="request", question=""),
                    base_records,
                    envelope_format=fmt,
                )
                overhead = probe.byte_length
                exact_pad_len = MAX_CANDIDATE_BYTES - overhead
                self.assertGreater(exact_pad_len, 0)

                exact_header = ShareHeader(
                    format=SHARE_FORMAT,
                    version=1,
                    profile="request",
                    question="a" * exact_pad_len,
                )
                exact_rendered = render_candidate(
                    exact_header, base_records, envelope_format=fmt
                )
                self.assertEqual(exact_rendered.byte_length, MAX_CANDIDATE_BYTES)

                # Independent parser also accepts the exact 8 MiB candidate!
                parsed = parse_external_candidate(
                    exact_rendered.payload_bytes, expected_positions={(1, 1)}
                )
                self.assertEqual(parsed.status, SectionStatus.PASS)
                self.assertEqual(parsed.byte_length, MAX_CANDIDATE_BYTES)

                # Exactly 8 MiB + 1 byte must be rejected!
                over_header = ShareHeader(
                    format=SHARE_FORMAT,
                    version=1,
                    profile="request",
                    question="a" * (exact_pad_len + 1),
                )
                with self.assertRaises(ContractError) as ctx:
                    render_candidate(over_header, base_records, envelope_format=fmt)
                self.assertEqual(ctx.exception.code, "candidate_too_large")


if __name__ == "__main__":
    unittest.main()
