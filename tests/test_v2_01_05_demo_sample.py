"""Tests for V2-01-05: deterministic demo-only share sample & frozen byte fixtures."""

from __future__ import annotations

import json
from pathlib import Path
import tempfile
import unittest

from traceveil.v2.contracts import (
    SHARE_FORMAT,
    ContractError,
    EnvelopeFormat,
    parse_candidate_bytes,
)
from traceveil.v2.demo_sample import (
    BUNDLED_CASE504_DIR,
    FROZEN_DEMO_JSONL_PATH,
    FROZEN_DEMO_MARKDOWN_PATH,
    build_demo_share_from_records,
    generate_demo_share_sample,
    load_frozen_demo_bytes,
)


def _independent_read_jsonl_lines(raw_bytes: bytes) -> list[dict]:
    """Read pure JSONL bytes with Python stdlib only."""
    text = raw_bytes.decode("utf-8")
    assert "\r" not in text, "expected LF-only output"
    return [json.loads(line) for line in text.splitlines()]


def _independent_read_markdown_jsonl_lines(raw_bytes: bytes) -> tuple[str, list[dict]]:
    """Read traceveil-share-v1 Markdown envelope with Python stdlib only."""
    text = raw_bytes.decode("utf-8")
    assert "\r" not in text, "expected LF-only output"
    lines = text.splitlines()
    assert lines[0] == f"# TraceVeil Share ({SHARE_FORMAT})"
    assert lines[1] == ""
    assert lines[2].startswith("```") and lines[2].endswith("jsonl")
    fence = lines[2][:-len("jsonl")]
    assert lines[-1] == fence
    return lines[0], [json.loads(line) for line in lines[3:-1]]


class V20105DemoSampleTests(unittest.TestCase):
    def test_v2_01_05_deterministic_generation_and_frozen_byte_match(self):
        first = generate_demo_share_sample()
        second = generate_demo_share_sample()
        from_noid = generate_demo_share_sample(noid=True)

        # Byte-for-byte identical across repeated runs and no-id variant.
        self.assertEqual(first.candidate_markdown.payload_bytes, second.candidate_markdown.payload_bytes)
        self.assertEqual(first.candidate_jsonl.payload_bytes, second.candidate_jsonl.payload_bytes)
        self.assertEqual(first.candidate_markdown.payload_bytes, from_noid.candidate_markdown.payload_bytes)
        self.assertEqual(first.candidate_jsonl.payload_bytes, from_noid.candidate_jsonl.payload_bytes)

        # Matches checked-in frozen demo byte fixtures byte-for-byte.
        self.assertTrue(FROZEN_DEMO_MARKDOWN_PATH.is_file())
        self.assertTrue(FROZEN_DEMO_JSONL_PATH.is_file())
        self.assertEqual(load_frozen_demo_bytes(EnvelopeFormat.MARKDOWN), first.candidate_markdown.payload_bytes)
        self.assertEqual(load_frozen_demo_bytes(EnvelopeFormat.JSONL), first.candidate_jsonl.payload_bytes)

        # Strict contract parser accepts both frozen samples.
        parsed_md = parse_candidate_bytes(load_frozen_demo_bytes(EnvelopeFormat.MARKDOWN), expected_format=EnvelopeFormat.MARKDOWN)
        parsed_jsonl = parse_candidate_bytes(load_frozen_demo_bytes(EnvelopeFormat.JSONL), expected_format=EnvelopeFormat.JSONL)
        self.assertEqual(parsed_md.header, parsed_jsonl.header)
        self.assertEqual(parsed_md.records, parsed_jsonl.records)
        self.assertTrue(parsed_md.header.synthetic_demo)

    def test_v2_01_05_stdlib_inspection_preserves_diagnostics_and_blocks_forbidden_strings(self):
        bundle = generate_demo_share_sample()
        jsonl_rows = _independent_read_jsonl_lines(bundle.candidate_jsonl.payload_bytes)
        _, md_rows = _independent_read_markdown_jsonl_lines(bundle.candidate_markdown.payload_bytes)
        self.assertEqual(jsonl_rows, md_rows)

        header = jsonl_rows[0]
        records = jsonl_rows[1:]
        self.assertEqual(header["format"], SHARE_FORMAT)
        self.assertEqual(header["version"], 1)
        self.assertEqual(header["profile"], "demo_504")
        self.assertTrue(header["synthetic_demo"])

        # All four source positions and diagnostic fields preserved.
        self.assertEqual([(r["source"], r["record"]) for r in records], [(1, 1), (1, 2), (2, 1), (2, 2)])
        self.assertEqual(records[0]["fields"], {"request": "REQ_01", "status": 504, "authorization": "[REMOVED]"})
        self.assertEqual(records[1]["fields"], {"request": "REQ_02", "status": 200})
        self.assertEqual(records[2]["fields"], {"request": "REQ_01", "event": "TimeoutError", "line": 42, "file": "client.py"})
        self.assertEqual(records[3]["fields"], {"request": "REQ_02", "event": "RetryOK", "line": 88})

        # Verify summary explicitly marks demo-only status.
        self.assertTrue(bundle.summary["synthetic_demo"])
        self.assertTrue(bundle.summary["demo_only"])
        self.assertEqual(bundle.summary["record_count"], 4)
        self.assertEqual(bundle.summary["source_count"], 2)

        # Read ground truth privacy test values via stdlib and verify zero presence everywhere.
        truth = json.loads((BUNDLED_CASE504_DIR / "ground_truth.json").read_text(encoding="utf-8"))
        forbidden = [
            value
            for group in truth["privacy_test_values"].values()
            for value in group
        ] + ["/home/", "shop/client.py", "G1", "G2", "A1", "A2"]
        combined = (
            bundle.candidate_markdown.payload_bytes.decode("utf-8")
            + bundle.candidate_jsonl.payload_bytes.decode("utf-8")
            + json.dumps(dict(bundle.summary), ensure_ascii=False)
        )
        for token in forbidden:
            with self.subTest(forbidden=token):
                self.assertNotIn(token, combined)

    def test_v2_01_05_rejects_external_user_path_without_returning_raw_text(self):
        with tempfile.TemporaryDirectory() as tmp:
            external = Path(tmp) / "user_logs"
            external.mkdir()
            sentinel = "USER_SECRET_TOKEN_DO_NOT_ECHO_999"
            (external / "gateway.jsonl").write_text(
                json.dumps({"request_id": "r-17", "status": 504, "authorization": sentinel}) + "\n"
                + json.dumps({"request_id": "r-28", "status": 200}) + "\n",
                encoding="utf-8",
            )
            (external / "app.jsonl").write_text(
                json.dumps({"req": "r-17", "event": "TimeoutError", "line": 42}) + "\n"
                + json.dumps({"req": "r-28", "event": "RetryOK", "line": 88}) + "\n",
                encoding="utf-8",
            )
            with self.assertRaises(ContractError) as ctx:
                generate_demo_share_sample(source_dir=external)
            self.assertEqual(ctx.exception.code, "demo_only_external_input_rejected")
            self.assertNotIn(sentinel, str(ctx.exception))
            self.assertNotIn(str(external), str(ctx.exception))

    def test_v2_01_05_rejects_missing_records_or_unexpected_values_without_fallback(self):
        sentinel = "RAW_MISSING_RECORD_SECRET_888"
        gw_one = [{"request_id": "r-17", "status": 504, "authorization": sentinel}]
        app_two = [
            {"req": "r-17", "event": "TimeoutError", "line": 42},
            {"req": "r-28", "event": "RetryOK", "line": 88},
        ]
        with self.assertRaises(ContractError) as ctx:
            build_demo_share_from_records(gw_one, app_two)
        self.assertEqual(ctx.exception.code, "demo_missing_required_record")
        self.assertNotIn(sentinel, str(ctx.exception))

        # Unexpected non-demo request_id rejected without echoing it.
        gw_bad_req = [
            {"request_id": sentinel, "status": 504},
            {"request_id": "r-28", "status": 200},
        ]
        with self.assertRaises(ContractError) as ctx:
            build_demo_share_from_records(gw_bad_req, app_two)
        self.assertEqual(ctx.exception.code, "demo_unexpected_request_value")
        self.assertNotIn(sentinel, str(ctx.exception))

        # Unexpected file basename rejected without echoing raw path.
        app_bad_file = [
            {"req": "r-17", "event": "TimeoutError", "line": 42, "file": f"/home/{sentinel}/other.py"},
            {"req": "r-28", "event": "RetryOK", "line": 88},
        ]
        gw_two = [
            {"request_id": "r-17", "status": 504},
            {"request_id": "r-28", "status": 200},
        ]
        with self.assertRaises(ContractError) as ctx:
            build_demo_share_from_records(gw_two, app_bad_file)
        self.assertEqual(ctx.exception.code, "demo_disallowed_basename")
        self.assertNotIn(sentinel, str(ctx.exception))


if __name__ == "__main__":
    unittest.main()
