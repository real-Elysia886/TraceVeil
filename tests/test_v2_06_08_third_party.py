"""Tests for V2-06-08: offline third-party comparison adapter and independent scoring."""

from __future__ import annotations

from pathlib import Path
import unittest

from traceveil.v2.contracts import InputKind
from traceveil.v2.ingest import file_input, read_sources
from traceveil.v2.third_party_adapter import (
    ExternalCandidateEntry,
    ThirdPartyAdapterError,
    adapt_jsonl_outputs_to_share_bytes,
    probe_local_tool,
    score_third_party_candidates,
)

PROJECT = Path(__file__).resolve().parents[1]
CASE504 = PROJECT / "src/traceveil/v2/data/case504"


class V20608ThirdPartyAdapterTests(unittest.TestCase):
    def test_v2_06_08_handwritten_clean_residual_and_unalignable_candidates_and_stub_isolation(self):
        sources = read_sources(
            [
                file_input(CASE504 / "gateway.jsonl", declared_kind=InputKind.REQUEST_JSONL),
                file_input(CASE504 / "app.jsonl", declared_kind=InputKind.REQUEST_JSONL),
            ]
        )

        # 1. Clean adapted JSONL from an external tool -> comparable, exit 0!
        clean_bytes = adapt_jsonl_outputs_to_share_bytes(
            [
                '{"request_id":"EXT_R1","status":504,"authorization":"<REDACTED>"}\n'
                '{"request_id":"EXT_R2","status":200}\n',
                '{"req":"EXT_R1","event":"TimeoutError","line":42,"file":"EXT_F1"}\n'
                '{"req":"EXT_R2","event":"RetryOK","line":88}\n',
            ]
        )
        # 2. Residual candidate (external tool forgot to remove demo_user in question/file!) -> comparable, exit 1!
        residual_bytes = clean_bytes.replace(b'"EXT_F1"', b'"/home/demo_user/shop/client.py"')
        # 3. Unalignable third-party plain text -> unsupported, exit 3 (REVIEW)!
        plain_bytes = b"External tool redacted output: 504 TimeoutError line 42 [REDACTED].\n"

        entries = (
            ExternalCandidateEntry("tp-clean", sources, "request", clean_bytes, comparable_format=True),
            ExternalCandidateEntry("tp-residual", sources, "request", residual_bytes, comparable_format=True),
            ExternalCandidateEntry("tp-plain", sources, "request", plain_bytes, comparable_format=False),
        )

        # Stub fixture scoring MUST keep external_comparison_completed == False!
        stub_report = score_third_party_candidates(
            entries,
            tool_name="example_external_tool",
            tool_version=None,
            evidence_source="stub_fixture",
        )
        self.assertEqual(stub_report["evidence_source"], "stub_fixture")
        self.assertFalse(stub_report["external_comparison_completed"])
        self.assertEqual(stub_report["status"], "pending_real_tool_run")
        self.assertEqual(stub_report["comparable_count"], 2)
        self.assertEqual(stub_report["unsupported_count"], 1)
        self.assertEqual(stub_report["comparable_exits"], {"0": 1, "1": 1, "2": 0, "3": 0})
        self.assertEqual(stub_report["unsupported_exits"], {"0": 0, "1": 0, "2": 0, "3": 1})

        # Claiming measured_local_tool without a version MUST fail!
        with self.assertRaises(ThirdPartyAdapterError) as ctx:
            score_third_party_candidates(
                entries,
                tool_name="example_external_tool",
                tool_version=None,
                evidence_source="measured_local_tool",
            )
        self.assertEqual(ctx.exception.code, "missing_measured_tool_version")

        # Missing binary probe cleanly reports missing_local_tool without error.
        probe = probe_local_tool("nonexistent_third_party_redactor_xyz_999")
        self.assertFalse(probe["available_locally"])
        self.assertEqual(probe["status"], "missing_local_tool")


if __name__ == "__main__":
    unittest.main()
