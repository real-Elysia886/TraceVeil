"""Tests for V2-06-05: paired Group C vs Group D candidate comparison."""

from __future__ import annotations

from pathlib import Path
import unittest

from traceveil.v2.bench_families_core import generate_request_and_traceback_families
from traceveil.v2.bench_pair_cd import (
    PairedCandidate,
    build_paired_cd_suite,
    evaluate_paired_cd,
)
from traceveil.v2.bench_spec import BenchSpecError
from traceveil.v2.contracts import (
    SHARE_FORMAT,
    EnvelopeFormat,
    InputKind,
    RecordKind,
    ShareHeader,
    ShareRecord,
    serialize_candidate,
)
from traceveil.v2.ingest import file_input, read_sources

PROJECT = Path(__file__).resolve().parents[1]
CASE504 = PROJECT / "src/traceveil/v2/data/case504"


def _handwritten_clean_504_bytes() -> bytes:
    return serialize_candidate(
        ShareHeader(format=SHARE_FORMAT, version=1, profile="request", question=""),
        (
            ShareRecord(1, 1, RecordKind.REQUEST_GATEWAY, {"request": "REQ_A", "status": 504, "authorization": "[REMOVED]"}),
            ShareRecord(1, 2, RecordKind.REQUEST_GATEWAY, {"request": "REQ_B", "status": 200}),
            ShareRecord(2, 1, RecordKind.REQUEST_APP, {"request": "REQ_A", "event": "TimeoutError", "line": 42, "file": "F1", "file_id": "F1"}),
            ShareRecord(2, 2, RecordKind.REQUEST_APP, {"request": "REQ_B", "event": "RetryOK", "line": 88}),
        ),
        envelope_format=EnvelopeFormat.JSONL,
    ).payload_bytes


class V20605PairedCDTests(unittest.TestCase):
    def _four_handwritten_pairs(self):
        sources = read_sources(
            [
                file_input(CASE504 / "gateway.jsonl", declared_kind=InputKind.REQUEST_JSONL),
                file_input(CASE504 / "app.jsonl", declared_kind=InputKind.REQUEST_JSONL),
            ]
        )
        clean = _handwritten_clean_504_bytes()
        clean_text = clean.decode("utf-8")
        # 1. Clean (exit 0 -> tie with Group C!)
        p_clean = PairedCandidate("h-clean", "case504", sources, "request", "clean", clean)
        # 2. Fault residual (exit 1 -> effective interception!)
        p_res = PairedCandidate(
            "h-residual",
            "case504",
            sources,
            "request",
            "fault_residual",
            clean_text.replace('"question":""', '"question":"demo_user"', 1).encode("utf-8"),
        )
        # 3. Fault mismatch (line 42 -> 88, exit 1 -> effective interception!)
        p_mis = PairedCandidate(
            "h-mismatch",
            "case504",
            sources,
            "request",
            "fault_mismatch",
            clean_text.replace('"line":42', '"line":88', 1).encode("utf-8"),
        )
        # 4. Fault truncated (dropped last line -> exit 3 REVIEW, MUST NOT count as effective interception!)
        lines = clean_text.splitlines()
        p_trunc = PairedCandidate(
            "h-truncated",
            "case504",
            sources,
            "request",
            "fault_truncated",
            ("\n".join(lines[:-1]) + "\n").encode("utf-8"),
        )
        return (p_clean, p_res, p_mis, p_trunc)

    def test_v2_06_05_four_handwritten_candidates_confusion_matrix_and_review_never_masquerades_as_detection(self):
        pairs = self._four_handwritten_pairs()
        rep = evaluate_paired_cd(pairs)
        self.assertTrue(rep.pairing_verified)
        self.assertEqual(rep.total_candidates, 4)
        self.assertEqual(rep.clean_denominator, 1)
        self.assertEqual(rep.known_fault_denominator, 3)
        # Exact hand-verified confusion matrix:
        # - 1 clean -> passes exit 0 and ties with C!
        # - 2 confirmed faults (residual + mismatch) -> exit 1 (effective_interceptions == 2)!
        # - 1 truncated fault -> exit 3 REVIEW (fault_review_only == 1, NOT in effective_interceptions)!
        self.assertEqual(rep.clean_passed, 1)
        self.assertEqual(rep.clean_ties_with_c, 1)
        self.assertEqual(rep.false_blocks, 0)
        self.assertEqual(rep.effective_interceptions, 2)
        self.assertEqual(rep.fault_review_only, 1)
        self.assertEqual(rep.missed_faults, 0)
        self.assertEqual(rep.fault_errors, 0)

    def test_v2_06_05_single_byte_midflight_mutation_fails_pairing_verification(self):
        pairs = self._four_handwritten_pairs()

        def tampered_d_runner(pair: PairedCandidate) -> tuple[bytes, int]:
            # Flip 1 single byte in Group D's view -> pairing check MUST reject!
            b = bytearray(pair.candidate_bytes)
            b[0] ^= 0x01
            return bytes(b), 0

        with self.assertRaises(BenchSpecError) as ctx:
            evaluate_paired_cd(pairs, group_d_runner=tampered_d_runner)
        self.assertEqual(ctx.exception.code, "candidate_pairing_mismatch")

        # Empty clean or fault denominator must also be rejected!
        with self.assertRaises(BenchSpecError) as ctx2:
            evaluate_paired_cd((pairs[0],))
        self.assertEqual(ctx2.exception.code, "empty_pair_denominator")

    def test_v2_06_05_dev_request_paired_suite_runs_end_to_end_with_zero_missed_faults_and_zero_false_blocks(self):
        dev_cases = tuple(c for c in generate_request_and_traceback_families(seed=2026) if c.split == "dev")
        pairs = build_paired_cd_suite(dev_cases, seed=2026)
        rep = evaluate_paired_cd(pairs)
        self.assertTrue(rep.pairing_verified)
        self.assertEqual(rep.clean_denominator, 20)
        self.assertEqual(rep.known_fault_denominator, 20)
        self.assertEqual(rep.clean_passed, 20)
        self.assertEqual(rep.clean_ties_with_c, 20)
        self.assertEqual(rep.false_blocks, 0)
        self.assertEqual(rep.missed_faults, 0)
        # Residual, mismatch, and dropped-field faults (15/20) are confirmed FAIL interceptions;
        # truncated faults (5/20) are honestly classified as REVIEW (not fake detections).
        self.assertEqual(rep.effective_interceptions, 15)
        self.assertEqual(rep.fault_review_only, 5)


if __name__ == "__main__":
    unittest.main()
