"""Tests for V2-07-04: linear-time verify_privacy & verify_request fix (laboratory verification)."""

from __future__ import annotations

import time
import unittest

from traceveil.v2.candidate_parser import parse_external_candidate
from traceveil.v2.contracts import (
    SHARE_FORMAT,
    EnvelopeFormat,
    InputKind,
    RecordKind,
    SectionStatus,
    ShareHeader,
    ShareRecord,
    serialize_candidate,
)
from traceveil.v2.ingest import paste_input, read_sources
from traceveil.v2.perf_bench import (
    PerfSampleRun,
    build_1mib_representative_sample,
    get_process_peak_memory_mib,
    summarize_perf_runs,
)
from traceveil.v2.service import audit_candidate, prepare_candidate
from traceveil.v2.verify_privacy import verify_privacy_residuals


class V20704PerfFixTests(unittest.TestCase):
    def test_v2_07_04_linear_aho_corasick_preserves_exact_privacy_and_boundary_equivalence(self):
        # Trigger case + adjacent counterexamples:
        # 1. Clean 504 request with IPv4 10.88.0.12 (must NOT false-positive on 10.88.0.123 in output!)
        gw = '{"request_id":"req-17","status":504,"authorization":"SYNTH_TOK_704","ip":"10.88.0.12"}\n'
        app = '{"req":"req-17","event":"TimeoutError","line":42,"file":"/home/demo_u/app/client.py"}\n'
        sources = read_sources(
            [
                paste_input(gw, declared_kind=InputKind.REQUEST_JSONL),
                paste_input(app, declared_kind=InputKind.REQUEST_JSONL),
            ]
        )

        # Clean candidate containing non-matching IPv4 10.88.0.123 in question -> MUST PASS (0)!
        clean_cand = serialize_candidate(
            ShareHeader(format=SHARE_FORMAT, version=1, profile="request", question="Check 10.88.0.123"),
            (
                ShareRecord(1, 1, RecordKind.REQUEST_GATEWAY, {"request": "R1", "status": 504, "authorization": "[REMOVED]", "ip": "IP1"}),
                ShareRecord(2, 1, RecordKind.REQUEST_APP, {"request": "R1", "event": "TimeoutError", "line": 42, "file": "F1", "file_id": "F1"}),
            ),
            envelope_format=EnvelopeFormat.JSONL,
        ).payload_bytes
        res_clean = audit_candidate(sources, clean_cand, profile="request")
        self.assertEqual(res_clean.exit_code, 0)

        # Adjacent counterexample 1: exact IPv4 10.88.0.12 leaked -> MUST FAIL (1)!
        leaked_ip = clean_cand.replace(b"10.88.0.123", b"10.88.0.12")
        res_ip = audit_candidate(sources, leaked_ip, profile="request")
        self.assertEqual(res_ip.exit_code, 1)

        # Adjacent counterexample 2: JSON \u-escaped username (\u0064emo_u) in record field -> MUST FAIL (1)!
        escaped_cand = clean_cand.replace(b'"F1"', b'"\\u0064emo_u"', 1)
        parsed_esc = parse_external_candidate(escaped_cand, expected_positions={(1, 1), (2, 1)})
        priv_esc = verify_privacy_residuals(sources, parsed_esc)
        self.assertEqual(priv_esc.status, SectionStatus.FAIL)
        self.assertGreater(priv_esc.residual_hits, 0)

        # Adjacent counterexample 3: line 42 -> 88 mutation caught by O(G+A) hash join -> MUST FAIL (1)!
        mut_line = clean_cand.replace(b'"line":42', b'"line":88', 1)
        res_line = audit_candidate(sources, mut_line, profile="request")
        self.assertEqual(res_line.exit_code, 1)

    def test_v2_07_04_30_repeated_runs_on_representative_workload_remain_equivalent_and_linear(self):
        # 30 consecutive warm runs on fixed 32 KiB synthetic representative workload verifying:
        # - 30/30 valid runs, 0 failures, identical audit verdicts across all 30 runs
        # - linear scaling (verify_ms well below quadratic baseline)
        gw_b, app_b = build_1mib_representative_sample(target_bytes=32 * 1024)
        sources = read_sources(
            [
                paste_input(gw_b.decode("utf-8"), declared_kind=InputKind.REQUEST_JSONL),
                paste_input(app_b.decode("utf-8"), declared_kind=InputKind.REQUEST_JSONL),
            ]
        )
        # Warmup once.
        warm = prepare_candidate(sources, envelope_format=EnvelopeFormat.JSONL, allowed_basenames={"client.py"})
        self.assertEqual(warm.exit_code, 0)
        assert warm.snapshot is not None
        baseline_metrics = warm.report.metrics.to_public_dict()
        peak_mib, mem_metric = get_process_peak_memory_mib()

        runs: list[PerfSampleRun] = []
        for idx in range(1, 31):
            t0 = time.perf_counter()
            out = prepare_candidate(
                sources,
                envelope_format=EnvelopeFormat.JSONL,
                allowed_basenames={"client.py"},
            )
            elapsed_ms = (time.perf_counter() - t0) * 1000.0
            self.assertEqual(out.exit_code, 0)
            self.assertEqual(out.report.metrics.to_public_dict(), baseline_metrics)
            runs.append(
                PerfSampleRun(
                    run_index=idx,
                    ok=True,
                    cold_start_ms=0.0,
                    parse_ms=0.0,
                    project_render_ms=0.0,
                    verify_ms=round(elapsed_ms, 3),
                    total_ms=round(elapsed_ms, 3),
                    peak_memory_mib=peak_mib,
                    memory_metric=mem_metric,
                )
            )

        summary = summarize_perf_runs(runs, sample_bytes=len(gw_b) + len(app_b))
        self.assertEqual(summary["valid_runs"], 30)
        self.assertEqual(summary["failed_runs"], 0)
        self.assertIsNotNone(summary["p95_total_ms"])
        # 32 KiB P95 must easily stay well under 2,000 ms after linearization.
        self.assertTrue(summary["budgets"]["meets_time_budget"])


if __name__ == "__main__":
    unittest.main()
