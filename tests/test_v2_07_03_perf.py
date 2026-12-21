"""Tests for V2-07-03: 1 MiB synthetic performance benchmark, nearest-rank P95, and OS RSS."""

from __future__ import annotations

import json
import platform
import unittest

from traceveil.v2.perf_bench import (
    PerfSampleRun,
    TARGET_SAMPLE_BYTES,
    _expected_memory_metric,
    build_1mib_representative_sample,
    get_process_peak_memory_mib,
    nearest_rank_percentile,
    run_perf_benchmark,
    summarize_perf_runs,
)


class V20703PerfBenchTests(unittest.TestCase):
    def test_v2_07_03_nearest_rank_p95_on_1_to_30_equals_29_and_failures_are_counted_not_dropped(self):
        # Fixed 1..30 input -> nearest-rank P95 MUST be exact 29!
        self.assertEqual(nearest_rank_percentile(list(range(1, 31)), 95.0), 29)
        self.assertEqual(nearest_rank_percentile(list(reversed(range(1, 31))), 95.0), 29)
        self.assertIsNone(nearest_rank_percentile([], 95.0))

        # Simulate 30 runs where run #17 fails -> failed_runs == 1, valid_runs == 29, never silently dropped!
        runs = []
        memory_metric = _expected_memory_metric(platform.system())
        self.assertIsNotNone(memory_metric, "unsupported test platform")
        for idx in range(1, 31):
            if idx == 17:
                runs.append(
                    PerfSampleRun(
                        run_index=idx,
                        ok=False,
                        cold_start_ms=None,
                        parse_ms=None,
                        project_render_ms=None,
                        verify_ms=None,
                        total_ms=None,
                        peak_memory_mib=None,
                        memory_metric="unavailable",
                        error_code="simulated_failure",
                    )
                )
            else:
                runs.append(
                    PerfSampleRun(
                        run_index=idx,
                        ok=True,
                        cold_start_ms=5.0,
                        parse_ms=float(idx),
                        project_render_ms=float(idx) * 2.0,
                        verify_ms=float(idx) * 3.0,
                        total_ms=float(idx) * 6.0,
                        peak_memory_mib=40.0 + idx * 0.1,
                        memory_metric=memory_metric,
                    )
                )

        summary = summarize_perf_runs(runs, sample_bytes=TARGET_SAMPLE_BYTES)
        self.assertEqual(summary["attempted_runs"], 30)
        self.assertEqual(summary["valid_runs"], 29)
        self.assertEqual(summary["failed_runs"], 1)
        self.assertEqual(summary["failure_codes"], {"simulated_failure": 1})
        self.assertEqual(summary["dominant_stage"], "verify_ms")
        self.assertEqual(summary["slowest_run"]["run_index"], 30)
        self.assertTrue(summary["budgets"]["meets_time_budget"])
        self.assertTrue(summary["budgets"]["meets_memory_budget"])

        # Missing OS memory metric is explicitly listed in missing_metrics!
        no_mem = summarize_perf_runs(
            [PerfSampleRun(1, True, 1.0, 1.0, 1.0, 1.0, 3.0, None, "missing_os_memory_api")],
            sample_bytes=1024,
        )
        self.assertIn("process_peak_memory_mib", no_mem["missing_metrics"])
        self.assertFalse(no_mem["budgets"]["meets_memory_budget"])

    def test_v2_07_03_real_process_memory_and_isolated_subprocess_smoke_with_no_raw_markers(self):
        peak_mib, metric = get_process_peak_memory_mib()
        self.assertIsNotNone(peak_mib)
        assert peak_mib is not None
        self.assertGreater(peak_mib, 0.0)
        self.assertIn("mib", metric)
        self.assertNotIn("tracemalloc", metric)

        # Verify 1 MiB generator produces >= 1 MiB synthetic payload.
        gw, app = build_1mib_representative_sample(target_bytes=TARGET_SAMPLE_BYTES)
        self.assertGreaterEqual(len(gw) + len(app), TARGET_SAMPLE_BYTES)

        # Run 3 real isolated child processes on a representative workload to verify end-to-end measurement & zero secret echo.
        summary = run_perf_benchmark(valid_target=3, sample_bytes=64 * 1024)
        self.assertEqual(summary["attempted_runs"], 3)
        self.assertEqual(summary["valid_runs"], 3)
        self.assertEqual(summary["failed_runs"], 0)
        self.assertIsNotNone(summary["p95_total_ms"])
        self.assertIsNotNone(summary["max_peak_memory_mib"])
        serialized = json.dumps(summary)
        self.assertNotIn("SYNTH_PERF_TOKEN_", serialized)
        self.assertNotIn("perf_user", serialized)


if __name__ == "__main__":
    unittest.main()
