"""Tests for V2-08-03: local release decision & failure/gap checklist."""

from __future__ import annotations

import unittest

from traceveil.v2.bench_runner import run_benchmark_suite
from traceveil.v2.release_gate import GateEvidence, evaluate_release_gate


def _all_passing_evidence(ver: str = "0.1.0") -> list[GateEvidence]:
    return [
        GateEvidence(
            "privacy_regression",
            ver,
            "bench_secrets",
            True,
            True,
            {"leaked_cases": 0, "leaked_checkpoints": 0, "completable_passed": 135},
            candidate_digest="a" * 64,
        ),
        GateEvidence(
            "coverage_and_query",
            ver,
            "bench_runner:dev",
            True,
            True,
            {"supported_completion_rate": 1.0, "any_residual_rate": 0.0, "false_passes": 0},
            candidate_digest="a" * 64,
        ),
        GateEvidence(
            "official_frozen_bench",
            ver,
            "release_bench",
            True,
            True,
            {"is_mock_suite": False, "official_frozen_evidence": True,
             "evidence_tier": "official_frozen", "run_status": "completed",
             "leaked_cases": 0, "false_passes": 0},
            candidate_digest="a" * 64,
        ),
        GateEvidence(
            "performance",
            ver,
            "perf_bench",
            True,
            True,
            {"valid_runs": 30, "meets_time_budget": True, "meets_memory_budget": True},
            candidate_digest="a" * 64,
        ),
        GateEvidence("package_check", ver, "wheel_check", True, True, {"clean_install": True},
                     candidate_digest="a" * 64),
        GateEvidence(
            "platform_matrix",
            ver,
            "ci_matrix",
            True,
            True,
            {"verified_platforms": ["windows", "linux"]},
            candidate_digest="a" * 64,
        ),
    ]


class V20803ReleaseGateTests(unittest.TestCase):
    def test_v2_08_03_six_synthetic_scenarios_assert_status_blockers_and_gaps(self):
        # 1. Self-reported synthetic evidence cannot stand in for a readable official history chain.
        ok = evaluate_release_gate(candidate_version="0.1.0", candidate_digest="a" * 64,
                                   evidence_items=_all_passing_evidence("0.1.0"))
        self.assertEqual(ok["technical_status"], "pending_verification")
        self.assertEqual(ok["release_decision"], "pending_verification")
        self.assertEqual(ok["blockers"], [])
        self.assertFalse(ok["official_frozen_evidence"])
        self.assertIn("official_frozen_bench_history_unavailable", ok["gaps"])
        self.assertIn("performance_protocol_report_unavailable", ok["gaps"])

        # 2. One privacy leak -> ALWAYS blocked!
        one_leak = _all_passing_evidence("0.1.0")
        one_leak[0] = GateEvidence(
            "privacy_regression",
            "0.1.0",
            "bench_secrets",
            True,
            False,
            {"leaked_cases": 1, "leaked_checkpoints": 1, "completable_passed": 134},
        )
        r_leak = evaluate_release_gate(candidate_version="0.1.0", evidence_items=one_leak)
        self.assertEqual(r_leak["technical_status"], "blocked")
        self.assertEqual(r_leak["release_decision"], "blocked")
        self.assertIn("privacy_residual_leak", r_leak["blockers"])

        # 3. Reject-all (0% completion) -> ALWAYS blocked!
        rej_all = _all_passing_evidence("0.1.0")
        rej_all[1] = GateEvidence(
            "coverage_and_query",
            "0.1.0",
            "bench_runner:dev",
            True,
            False,
            {"supported_completion_rate": 0.0, "any_residual_rate": 0.0, "false_passes": 0},
        )
        r_rej = evaluate_release_gate(candidate_version="0.1.0", evidence_items=rej_all)
        self.assertEqual(r_rej["technical_status"], "blocked")
        self.assertIn("reject_all_zero_completion", r_rej["blockers"])

        # 4. Stale / cross-version evidence -> pending_verification with version_mismatch gap!
        stale = _all_passing_evidence("0.1.0")
        stale[4] = GateEvidence("package_check", "0.0.9", "wheel_check", True, True, {})
        r_stale = evaluate_release_gate(candidate_version="0.1.0", evidence_items=stale)
        self.assertEqual(r_stale["technical_status"], "pending_verification")
        self.assertIn("version_mismatch:package_check", r_stale["gaps"])

        # 5. Missing Linux platform -> pending_verification with missing_platform:linux gap!
        no_linux = _all_passing_evidence("0.1.0")
        no_linux[5] = GateEvidence(
            "platform_matrix", "0.1.0", "local_windows", True, True, {"verified_platforms": ["windows"]}
        )
        r_plat = evaluate_release_gate(candidate_version="0.1.0", evidence_items=no_linux)
        self.assertEqual(r_plat["technical_status"], "pending_verification")
        self.assertIn("missing_platform:linux", r_plat["gaps"])

        # 6. Empty manifest -> pending_verification listing empty_evidence_manifest & all missing pillars!
        r_empty = evaluate_release_gate(candidate_version="0.1.0", evidence_items=())
        self.assertEqual(r_empty["technical_status"], "pending_verification")
        self.assertIn("empty_evidence_manifest", r_empty["gaps"])
        self.assertIn("missing_evidence:official_frozen_bench", r_empty["gaps"])

    def test_v2_08_03_live_local_evidence_aggregation_reports_honest_pending_gaps(self):
        dev_bench = run_benchmark_suite("dev")
        ov = dev_bench["group_e"]["overall"]
        live_items = [
            GateEvidence(
                "privacy_regression",
                "0.1.0",
                "bench_secrets:local",
                True,
                True,
                {"leaked_cases": 0, "leaked_checkpoints": 0, "completable_passed": 135},
            ),
            GateEvidence(
                "coverage_and_query",
                "0.1.0",
                "bench_runner:dev",
                True,
                True,
                {
                    "supported_completion_rate": ov["supported_completion_rate"],
                    "any_residual_rate": ov["any_residual_rate"],
                    "false_passes": 0,
                },
            ),
            GateEvidence(
                "official_frozen_bench",
                "0.1.0",
                "release_bench:mock_only",
                False,
                False,
                {"is_mock_suite": True},
            ),
            GateEvidence(
                "platform_matrix",
                "0.1.0",
                "local_windows_py313",
                True,
                True,
                {"verified_platforms": ["windows"]},
            ),
        ]
        summary = evaluate_release_gate(candidate_version="0.1.0", evidence_items=live_items)
        # Honest: zero blockers, but MUST remain pending_verification until official frozen + Linux + wheel check!
        self.assertEqual(summary["blockers"], [])
        self.assertEqual(summary["technical_status"], "pending_verification")
        self.assertIn("official_frozen_bench_not_run_mock_only", summary["gaps"])
        self.assertIn("missing_platform:linux", summary["gaps"])


if __name__ == "__main__":
    unittest.main()
