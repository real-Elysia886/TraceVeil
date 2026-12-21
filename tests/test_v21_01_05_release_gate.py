"""V21-01-05 release-gate regression coverage."""

from __future__ import annotations

import random
import unittest

from traceveil.v2.release_gate import GateEvidence, evaluate_release_gate


def _passing(version: str = "2.1.0", digest: str | None = None) -> list[GateEvidence]:
    return [
        GateEvidence("privacy_regression", version, "privacy-bench", True, True,
                     {"leaked_cases": 0, "leaked_checkpoints": 0, "completable_passed": 20}, digest),
        GateEvidence("coverage_and_query", version, "coverage-bench", True, True,
                     {"supported_completion_rate": 1.0, "any_residual_rate": 0.0, "false_passes": 0}, digest),
        GateEvidence("official_frozen_bench", version, "mock-mechanism-only", True, True,
                     {"is_mock_suite": True, "official_frozen_evidence": False,
                      "evidence_tier": "mock_mechanism_only", "run_status": "completed",
                      "leaked_cases": 0, "false_passes": 0}, digest),
        GateEvidence("performance", version, "perf-bench", True, True,
                     {"valid_runs": 30, "meets_time_budget": True, "meets_memory_budget": True}, digest),
        GateEvidence("package_check", version, "wheel-check", True, True, {"clean_install": True}, digest),
        GateEvidence("platform_matrix", version, "ci-matrix", True, True,
                     {"verified_platforms": ["windows", "linux"]}, digest),
    ]


class V210105ReleaseGateTests(unittest.TestCase):
    def test_self_reported_mechanism_evidence_without_history_stays_pending(self):
        result = evaluate_release_gate(candidate_version="2.1.0", evidence_items=_passing())
        self.assertEqual(result["technical_status"], "pending_verification")
        self.assertEqual(result["release_decision"], "pending_verification")
        self.assertEqual(result["blockers"], [])
        self.assertIn("official_frozen_bench_not_run_mock_only", result["gaps"])
        self.assertIn("performance_protocol_report_unavailable", result["gaps"])
        self.assertEqual(result["stale_evidence"], [])

    def test_failure_cannot_be_overwritten_by_later_pass_or_reordering(self):
        failure = GateEvidence("privacy_regression", "2.1.0", "privacy-adversarial", True, False,
                               {"leaked_cases": 1, "leaked_checkpoints": 1, "completable_passed": 19})
        for items in ([failure, *_passing()], [*_passing(), failure]):
            result = evaluate_release_gate(candidate_version="2.1.0", evidence_items=items)
            self.assertEqual(result["technical_status"], "blocked")
            self.assertEqual(result["release_decision"], "blocked")
            self.assertIn("privacy_residual_leak", result["blockers"])

    def test_random_order_and_same_candidate_pass_do_not_clear_failure(self):
        failure = GateEvidence("coverage_and_query", "2.1.0", "coverage-adversarial", True, False,
                               {"supported_completion_rate": 0.0, "any_residual_rate": 0.0, "false_passes": 0})
        records = [failure, *_passing(), GateEvidence(
            "coverage_and_query", "2.1.0", "coverage-followup", True, True,
            {"supported_completion_rate": 1.0, "any_residual_rate": 0.0, "false_passes": 0})]
        for seed in range(10):
            shuffled = records[:]
            random.Random(seed).shuffle(shuffled)
            result = evaluate_release_gate(candidate_version="2.1.0", evidence_items=shuffled)
            self.assertEqual(result["technical_status"], "blocked")
            self.assertIn("reject_all_zero_completion", result["blockers"])

    def test_negative_empty_bool_and_zero_denominator_metrics_are_blocked(self):
        cases = [
            GateEvidence("privacy_regression", "2.1.0", "bad", True, True,
                         {"leaked_cases": -1, "leaked_checkpoints": 0, "completable_passed": 20}),
            GateEvidence("privacy_regression", "2.1.0", "bad", True, True,
                         {"leaked_cases": False, "leaked_checkpoints": 0, "completable_passed": 20}),
            GateEvidence("coverage_and_query", "2.1.0", "bad", True, True,
                         {"supported_completion_rate": 1.0, "any_residual_rate": 0.0, "false_passes": 0, "denominator": 0}),
            GateEvidence("privacy_regression", "2.1.0", "bad", True, True, {}),
        ]
        for bad in cases:
            records = [bad] + [item for item in _passing() if item.pillar != bad.pillar]
            result = evaluate_release_gate(candidate_version="2.1.0", evidence_items=records)
            self.assertEqual(result["release_decision"], "blocked")

    def test_empty_source_and_nonfinite_float_are_blocked(self):
        bad = GateEvidence("coverage_and_query", "2.1.0", "", True, True,
                           {"supported_completion_rate": float("nan"), "any_residual_rate": 0.0, "false_passes": 0})
        records = [bad] + [item for item in _passing() if item.pillar != bad.pillar]
        result = evaluate_release_gate(candidate_version="2.1.0", evidence_items=records)
        self.assertEqual(result["technical_status"], "blocked")
        self.assertIn("invalid_source:coverage_and_query", result["blockers"])

    def test_stale_version_and_digest_are_separate_and_cannot_fill_current_pillar(self):
        stale = _passing("2.0.9", "b" * 64)
        result = evaluate_release_gate(candidate_version="2.1.0", candidate_digest="a" * 64, evidence_items=stale)
        self.assertEqual(result["technical_status"], "pending_verification")
        self.assertEqual(len(result["stale_evidence"]), 6)
        self.assertIn("version_mismatch:package_check", result["gaps"])
        self.assertIn("missing_evidence:package_check", result["gaps"])

    def test_mock_frozen_bench_remains_pending_without_claiming_pass(self):
        records = _passing()
        records[2] = GateEvidence("official_frozen_bench", "2.1.0", "mock-only", False, False, {"is_mock_suite": True})
        result = evaluate_release_gate(candidate_version="2.1.0", evidence_items=records)
        self.assertEqual(result["technical_status"], "pending_verification")
        self.assertEqual(result["blockers"], [])
        self.assertIn("official_frozen_bench_not_run_mock_only", result["gaps"])

    def test_new_candidate_digest_can_clear_old_candidate_failure(self):
        old_failure = GateEvidence("privacy_regression", "2.1.0", "old-failing", True, False,
                                   {"leaked_cases": 1, "leaked_checkpoints": 1, "completable_passed": 19}, "b" * 64)
        result = evaluate_release_gate(candidate_version="2.1.0", candidate_digest="a" * 64,
                                       evidence_items=[old_failure, *_passing("2.1.0", "a" * 64)])
        self.assertEqual(result["technical_status"], "pending_verification")
        self.assertEqual(result["release_decision"], "pending_verification")
        self.assertFalse(result["official_frozen_evidence"])
        self.assertEqual(len(result["stale_evidence"]), 1)

    def test_extension_pillar_failure_and_unmeasured_gap_are_visible(self):
        failed = evaluate_release_gate(candidate_version="2.1.0", evidence_items=[
            *_passing(), GateEvidence("security_scan", "2.1.0", "security", True, False, {"findings": 1})])
        self.assertEqual(failed["technical_status"], "blocked")
        self.assertIn("evidence_failed:security_scan", failed["blockers"])

        unmeasured = evaluate_release_gate(candidate_version="2.1.0", evidence_items=[
            *_passing(), GateEvidence("security_scan", "2.1.0", "security", False, False, {})])
        self.assertEqual(unmeasured["technical_status"], "pending_verification")
        self.assertIn("unmeasured_evidence:security_scan", unmeasured["gaps"])

    def test_package_install_flag_must_be_true(self):
        records = _passing()
        records[4] = GateEvidence("package_check", "2.1.0", "wheel-check", True, True, {"clean_install": False})
        result = evaluate_release_gate(candidate_version="2.1.0", evidence_items=records)
        self.assertEqual(result["technical_status"], "blocked")
        self.assertIn("package_check_failed", result["blockers"])

    def test_identity_and_metric_types_are_strict(self):
        records = _passing()
        records[1] = GateEvidence("coverage_and_query", "2.1.0", "coverage", True, True,
                                  {"supported_completion_rate": 1.5, "any_residual_rate": 0.0, "false_passes": 0})
        self.assertEqual(evaluate_release_gate(candidate_version="2.1.0", evidence_items=records)["technical_status"], "blocked")

        records = _passing()
        records[3] = GateEvidence("performance", "2.1.0", "perf", True, True,
                                  {"valid_runs": 30.5, "meets_time_budget": True, "meets_memory_budget": True})
        self.assertEqual(evaluate_release_gate(candidate_version="2.1.0", evidence_items=records)["technical_status"], "blocked")

        records = _passing()
        records[5] = GateEvidence("platform_matrix", "2.1.0", "matrix", True, True,
                                  {"verified_platforms": ["windows", "linux", 123]})
        self.assertEqual(evaluate_release_gate(candidate_version="2.1.0", evidence_items=records)["technical_status"], "blocked")

        records = _passing()
        records[0] = GateEvidence("privacy_regression", "2.1.0", "privacy", "yes", 1,
                                  {"leaked_cases": 0, "leaked_checkpoints": 0, "completable_passed": 20})
        self.assertEqual(evaluate_release_gate(candidate_version="2.1.0", evidence_items=records)["technical_status"], "blocked")

        self.assertEqual(evaluate_release_gate(candidate_version="", evidence_items=_passing())["technical_status"], "blocked")
        self.assertEqual(evaluate_release_gate(candidate_version="2.1.0", candidate_digest="", evidence_items=_passing())["technical_status"], "blocked")


if __name__ == "__main__":
    unittest.main()
