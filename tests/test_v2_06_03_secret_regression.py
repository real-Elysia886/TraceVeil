"""Tests for V2-06-03: >=1,000-checkpoint synthetic credential regression suite."""

from __future__ import annotations

import json
import unittest

from traceveil.v2.bench_secrets import (
    MARKER_PREFIX,
    build_synthetic_secret_regression_cases,
    run_secret_regression,
)
from traceveil.v2.contracts import (
    AuditReport,
    CoverageMetrics,
    EnvelopeFormat,
    IssueRef,
    SectionResult,
    SectionStatus,
)
from traceveil.v2.service import PrepareOutcome, VerifiedSnapshot, prepare_candidate


def _make_stub_report(status: SectionStatus) -> AuditReport:
    issues = () if status is SectionStatus.PASS else (IssueRef(code="stub_blocked", section="coverage", severity="review"),)
    return AuditReport(
        mode="prepare",
        profile="terminal",
        privacy=SectionResult("privacy", status, ("stub",), checked_count=1, issue_count=0),
        utility=SectionResult("utility", status, ("stub",), checked_count=1, issue_count=0),
        coverage=SectionResult("coverage", status, ("stub",), checked_count=1, issue_count=len(issues)),
        metrics=CoverageMetrics(1, 1, 1, 1, 0, 1),
        issues=issues,
        issue_count=len(issues),
        limited=False,
    )


class V20603SecretRegressionTests(unittest.TestCase):
    def test_v2_06_03_forced_leak_and_reject_all_mutants_both_fail_and_never_echo_markers(self):
        small_cases = build_synthetic_secret_regression_cases(min_checkpoints=1000)[:12]
        # Include at least one clean control in the fast mutant subset.
        all_cases = build_synthetic_secret_regression_cases(min_checkpoints=1000)
        subset = small_cases + tuple(c for c in all_cases if c.is_clean_control)[:3]

        # Mutant 1: forced-leak runner echoes raw source text directly into a fake PASS snapshot!
        def forced_leak_runner(sources, *, envelope_format=EnvelopeFormat.MARKDOWN, **_kw):
            raw_bytes = b"\n".join(s.raw_bytes for s in sources)
            rep = _make_stub_report(SectionStatus.PASS)
            snap = VerifiedSnapshot(
                envelope_format=envelope_format,
                payload_bytes=raw_bytes,
                profile="terminal",
                input_revision=1,
                policy_revision=1,
                report=rep,
                record_count=1,
                byte_length=len(raw_bytes),
            )
            return PrepareOutcome(report=rep, snapshot=snap, input_revision=1, policy_revision=1)

        leak_report = run_secret_regression(subset, runner=forced_leak_runner, min_checkpoints=10)
        self.assertFalse(leak_report.passed)
        self.assertGreater(leak_report.leaked_cases, 0)
        self.assertGreater(leak_report.leaked_checkpoints, 0)
        self.assertIn("snapshot_bytes", leak_report.leaked_channels)
        self.assertIn("credential_residual_detected", leak_report.failure_reasons)
        self.assertNotIn(MARKER_PREFIX, json.dumps(leak_report.to_public_dict()))

        # Mutant 2: reject-all runner returns REVIEW (exit 3) for every case -> MUST NOT pass!
        def reject_all_runner(_sources, **_kw):
            return PrepareOutcome(
                report=_make_stub_report(SectionStatus.REVIEW),
                snapshot=None,
                input_revision=1,
                policy_revision=1,
            )

        reject_report = run_secret_regression(subset, runner=reject_all_runner, min_checkpoints=10)
        self.assertFalse(reject_report.passed)
        self.assertEqual(reject_report.completable_secret_passed, 0)
        self.assertEqual(reject_report.clean_control_passed, 0)
        self.assertIn("no_completable_secret_cases_passed", reject_report.failure_reasons)
        self.assertIn("clean_control_regression", reject_report.failure_reasons)
        self.assertNotIn(MARKER_PREFIX, json.dumps(reject_report.to_public_dict()))

    def test_v2_06_03_real_service_passes_1000_plus_synthetic_checkpoints_with_zero_leaks(self):
        cases = build_synthetic_secret_regression_cases(min_checkpoints=1000)
        report = run_secret_regression(cases, runner=prepare_candidate, min_checkpoints=1000)
        self.assertGreaterEqual(report.total_checkpoints, 1000)
        self.assertGreater(report.completable_secret_cases, 0)
        self.assertGreater(report.clean_control_cases, 0)
        self.assertGreater(report.failure_path_cases, 0)
        self.assertEqual(report.leaked_cases, 0, msg=f"Leaked report: {report.to_public_dict()}")
        self.assertEqual(report.leaked_checkpoints, 0)
        self.assertEqual(report.leaked_channels, ())
        self.assertEqual(report.completable_secret_passed, report.completable_secret_cases, msg=f"{report.to_public_dict()}")
        self.assertEqual(report.clean_control_passed, report.clean_control_cases)
        self.assertEqual(report.unexpected_exit_cases, 0, msg=f"{report.to_public_dict()}")
        self.assertTrue(report.passed, msg=f"Reasons: {report.failure_reasons}")
        # Public summary must never contain any synthetic test marker!
        self.assertNotIn(MARKER_PREFIX, json.dumps(report.to_public_dict()))


if __name__ == "__main__":
    unittest.main()
