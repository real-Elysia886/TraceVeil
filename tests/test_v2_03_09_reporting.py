"""Audit report aggregation: status precedence, coverage guards and safe truncation."""

from itertools import product
import json
import unittest

from traceveil.v2.contracts import (
    AuditReport, ContractError, CoverageMetrics, ExitCode, IssueRef, SectionResult,
    SectionStatus,
)
from traceveil.v2.reporting import build_audit_report, safe_error_payload


STATUS = tuple(SectionStatus)
PRIORITY = {
    SectionStatus.ERROR: 0,
    SectionStatus.FAIL: 1,
    SectionStatus.REVIEW: 2,
    SectionStatus.PASS: 3,
    SectionStatus.NA: 4,
}
METRICS = CoverageMetrics(2, 4, 3, 2, 0, 1)


def make_section(name, status, issue_count=0, reason_codes=()):
    return SectionResult(name, status, tuple(reason_codes), checked_count=4, issue_count=issue_count)


def make_issue(index):
    return IssueRef(
        code=f"synthetic_issue_{index}", section=("privacy", "utility", "coverage")[index % 3],
        severity="fail", source=1, record=index + 1,
    )


class ReportingTests(unittest.TestCase):
    def test_status_cartesian_product_uses_required_exit_priority(self):
        for statuses in product(STATUS, repeat=3):
            with self.subTest(statuses=statuses):
                report = build_audit_report(
                    make_section("privacy", statuses[0]),
                    make_section("utility", statuses[1]),
                    make_section("coverage", statuses[2]),
                    METRICS,
                )
                if SectionStatus.ERROR in statuses:
                    expected = ExitCode.ERROR
                elif SectionStatus.FAIL in statuses:
                    expected = ExitCode.FAIL
                elif SectionStatus.REVIEW in statuses or all(s is SectionStatus.NA for s in statuses):
                    expected = ExitCode.REVIEW
                else:
                    expected = ExitCode.PASS
                self.assertEqual(report.exit_code, expected)
                self.assertEqual(report.to_public_dict()["exit_code"], int(expected))

    def test_section_and_issue_input_order_do_not_change_public_report(self):
        issues = tuple(make_issue(i) for i in range(6))
        privacy = make_section("privacy", SectionStatus.FAIL, issue_count=3)
        utility = make_section("utility", SectionStatus.PASS, issue_count=1)
        coverage = make_section("coverage", SectionStatus.PASS, issue_count=0)
        first = build_audit_report(privacy, utility, coverage, METRICS, issues=issues, max_issues=4)
        second = build_audit_report(
            make_section("privacy", SectionStatus.FAIL, issue_count=3),
            make_section("utility", SectionStatus.PASS, issue_count=1),
            make_section("coverage", SectionStatus.PASS),
            METRICS, issues=tuple(reversed(issues)), max_issues=4,
        )
        self.assertEqual(first.to_public_dict(), second.to_public_dict())

    def test_uncovered_segments_upgrade_pass_or_na_to_review(self):
        metrics = CoverageMetrics(2, 4, 3, 2, 1, 1)
        for initial in (SectionStatus.PASS, SectionStatus.NA):
            with self.subTest(initial=initial):
                report = build_audit_report(
                    make_section("privacy", SectionStatus.PASS),
                    make_section("utility", SectionStatus.PASS),
                    make_section("coverage", initial), metrics,
                )
                self.assertEqual(report.coverage.status, SectionStatus.REVIEW)
                self.assertIn("uncovered_segments_present", report.coverage.reason_codes)
                self.assertEqual(report.exit_code, ExitCode.REVIEW)
                self.assertIn("uncovered_segments_present", [i.code for i in report.issues])
        failing = build_audit_report(
            make_section("privacy", SectionStatus.PASS), make_section("utility", SectionStatus.PASS),
            make_section("coverage", SectionStatus.FAIL), metrics,
        )
        self.assertEqual(failing.coverage.status, SectionStatus.FAIL)
        self.assertEqual(failing.exit_code, ExitCode.FAIL)
        error = build_audit_report(
            make_section("privacy", SectionStatus.PASS), make_section("utility", SectionStatus.PASS),
            make_section("coverage", SectionStatus.ERROR), metrics,
        )
        self.assertEqual(error.exit_code, ExitCode.ERROR)

    def test_zero_sources_or_zero_parsed_records_cannot_pass(self):
        cases = (
            CoverageMetrics(0, 0, 0, 0, 0, 0),
            CoverageMetrics(2, 0, 0, 0, 0, 0),
        )
        for metrics in cases:
            with self.subTest(metrics=metrics):
                report = build_audit_report(
                    make_section("privacy", SectionStatus.PASS),
                    make_section("utility", SectionStatus.PASS),
                    make_section("coverage", SectionStatus.PASS), metrics,
                )
                self.assertEqual(report.coverage.status, SectionStatus.REVIEW)
                self.assertIn("no_evidence", report.coverage.reason_codes)
                self.assertEqual(report.exit_code, ExitCode.REVIEW)
                self.assertIn("no_evidence", [i.code for i in report.issues])

    def test_all_na_cannot_pass_even_with_nonzero_metrics(self):
        report = build_audit_report(
            make_section("privacy", SectionStatus.NA),
            make_section("utility", SectionStatus.NA),
            make_section("coverage", SectionStatus.NA),
            METRICS,
        )
        self.assertEqual(report.exit_code, ExitCode.REVIEW)

    def test_issue_truncation_preserves_total_conclusion_and_limited_flag(self):
        issues = tuple(make_issue(i) for i in range(7))
        sections = (
            make_section("privacy", SectionStatus.FAIL, issue_count=4),
            make_section("utility", SectionStatus.PASS, issue_count=2),
            make_section("coverage", SectionStatus.PASS, issue_count=1),
        )
        full = build_audit_report(*sections, METRICS, issues=issues, max_issues=20)
        limited = build_audit_report(*sections, METRICS, issues=issues, max_issues=2)
        none = build_audit_report(*sections, METRICS, issues=issues, max_issues=0)
        self.assertEqual(full.issue_count, 7)
        self.assertEqual(limited.issue_count, full.issue_count)
        self.assertEqual(none.issue_count, full.issue_count)
        self.assertEqual(len(full.issues), 7)
        self.assertEqual(len(limited.issues), 2)
        self.assertEqual(len(none.issues), 0)
        self.assertFalse(full.limited)
        self.assertTrue(limited.limited)
        self.assertTrue(none.limited)
        self.assertEqual(full.exit_code, limited.exit_code)
        self.assertEqual(full.exit_code, none.exit_code)

    def test_truncation_keeps_distinct_reasons_and_most_severe_issue(self):
        sections = (make_section('privacy', SectionStatus.FAIL), make_section('utility', SectionStatus.REVIEW),
                    make_section('coverage', SectionStatus.REVIEW))
        noisy = [IssueRef('extra_field', 'coverage', 'review', 1, index) for index in range(1, 200)]
        privacy = IssueRef('original_value_residual', 'privacy', 'fail', 2, 3)
        gap = IssueRef('query_unmatched_request', 'utility', 'review', 1, 6)
        issues = [*noisy, gap, privacy]
        for order in (issues, issues[::-1]):
            for budget, expected in ((1, (privacy,)), (3, (noisy[0], privacy, gap)),
                                     (4, (*noisy[:2], privacy, gap))):
                report = build_audit_report(*sections, METRICS, issues=order, max_issues=budget)
                self.assertEqual(report.issues, expected)
                self.assertEqual(report.issue_count, len(issues))
                self.assertEqual(report.exit_code, ExitCode.FAIL)

    def test_uncovered_and_empty_evidence_findings_are_counted_once(self):
        for metrics, code in ((CoverageMetrics(0, 0, 0, 0, 0, 0), "no_evidence"),
                              (CoverageMetrics(1, 1, 1, 1, 2, 1), "uncovered_segments_present")):
            report = build_audit_report(
                make_section("privacy", SectionStatus.PASS),
                make_section("utility", SectionStatus.PASS),
                make_section("coverage", SectionStatus.PASS), metrics,
            )
            self.assertEqual(report.coverage.issue_count, 1)
            self.assertEqual(report.issue_count, 1)
            self.assertEqual([issue.code for issue in report.issues], [code])
            again = build_audit_report(
                make_section("privacy", SectionStatus.PASS),
                make_section("utility", SectionStatus.PASS),
                make_section("coverage", SectionStatus.PASS, issue_count=1, reason_codes=(code,)),
                metrics, issues=(IssueRef(code=code, section="coverage", severity="review"),),
            )
            self.assertEqual(again.issue_count, 1)
            self.assertEqual([issue.code for issue in again.issues], [code])

    def test_simultaneous_coverage_guards_have_distinct_counts_and_fixed_codes(self):
        metrics = CoverageMetrics(0, 0, 0, 0, 2, 0)
        report = build_audit_report(
            make_section("privacy", SectionStatus.PASS),
            make_section("utility", SectionStatus.PASS),
            make_section("coverage", SectionStatus.PASS), metrics,
        )
        self.assertEqual(report.coverage.issue_count, 2)
        self.assertEqual(report.issue_count, 2)
        self.assertEqual(report.coverage.reason_codes, ("no_evidence", "uncovered_segments_present"))
        self.assertEqual(report.exit_code, ExitCode.REVIEW)

    def test_safe_error_payload_ignores_exception_text_path_hash_and_field_names(self):
        markers = ("REPORT_PRIVATE_VALUE_801", r"C:\private\source.jsonl", "sha256:PRIVATE_HASH", "raw_user_field")
        error = RuntimeError(" | ".join(markers))
        payload = safe_error_payload(error)
        rendered = json.dumps(payload)
        self.assertEqual(payload, {"error": {"code": "internal_error"}})
        for marker in markers:
            self.assertNotIn(marker, rendered)
        self.assertEqual(safe_error_payload({"field": markers[3], "message": markers[0]}), payload)

    def test_public_report_contains_only_contract_allowlist_and_roundtrips(self):
        report = build_audit_report(
            make_section("privacy", SectionStatus.PASS),
            make_section("utility", SectionStatus.PASS),
            make_section("coverage", SectionStatus.PASS), METRICS,
            issues=(make_issue(0),),
        )
        document = report.to_public_dict()
        self.assertEqual(set(document), {
            "format", "version", "mode", "profile", "exit_code", "sections",
            "metrics", "issue_count", "limited", "issues", "synthetic_demo",
        })
        self.assertEqual(json.loads(report.to_public_json()), document)
        self.assertIsInstance(report, AuditReport)
        self.assertEqual(report.exit_code, ExitCode.PASS)

    def test_invalid_inputs_raise_fixed_contract_errors_without_echo(self):
        marker = "REPORT_PRIVATE_VALUE_801"
        with self.assertRaises(ContractError) as raised:
            build_audit_report(
                make_section("privacy", SectionStatus.PASS),
                make_section("utility", SectionStatus.PASS),
                make_section("coverage", SectionStatus.PASS), METRICS,
                issues=(marker,),
            )
        self.assertNotIn(marker, str(raised.exception) + repr(raised.exception))
        with self.assertRaises(ContractError) as raised:
            build_audit_report(
                make_section("privacy", SectionStatus.PASS),
                make_section("utility", SectionStatus.PASS),
                make_section("coverage", SectionStatus.PASS), METRICS,
                max_issues=-1,
            )
        self.assertEqual(raised.exception.code, "invalid_max_issues")


if __name__ == "__main__":
    unittest.main()
