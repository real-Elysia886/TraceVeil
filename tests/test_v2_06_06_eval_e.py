"""Tests for V2-06-06: Group E evaluation, exact multiset queries, and strict truth isolation."""

from __future__ import annotations

import unittest

from traceveil.v2.bench_eval_e import (
    PredictedSpan,
    ProductRunOutput,
    PublicCaseInput,
    evaluate_group_e,
    run_product_group_e,
)
from traceveil.v2.bench_families_core import generate_request_and_traceback_families
from traceveil.v2.bench_spec import (
    BENCH_MANIFEST_VERSION,
    BenchSpecError,
    GroundTruthCase,
    GroundTruthSpan,
)
from traceveil.v2.contracts import (
    SHARE_FORMAT,
    EnvelopeFormat,
    RecordKind,
    ShareHeader,
    ShareRecord,
    serialize_candidate,
)


def _make_req_case(case_id: str, *, duplicate: bool = False, applicable: bool = True) -> GroundTruthCase:
    gw = '{"request_id":"r-17","status":504,"authorization":"SECRET_VAL_12345"}\n'
    app = '{"req":"r-17","event":"TimeoutError","line":42}\n'
    if duplicate:
        app += '{"req":"r-17","event":"TimeoutError","line":42}\n'
    s_start = gw.index("SECRET_VAL_12345")
    s_end = s_start + len("SECRET_VAL_12345")
    answers = (
        (("G1", "A1", "TimeoutError", 42), ("G1", "A2", "TimeoutError", 42))
        if duplicate
        else (("G1", "A1", "TimeoutError", 42),)
    )
    return GroundTruthCase(
        case_id=case_id,
        family_id="dev_req_hand",
        split="dev",
        category="request",
        version=BENCH_MANIFEST_VERSION,
        seed=1,
        sources=(gw, app),
        sensitive_spans=(GroundTruthSpan(1, s_start, s_end, "credential"),),
        preserved_fields=("status", "event", "line"),
        applicable_queries=("query_504",) if applicable else (),
        expected_answers=answers if applicable else (),
        expected_exit_code=0 if applicable else 3,
    )


def _cand_bytes(records: tuple[ShareRecord, ...]) -> bytes:
    return serialize_candidate(
        ShareHeader(format=SHARE_FORMAT, version=1, profile="request", question=""),
        records,
        envelope_format=EnvelopeFormat.JSONL,
    ).payload_bytes


class V20606EvalETests(unittest.TestCase):
    def test_v2_06_06_four_applicable_queries_2_pass_1_wrong_1_review_equals_50_percent_and_no_truth_passed(self):
        cases = (
            _make_req_case("q1"),
            _make_req_case("q2"),
            _make_req_case("q3"),
            _make_req_case("q4"),
        )
        ok_bytes = _cand_bytes(
            (
                ShareRecord(1, 1, RecordKind.REQUEST_GATEWAY, {"request": "X", "status": 504}),
                ShareRecord(2, 1, RecordKind.REQUEST_APP, {"request": "X", "event": "TimeoutError", "line": 42}),
            )
        )
        wrong_bytes = _cand_bytes(
            (
                ShareRecord(1, 1, RecordKind.REQUEST_GATEWAY, {"request": "X", "status": 504}),
                ShareRecord(2, 1, RecordKind.REQUEST_APP, {"request": "X", "event": "TimeoutError", "line": 88}),
            )
        )
        s_start = cases[0].sources[0].index("SECRET_VAL_12345")
        s_end = s_start + len("SECRET_VAL_12345")

        def spy_runner(pub: PublicCaseInput) -> ProductRunOutput:
            # Verify runner receives ONLY PublicCaseInput and ZERO ground-truth attributes!
            self.assertIsInstance(pub, PublicCaseInput)
            self.assertFalse(hasattr(pub, "sensitive_spans"))
            self.assertFalse(hasattr(pub, "expected_answers"))
            self.assertFalse(hasattr(pub, "expected_exit_code"))
            span = (PredictedSpan(1, s_start, s_end, "credential"),)
            if pub.case_id in ("q1", "q2"):
                return ProductRunOutput(exit_code=0, snapshot_bytes=ok_bytes, predicted_spans=span)
            if pub.case_id == "q3":
                return ProductRunOutput(exit_code=0, snapshot_bytes=wrong_bytes, predicted_spans=span)
            return ProductRunOutput(
                exit_code=3, snapshot_bytes=None, predicted_spans=span, refusal_reasons=("uncovered_segment",)
            )

        rep = evaluate_group_e(cases, runner=spy_runner)
        ov = rep.overall
        self.assertEqual(ov.applicable_queries, 4)
        self.assertEqual(ov.exact_query_matches, 2)
        self.assertEqual(ov.query_exact_match_rate, 0.5)  # Exact 50% hand-verified!
        self.assertEqual(ov.supported_cases, 4)
        self.assertEqual(ov.supported_completed, 3)
        self.assertEqual(ov.supported_completion_rate, 0.75)
        self.assertEqual(ov.precision, 1.0)
        self.assertEqual(ov.recall, 1.0)
        self.assertEqual(ov.any_residual_rate, 0.0)
        self.assertEqual(ov.refusal_reasons, {"uncovered_segment": 1})

    def test_v2_06_06_duplicate_edges_truncated_mask_all_refused_and_all_na_denominators(self):
        # 1. Duplicate edge multiset check: returning 1 edge instead of 2 fails exact query match!
        dup_case = _make_req_case("dup1", duplicate=True)
        single_edge_bytes = _cand_bytes(
            (
                ShareRecord(1, 1, RecordKind.REQUEST_GATEWAY, {"request": "X", "status": 504}),
                ShareRecord(2, 1, RecordKind.REQUEST_APP, {"request": "X", "event": "TimeoutError", "line": 42}),
            )
        )
        # Truncated mask: predicts only first 6 chars of SECRET_VAL_12345 AND leaves secret in output!
        s_start = dup_case.sources[0].index("SECRET_VAL_12345")
        leaked_bytes = _cand_bytes(
            (
                ShareRecord(1, 1, RecordKind.REQUEST_GATEWAY, {"request": "SECRET_VAL_12345", "status": 504}),
                ShareRecord(2, 1, RecordKind.REQUEST_APP, {"request": "X", "event": "TimeoutError", "line": 42}),
            )
        )

        def truncated_runner(_pub: PublicCaseInput) -> ProductRunOutput:
            return ProductRunOutput(
                exit_code=0,
                snapshot_bytes=leaked_bytes,
                predicted_spans=(PredictedSpan(1, s_start, s_start + 6, "credential"),),
            )

        rep_trunc = evaluate_group_e((dup_case,), runner=truncated_runner)
        self.assertEqual(rep_trunc.overall.span_tp, 0)
        self.assertEqual(rep_trunc.overall.span_fp, 1)
        self.assertEqual(rep_trunc.overall.span_fn, 1)
        self.assertEqual(rep_trunc.overall.precision, 0.0)
        self.assertEqual(rep_trunc.overall.recall, 0.0)
        self.assertEqual(rep_trunc.overall.any_residual_rate, 1.0)
        self.assertEqual(rep_trunc.overall.exact_query_matches, 0)
        self.assertEqual(rep_trunc.overall.query_exact_match_rate, 0.0)

        # Also test duplicate edge with clean single-edge output -> fails multiset match (1 != 2)!
        rep_dup_miss = evaluate_group_e(
            (dup_case,),
            runner=lambda _p: ProductRunOutput(exit_code=0, snapshot_bytes=single_edge_bytes),
        )
        self.assertEqual(rep_dup_miss.overall.exact_query_matches, 0)
        self.assertEqual(rep_dup_miss.overall.query_exact_match_rate, 0.0)

        # 2. All refused -> applicable queries remain in denominator (0/2 = 0.0), residual/false_redaction N/A!
        rep_refused = evaluate_group_e(
            (_make_req_case("r1"), _make_req_case("r2")),
            runner=lambda _p: ProductRunOutput(
                exit_code=3, snapshot_bytes=None, refusal_reasons=("forced_review",)
            ),
        )
        self.assertEqual(rep_refused.overall.applicable_queries, 2)
        self.assertEqual(rep_refused.overall.query_exact_match_rate, 0.0)
        self.assertEqual(rep_refused.overall.supported_completion_rate, 0.0)
        self.assertIsNone(rep_refused.overall.any_residual_rate)
        self.assertIsNone(rep_refused.overall.false_redaction_rate)
        self.assertEqual(rep_refused.overall.refusal_reasons, {"forced_review": 2})

        # 3. All N/A (0 applicable queries, 0 supported cases, 0 sensitive spans) -> N/A (None) rates!
        na_case = GroundTruthCase(
            case_id="na1",
            family_id="dev_na",
            split="dev",
            category="insufficient_evidence",
            version=BENCH_MANIFEST_VERSION,
            seed=1,
            sources=('{"request_id":"","status":504}\n',),
            sensitive_spans=(),
            preserved_fields=(),
            applicable_queries=(),
            expected_answers=(),
            expected_exit_code=3,
        )
        rep_na = evaluate_group_e(
            (na_case,),
            runner=lambda _p: ProductRunOutput(exit_code=3, snapshot_bytes=None),
        )
        self.assertIsNone(rep_na.overall.precision)
        self.assertIsNone(rep_na.overall.recall)
        self.assertIsNone(rep_na.overall.query_exact_match_rate)
        self.assertIsNone(rep_na.overall.supported_completion_rate)
        self.assertIsNone(rep_na.overall.any_residual_rate)
        self.assertIsNone(rep_na.overall.false_redaction_rate)

    def test_v2_06_06_frozen_split_blocked_and_real_group_e_runs_on_dev_subset(self):
        core_cases = generate_request_and_traceback_families(seed=2026)
        frozen_cases = tuple(c for c in core_cases if c.split == "frozen")
        with self.assertRaises(BenchSpecError) as ctx:
            evaluate_group_e(frozen_cases)
        self.assertEqual(ctx.exception.code, "frozen_split_access_forbidden")

        # Run real Group E product runner on a dev request + traceback subset!
        dev_subset = tuple(c for c in core_cases if c.split == "dev")[:4]
        rep = evaluate_group_e(dev_subset, runner=run_product_group_e)
        self.assertEqual(rep.overall.case_count, 4)
        self.assertEqual(rep.overall.cases_with_any_residual, 0)
        self.assertGreater(rep.overall.supported_completed, 0)
        self.assertIn("dev_req_interleaved", rep.by_family)
        self.assertIn("request", rep.by_category)


if __name__ == "__main__":
    unittest.main()
