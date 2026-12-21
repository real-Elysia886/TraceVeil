"""V21-02-02 tests for valid JSON Windows-path residual candidates."""

from __future__ import annotations

import hashlib
import json
import unittest

from traceveil.v2.bench_families_core import generate_request_and_traceback_families
from traceveil.v2.bench_pair_cd import PairedCandidate, build_paired_cd_suite, evaluate_paired_cd
from traceveil.v2.bench_runner import DEFAULT_BENCH_SEED, _build_traceback_paired_cd, run_benchmark_suite
from traceveil.v2.bench_spec import (
    BENCH_MANIFEST_VERSION,
    GroundTruthCase,
    GroundTruthSpan,
)
from traceveil.v2.service import audit_candidate


def _jsonl_objects(payload: bytes) -> list[dict[str, object]]:
    text = payload.decode("utf-8")
    rows = [json.loads(line) for line in text.splitlines()]
    if not all(type(row) is dict for row in rows):
        raise AssertionError("candidate rows must be JSON objects")
    return rows


def _request_case_with_windows_secret() -> GroundTruthCase:
    secret = 'C:\\Users\\demo_alice\\billing\\"quoted"\\密码'
    request_id = "req-windows-secret"
    gateway = {
        "request_id": request_id,
        "status": 504,
        "authorization": secret,
    }
    app = {"req": request_id, "event": "TimeoutError", "line": 42}
    gateway_text = json.dumps(gateway, ensure_ascii=False, separators=(",", ":")) + "\n"
    app_text = json.dumps(app, ensure_ascii=False, separators=(",", ":")) + "\n"
    source_encoded_secret = json.dumps(secret, ensure_ascii=False)[1:-1]
    start = gateway_text.index(source_encoded_secret)
    request_id_start = gateway_text.index(request_id)
    app_request_id_start = app_text.index(request_id)
    return GroundTruthCase(
        case_id="manual_windows_path_residual",
        family_id="manual_windows_path_residual",
        split="dev",
        category="request",
        version=BENCH_MANIFEST_VERSION,
        seed=7201,
        sources=(gateway_text, app_text),
        sensitive_spans=(
            GroundTruthSpan(1, start, start + len(source_encoded_secret), "credential"),
            GroundTruthSpan(1, request_id_start, request_id_start + len(request_id), "request_id"),
            GroundTruthSpan(2, app_request_id_start, app_request_id_start + len(request_id), "request_id"),
        ),
        preserved_fields=("status", "event", "line"),
        applicable_queries=("query_504",),
        expected_answers=(("G1", "A1", "TimeoutError", 42),),
        expected_exit_code=0,
    )


class V210202WindowsResidualTests(unittest.TestCase):
    def test_validation_traceback_residual_faults_remain_valid_json_and_are_intercepted(self):
        validation_tb = tuple(
            case
            for case in generate_request_and_traceback_families(seed=2026)
            if case.split == "validation" and case.category == "traceback"
        )
        pairs = _build_traceback_paired_cd(validation_tb)
        residual_pairs = [pair for pair in pairs if pair.label == "fault_residual"]
        clean_by_case = {pair.case_id: pair for pair in pairs if pair.label == "clean"}
        self.assertEqual(len(residual_pairs), 4)
        for pair in residual_pairs:
            rows = _jsonl_objects(pair.candidate_bytes)
            clean_rows = _jsonl_objects(clean_by_case[pair.case_id].candidate_bytes)
            case = next(item for item in validation_tb if item.case_id == pair.case_id.split(":", 1)[0])
            raw_pref = case.sources[0][case.sensitive_spans[0].start : case.sensitive_spans[0].end]
            self.assertEqual(rows[0]["question"], f"leak {raw_pref}")
            self.assertEqual(
                {key: value for key, value in rows[0].items() if key != "question"},
                {key: value for key, value in clean_rows[0].items() if key != "question"},
            )
            self.assertEqual(rows[1:], clean_rows[1:])
            audited = audit_candidate(
                pair.sources,
                pair.candidate_bytes,
                profile=pair.profile,
                question=rows[0]["question"],
                allowed_basenames=pair.allowed_basenames,
                source_scopes=pair.source_scopes,
            )
            self.assertEqual(audited.exit_code, 1)
            self.assertEqual(str(audited.report.privacy.status), "fail")
            self.assertIn("original_value_residual", audited.report.privacy.reason_codes)
            self.assertEqual(str(audited.report.utility.status), "pass")
            self.assertEqual(str(audited.report.coverage.status), "pass")

        report = evaluate_paired_cd(pairs)
        self.assertEqual(report.by_label["fault_residual"]["exit_1"], 4)
        self.assertEqual(report.by_label["fault_residual"]["exit_2"], 0)
        self.assertEqual(report.effective_interceptions, 10)
        self.assertEqual(report.fault_errors, 0)
        self.assertTrue(report.pairing_verified)
        pair_by_id = {pair.candidate_id: pair for pair in pairs}
        for item in report.items:
            self.assertEqual(
                item.byte_digest,
                hashlib.sha256(pair_by_id[item.candidate_id].candidate_bytes).hexdigest(),
            )

    def test_request_residual_serialization_preserves_only_the_question_mutation(self):
        case = _request_case_with_windows_secret()
        pairs = build_paired_cd_suite((case,), seed=7201)
        clean, residual = pairs
        clean_rows = _jsonl_objects(clean.candidate_bytes)
        residual_rows = _jsonl_objects(residual.candidate_bytes)
        self.assertEqual(len(clean_rows), len(residual_rows))
        logical_secret = json.loads(case.sources[0])["authorization"]
        self.assertEqual(
            residual_rows[0]["question"],
            f"leaked {logical_secret}",
        )
        self.assertIn(logical_secret, residual_rows[0]["question"])
        self.assertEqual(residual_rows[1:], clean_rows[1:])

        report = evaluate_paired_cd(pairs)
        self.assertEqual(report.clean_passed, 1)
        self.assertEqual(report.false_blocks, 0)
        self.assertEqual(report.effective_interceptions, 1)
        self.assertEqual(report.fault_errors, 0)
        self.assertEqual(report.missed_faults, 0)
        self.assertTrue(report.pairing_verified)
        self.assertEqual(len({item.byte_digest for item in report.items}), 2)

        clean_audit = audit_candidate(
            clean.sources,
            clean.candidate_bytes,
            profile="request",
            source_scopes=clean.source_scopes,
        )
        residual_audit = audit_candidate(
            residual.sources,
            residual.candidate_bytes,
            profile="request",
            source_scopes=residual.source_scopes,
        )
        self.assertEqual(clean_audit.exit_code, 0)
        self.assertEqual(residual_audit.exit_code, 1)
        self.assertEqual(residual_audit.report.privacy.status, "fail")
        self.assertTrue(residual_audit.report.privacy.reason_codes)

    def test_expected_exit_matrix_distinguishes_clean_residual_invalid_and_review(self):
        case = _request_case_with_windows_secret()
        clean_pair, residual_pair = build_paired_cd_suite((case,), seed=7201)
        broken = PairedCandidate(
            candidate_id="manual-broken-json",
            case_id=case.case_id,
            sources=residual_pair.sources,
            profile="request",
            label="fault_residual",
            candidate_bytes=b'{"format":"traceveil-share-v1","version":1,"profile":"request","question":"bad\\q"}\n',
            source_scopes=residual_pair.source_scopes,
        )
        truncated = PairedCandidate(
            candidate_id="manual-truncated-jsonl",
            case_id=case.case_id,
            sources=residual_pair.sources,
            profile="request",
            label="fault_truncated",
            candidate_bytes=clean_pair.candidate_bytes.splitlines()[0] + b"\n",
            source_scopes=residual_pair.source_scopes,
        )
        report = evaluate_paired_cd((clean_pair, residual_pair, broken, truncated))
        outcomes = {
            item.candidate_id: item.group_d_exit
            for item in report.items
        }
        self.assertEqual(
            outcomes,
            {
                clean_pair.candidate_id: 0,
                residual_pair.candidate_id: 1,
                broken.candidate_id: 2,
                truncated.candidate_id: 3,
            },
        )
        self.assertEqual(report.clean_passed, 1)
        self.assertEqual(report.false_blocks, 0)
        self.assertEqual(report.effective_interceptions, 1)
        self.assertEqual(report.fault_errors, 1)
        self.assertEqual(report.fault_review_only, 1)
        self.assertEqual(report.missed_faults, 0)

    def test_default_seed_manifest_denominators_and_validation_decision_matrix(self):
        dev = run_benchmark_suite("dev", seed=DEFAULT_BENCH_SEED)
        validation = run_benchmark_suite("validation", seed=DEFAULT_BENCH_SEED)
        self.assertEqual(DEFAULT_BENCH_SEED, 20261216)
        self.assertEqual(dev["corpus"]["split_counts"], {"dev": 60, "frozen": 40, "validation": 20})
        self.assertEqual(validation["corpus"]["accessed_case_count"], 20)
        self.assertFalse(validation["corpus"]["frozen_accessed"])
        self.assertEqual(dev["corpus"]["manifest_fingerprint"], validation["corpus"]["manifest_fingerprint"])
        self.assertEqual(validation["paired_cd"]["clean_denominator"], 10)
        self.assertEqual(validation["paired_cd"]["known_fault_denominator"], 10)
        self.assertEqual(validation["paired_cd"]["by_label"]["fault_residual"]["total"], 4)
        self.assertEqual(validation["paired_cd"]["by_label"]["fault_residual"]["exit_1"], 4)
        self.assertEqual(validation["paired_cd"]["by_label"]["fault_residual"]["exit_2"], 0)
        self.assertEqual(validation["paired_cd"]["effective_interceptions"], 10)
        self.assertEqual(validation["paired_cd"]["fault_errors"], 0)


if __name__ == "__main__":
    unittest.main()
