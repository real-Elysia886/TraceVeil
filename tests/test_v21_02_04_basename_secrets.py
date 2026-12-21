"""V21-02-04 regressions for basename annotations and secret leak channels."""

from __future__ import annotations

import json
from types import SimpleNamespace
import unittest

from traceveil.v2.bench_eval_e import (
    ANNOTATION_SCHEMA_VERSION,
    LEGACY_ANNOTATION_SCHEMA_VERSION,
    canonicalize_category,
    evaluate_group_e,
)
from traceveil.v2.bench_families_core import generate_request_and_traceback_families
from traceveil.v2.bench_families_extra import generate_terminal_and_insufficient_families
from traceveil.v2.bench_secrets import (
    SecretRegressionCase,
    build_synthetic_secret_regression_cases,
    run_secret_regression,
)
from traceveil.v2.bench_runner import DEFAULT_BENCH_SEED
from traceveil.v2.candidate_parser import parse_external_candidate
from traceveil.v2.contracts import (
    EnvelopeFormat,
    FindingCategory,
    InputKind,
    SectionStatus,
    SHARE_FORMAT,
    MARKDOWN_HEADING,
)
from traceveil.v2.ingest import paste_input, read_sources
from traceveil.v2.service import prepare_candidate
from traceveil.v2.verify_privacy import verify_privacy_residuals


_LEGACY_FALSE_POSITIVES = {
    "dev_req_interleaved": 10,
    "dev_req_retry": 10,
    "dev_tb_chain": 20,
    "dev_insuff_truncated": 10,
}
_LEGACY_VALIDATION_FALSE_POSITIVES = {
    "val_tb_same_basename": 20,
    "val_term_ansi": 10,
}


def _short_id_source():
    text = (
        '{"request_id":"xy","status":504,'
        '"authorization":"SYNTH_INVALID_MARKER_SHORT_ID_NOTREAL"}\n'
    )
    return read_sources([paste_input(text, declared_kind=InputKind.REQUEST_JSONL)])


def _markdown_candidate(*, question: str, extra_prose: str | None = None) -> bytes:
    header = {
        "format": SHARE_FORMAT,
        "version": 1,
        "profile": "request",
        "question": question,
    }
    record = {
        "source": 1,
        "record": 1,
        "kind": "request_gateway",
        "fields": {
            "request": "G1",
            "status": 504,
            "authorization": "[REMOVED]",
        },
    }
    jsonl = "\n".join(
        json.dumps(row, ensure_ascii=False, separators=(",", ":"))
        for row in (header, record)
    )
    payload = f"{MARKDOWN_HEADING}\n\n```jsonl\n{jsonl}\n```\n"
    if extra_prose is not None:
        payload += f"{extra_prose}\n"
    return payload.encode("utf-8")


def _secret_case(markers: tuple[str, ...]) -> SecretRegressionCase:
    text = "status=504 error=TimeoutError line=42\n" + "\n".join(
        f"Bearer {marker}" for marker in markers
    )
    return SecretRegressionCase(
        case_id="channel-probe",
        context="channel_probe",
        sources=read_sources([paste_input(text, declared_kind=InputKind.TERMINAL_TEXT)]),
        question="Synthetic channel probe",
        markers=markers,
        completable=True,
        is_clean_control=False,
        expected_exit_codes=(0,),
    )


class V210204BasenameSecretsTests(unittest.TestCase):
    def test_filename_and_path_prefix_have_distinct_canonical_categories(self):
        self.assertEqual(canonicalize_category(FindingCategory.PATH_PREFIX), "path_prefix")
        self.assertEqual(canonicalize_category(FindingCategory.FILENAME), "filename")

    def test_short_id_review_does_not_mask_later_confirmed_context_failure(self):
        (source,) = _short_id_source()
        ambiguous_candidate = parse_external_candidate(
            _markdown_candidate(question="xy standalone"),
            expected_positions={(1, 1)},
        )
        ambiguous = verify_privacy_residuals((source,), ambiguous_candidate)
        self.assertIs(ambiguous.status, SectionStatus.REVIEW)
        self.assertTrue(
            any(
                issue.code == "ambiguous_short_identifier_residual"
                and issue.severity == "review"
                for issue in ambiguous.issues
            )
        )

        confirmed_candidate = parse_external_candidate(
            _markdown_candidate(
                question="xy standalone",
                extra_prose="request_id=xy",
            ),
            expected_positions={(1, 1)},
        )
        self.assertIs(confirmed_candidate.status, SectionStatus.REVIEW)
        confirmed = verify_privacy_residuals((source,), confirmed_candidate)
        self.assertIs(confirmed.status, SectionStatus.FAIL)
        self.assertTrue(
            any(
                issue.code == "short_identifier_residual"
                and issue.severity == "fail"
                for issue in confirmed.issues
            )
        )

    def test_default_seed_family_truth_separates_filenames_from_path_prefixes(self):
        cases = (
            *generate_request_and_traceback_families(seed=DEFAULT_BENCH_SEED),
            *generate_terminal_and_insufficient_families(seed=DEFAULT_BENCH_SEED),
        )
        relevant = [
            case
            for case in cases
            if case.family_id
            in {
                "dev_req_interleaved",
                "dev_req_retry",
                "dev_tb_chain",
                "dev_insuff_truncated",
                "val_tb_same_basename",
                "val_term_ansi",
            }
        ]
        filename_spans = [
            span
            for case in relevant
            for span in case.sensitive_spans
            if span.category == "filename"
        ]
        path_spans = [
            span
            for case in relevant
            for span in case.sensitive_spans
            if span.category == "path_prefix"
        ]
        self.assertEqual(len(filename_spans), 80)
        self.assertEqual(len(path_spans), 80)
        for case in relevant:
            for span in case.sensitive_spans:
                source = case.sources[span.source - 1]
                value = source[span.start : span.end]
                if span.category == "filename":
                    self.assertNotIn("/", value)
                    self.assertNotIn("\\", value)
                    self.assertTrue(value.endswith(".py"))
                elif span.category == "path_prefix":
                    self.assertTrue(value.endswith(("/", "\\")))

    def test_legacy_fp_view_and_new_category_confusion_matrix_are_both_reproducible(self):
        cases = (
            *generate_request_and_traceback_families(seed=DEFAULT_BENCH_SEED),
            *generate_terminal_and_insufficient_families(seed=DEFAULT_BENCH_SEED),
        )
        selected = tuple(
            case
            for case in cases
            if case.family_id
            in {*_LEGACY_FALSE_POSITIVES, *_LEGACY_VALIDATION_FALSE_POSITIVES}
        )
        report = evaluate_group_e(selected)

        self.assertEqual(report.annotation_schema, ANNOTATION_SCHEMA_VERSION)
        self.assertEqual(report.annotation_schema, "v2.1-basename-split")
        self.assertEqual(report.legacy_annotation_schema, LEGACY_ANNOTATION_SCHEMA_VERSION)
        self.assertEqual(report.legacy_annotation_schema, "v2.0-basename-merged")
        self.assertIn("omits separate filename truth spans", report.legacy_annotation_note)
        self.assertEqual(report.overall.case_count, 60)
        self.assertEqual(report.overall.supported_cases, 50)
        self.assertEqual(report.overall.applicable_queries, 50)
        self.assertEqual(report.overall.exact_query_matches, 50)
        self.assertEqual(report.overall.span_fp, 0)
        self.assertEqual(report.overall.span_fn, 0)
        self.assertEqual(report.legacy_span_overall.fp, 80)
        self.assertEqual(report.legacy_span_overall.fn, 0)

        for family_id, false_positives in {
            **_LEGACY_FALSE_POSITIVES,
            **_LEGACY_VALIDATION_FALSE_POSITIVES,
        }.items():
            self.assertEqual(report.legacy_span_by_family[family_id].fp, false_positives)
            self.assertEqual(
                report.legacy_span_by_family_category[family_id]["path_prefix"].fp,
                false_positives,
            )
            self.assertEqual(report.by_family[family_id].span_fp, 0)
            self.assertEqual(report.span_by_family_category[family_id]["filename"].tp, false_positives)
            self.assertEqual(report.span_by_family_category[family_id]["filename"].fp, 0)
            self.assertEqual(report.span_by_family_category[family_id]["filename"].fn, 0)

        public = report.to_public_dict()
        self.assertEqual(public["legacy_span_overall"]["fp"], 80)
        self.assertEqual(public["span_by_category"]["filename"], {"tp": 80, "fp": 0, "fn": 0})
        self.assertEqual(
            sum(report.legacy_span_by_family[family].fp for family in _LEGACY_FALSE_POSITIVES),
            50,
        )
        self.assertEqual(
            sum(
                report.legacy_span_by_family[family].fp
                for family in _LEGACY_VALIDATION_FALSE_POSITIVES
            ),
            30,
        )

    def test_basename_secret_cases_cover_path_identity_and_allowlist_difference(self):
        cases = build_synthetic_secret_regression_cases(min_checkpoints=1000)
        by_id = {case.case_id: case for case in cases}
        self.assertEqual(by_id["sec-basename-sensitive"].allowed_basenames, ())
        self.assertEqual(by_id["sec-basename-allowlisted"].allowed_basenames, ("client.py",))
        self.assertIn("client.py", by_id["sec-basename-sensitive"].sources[0].raw_text)
        self.assertIn("billing_a", by_id["sec-basename-sensitive"].sources[0].raw_text)
        self.assertIn("shipping_b", by_id["sec-basename-sensitive"].sources[0].raw_text)

        sensitive = by_id["sec-basename-sensitive"]
        allowlisted = by_id["sec-basename-allowlisted"]
        outcomes = [
            prepare_candidate(
                case.sources,
                envelope_format=case.envelope_format,
                question=case.question,
                allowed_basenames=case.allowed_basenames,
            )
            for case in (sensitive, allowlisted)
        ]
        for case, outcome in zip((sensitive, allowlisted), outcomes):
            self.assertEqual(outcome.exit_code, 0)
            self.assertIsNotNone(outcome.snapshot)
            self.assertTrue(outcome.report.to_public_json())
            self.assertFalse(any(marker.encode() in outcome.snapshot.payload_bytes for marker in case.markers))
            self.assertNotIn(b"billing_a", outcome.snapshot.payload_bytes)
            self.assertNotIn(b"shipping_b", outcome.snapshot.payload_bytes)
        self.assertNotIn(b"client.py", outcomes[0].snapshot.payload_bytes)
        self.assertIn(b"client.py", outcomes[1].snapshot.payload_bytes)

        contexts = {case.context for case in cases}
        self.assertTrue(
            {
                "json_escaped_windows_path",
                "basename_sensitive",
                "basename_allowlist",
                "multiline_pem",
                "adjacent_punct",
            }.issubset(contexts)
        )

    def test_synthetic_secret_regression_has_minimum_unique_checkpoints_and_zero_leaks(self):
        cases = build_synthetic_secret_regression_cases(min_checkpoints=1000)
        report = run_secret_regression(cases, min_checkpoints=1000)
        self.assertTrue(report.passed, report.failure_reasons)
        self.assertGreaterEqual(report.total_checkpoints, 1000)
        self.assertGreaterEqual(report.total_occurrences, report.total_checkpoints)
        self.assertEqual(
            report.duplicate_occurrences,
            report.total_occurrences - report.total_checkpoints,
        )
        self.assertGreater(report.duplicate_occurrences, 0)
        self.assertEqual(report.missing_checkpoint_markers, 0)
        self.assertEqual(report.duplicate_checkpoint_markers, 0)
        self.assertEqual(report.leaked_cases, 0)
        self.assertEqual(report.leaked_checkpoints, 0)
        self.assertEqual(report.leaked_channels, ())
        self.assertEqual(report.runner_exception_cases, 0)
        self.assertGreater(report.exported_cases, 0)
        self.assertGreater(report.exported_checkpoints, 0)
        self.assertEqual(report.exported_leaked_checkpoints, 0)
        self.assertEqual(report.exported_residual_rate, 0.0)
        self.assertEqual(report.result_counts["error"], report.exit_counts["2"])
        self.assertEqual(report.result_counts["success"], report.exit_counts["0"])
        self.assertEqual(
            report.result_counts["rejected"],
            report.exit_counts["1"] + report.exit_counts["3"],
        )
        self.assertGreater(report.clean_control_passed, 0)
        self.assertGreater(report.completable_secret_passed, 0)
        public_json = json.dumps(report.to_public_dict(), ensure_ascii=True)
        self.assertNotIn("SYNTH_INVALID_MARKER_", public_json)

    def test_secret_regression_checks_snapshot_and_public_report_bytes(self):
        markers = tuple(f"SYNTH_INVALID_MARKER_CHANNEL_{i}_NOTREAL" for i in range(2))
        case = _secret_case(markers)

        class FakeSnapshot:
            escaped_marker = r"\u0053" + markers[0][1:]
            payload_bytes = f"candidate contains {escaped_marker}".encode("utf-8")

            def to_text(self):
                return self.payload_bytes.decode("utf-8")

        class FakeReport:
            def to_public_json(self):
                return json.dumps({"detail": markers[1]})

        outcome = SimpleNamespace(
            exit_code=0,
            snapshot=FakeSnapshot(),
            report=FakeReport(),
        )
        report = run_secret_regression((case,), runner=lambda *_args, **_kwargs: outcome, min_checkpoints=2)
        self.assertEqual(report.leaked_checkpoints, 2)
        self.assertEqual(set(report.leaked_channels), {"snapshot_bytes", "report_json"})
        self.assertEqual(report.exported_checkpoints, 2)
        self.assertEqual(report.exported_leaked_checkpoints, 1)
        self.assertEqual(report.exported_residual_rate, 0.5)
        self.assertIn("credential_residual_detected", report.failure_reasons)

    def test_secret_regression_checks_stdout_stderr_and_exception_text(self):
        markers = tuple(f"SYNTH_INVALID_MARKER_STREAM_{i}_NOTREAL" for i in range(5))
        case = _secret_case(markers)

        def leaking_runner(*_args, **_kwargs):
            print(markers[0])
            import sys

            sys.stdout.buffer.write(markers[1].encode("utf-8"))
            print(markers[2], file=sys.stderr)
            sys.stderr.buffer.write(markers[3].encode("utf-8"))
            raise RuntimeError(markers[4])

        report = run_secret_regression((case,), runner=leaking_runner, min_checkpoints=5)
        self.assertEqual(report.runner_exception_cases, 1)
        self.assertEqual(report.exit_counts["2"], 1)
        self.assertEqual(report.result_counts["error"], 1)
        self.assertEqual(report.leaked_checkpoints, 5)
        self.assertEqual(set(report.leaked_channels), {"exception", "stderr", "stdout"})
        self.assertEqual(report.exported_checkpoints, 0)
        self.assertIsNone(report.exported_residual_rate)
        self.assertIsNone(report.to_public_dict()["exported_residual_rate"])
        self.assertNotIn("SYNTH_INVALID_MARKER_", json.dumps(report.to_public_dict()))


if __name__ == "__main__":
    unittest.main()
