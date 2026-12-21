"""Independent V21-04-03 verification and correlation performance tests."""

from __future__ import annotations

from collections import Counter
import json
from contextlib import redirect_stdout
from io import StringIO
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from traceveil.v2.candidate_parser import parse_external_candidate
from traceveil.v2.contracts import (
    EnvelopeFormat,
    FindingCategory,
    InputKind,
    RecordKind,
    SectionStatus,
    ShareHeader,
    ShareRecord,
    serialize_candidate,
)
from traceveil.v2.ingest import paste_input, read_sources
from traceveil.v2.perf_bench import LOCKED_SAMPLE_BYTES, build_1mib_representative_sample
from traceveil.v2.project import project_sources
from traceveil.v2.render import render_projection
from traceveil.v2.service import audit_candidate, prepare_candidate
from traceveil.v2.verify_privacy import verify_privacy_residuals
from traceveil.v2.verify_request import (
    _compute_504_multiset,
    _extract_cand_row,
    _extract_orig_row,
    verify_request_correlation,
)
from traceveil.v2.adapter_jsonl import adapt_jsonl_source


def _rows(count: int, *, status: int = 504, event: str = "TimeoutError", line: int = 42):
    return [{"request_id": "same-request", "status": status} for _ in range(count)], [
        {"req": "same-request", "event": event, "line": line} for _ in range(count)
    ]


def _sources(gateway_rows, app_rows):
    gateway = "".join(json.dumps(row, separators=(",", ":")) + "\n" for row in gateway_rows)
    app = "".join(json.dumps(row, separators=(",", ":")) + "\n" for row in app_rows)
    return read_sources([
        paste_input(gateway, declared_kind=InputKind.REQUEST_JSONL),
        paste_input(app, declared_kind=InputKind.REQUEST_JSONL),
    ])


def _candidate(gateway_rows, app_rows):
    records = []
    for index, row in enumerate(gateway_rows, 1):
        records.append(
            ShareRecord(
                source=1,
                record=index,
                kind=RecordKind.REQUEST_GATEWAY,
                fields={"request": row.get("request_id"), "status": row.get("status")},
            )
        )
    for index, row in enumerate(app_rows, 1):
        records.append(
            ShareRecord(
                source=2,
                record=index,
                kind=RecordKind.REQUEST_APP,
                fields={"request": row.get("req"), "event": row.get("event"), "line": row.get("line")},
            )
        )
    return serialize_candidate(
        ShareHeader(format="traceveil-share-v1", version=1, profile="request", question=""),
        tuple(records),
        envelope_format=EnvelopeFormat.JSONL,
    ).payload_bytes


class V210403VerifyPerfTests(unittest.TestCase):
    def test_grouped_counts_match_legacy_oracle_for_repeated_events(self):
        gateway_rows, app_rows = _rows(4)
        sources = _sources(gateway_rows, app_rows)
        candidate_bytes = _candidate(
            [dict(row, request_id="alias") for row in gateway_rows],
            [dict(row, req="alias") for row in app_rows],
        )
        parsed = parse_external_candidate(candidate_bytes, expected_positions={(1, i) for i in range(1, 5)} | {(2, i) for i in range(1, 5)})
        result = verify_request_correlation(sources, parsed)
        original_rows = []
        for source in sources:
            adapted = adapt_jsonl_source(source)
            original_rows.extend(_extract_orig_row(rec, scope="shared", config=__import__("traceveil.v2.adapter_jsonl", fromlist=["DEFAULT_REQUEST_CONFIG"]).DEFAULT_REQUEST_CONFIG) for rec in adapted.records)
        candidate_rows = [_extract_cand_row(rec) for rec in parsed.records]
        self.assertEqual(result.status, SectionStatus.PASS)
        self.assertEqual(result.original_match_count, sum(_compute_504_multiset(original_rows, scoped=True).values()))
        self.assertEqual(result.candidate_match_count, sum(_compute_504_multiset(candidate_rows, scoped=False).values()))
        self.assertEqual(result.original_match_count, 16)

    def test_grouped_large_join_does_not_call_cartesian_oracle(self):
        gateway_rows, app_rows = _rows(150)
        sources = _sources(gateway_rows, app_rows)
        parsed = parse_external_candidate(_candidate(gateway_rows, app_rows), expected_positions={(1, i) for i in range(1, 151)} | {(2, i) for i in range(1, 151)})
        with patch("traceveil.v2.verify_request._compute_504_multiset", side_effect=AssertionError("cartesian oracle called")):
            result = verify_request_correlation(sources, parsed)
        self.assertEqual(result.status, SectionStatus.PASS)
        self.assertEqual(result.original_match_count, 22500)
        self.assertEqual(result.candidate_match_count, 22500)

    def test_changed_alias_and_line_keep_precise_failure_and_counts(self):
        gateway_rows, app_rows = _rows(3)
        sources = _sources(gateway_rows, app_rows)
        changed_app = [dict(row, req="other-request", line=43) for row in app_rows]
        parsed = parse_external_candidate(_candidate(gateway_rows, changed_app), expected_positions={(1, i) for i in range(1, 4)} | {(2, i) for i in range(1, 4)})
        result = verify_request_correlation(sources, parsed)
        self.assertEqual(result.status, SectionStatus.FAIL)
        self.assertIn("diagnostic_field_mismatch", result.section.reason_codes)
        self.assertIn("query_504_emptied", result.section.reason_codes)
        self.assertGreaterEqual(result.missing_match_count, 0)

    def test_duplicate_candidate_positions_use_exact_bounded_fallback(self):
        gateway_rows, app_rows = _rows(2)
        sources = _sources(gateway_rows, app_rows)
        duplicate_bytes = b"\n".join(
            json.dumps(row, separators=(",", ":")).encode("utf-8")
            for row in (
                {"source": 1, "record": 1, "kind": "request_gateway", "request": "x", "status": 504},
                {"source": 1, "record": 1, "kind": "request_gateway", "request": "x", "status": 504},
                {"source": 2, "record": 1, "kind": "request_app", "request": "x", "event": "TimeoutError", "line": 42},
                {"source": 2, "record": 2, "kind": "request_app", "request": "x", "event": "TimeoutError", "line": 42},
            )
        ) + b"\n"
        parsed = parse_external_candidate(
            duplicate_bytes,
            expected_positions={(1, 1), (1, 2), (2, 1), (2, 2)},
            external_mapping="external-jsonl-v1",
        )
        result = verify_request_correlation(sources, parsed)
        self.assertEqual(result.original_match_count, 4)
        self.assertGreaterEqual(result.candidate_match_count, 1)
        self.assertEqual(result.status, SectionStatus.REVIEW)

    def test_pair_limit_reviews_and_prepare_has_no_snapshot(self):
        gateway_rows, app_rows = _rows(200)
        sources = _sources(gateway_rows, app_rows)
        candidate_bytes = _candidate(
            [dict(row, request_id="alias") for row in gateway_rows],
            [dict(row, req="alias") for row in app_rows],
        )
        parsed = parse_external_candidate(candidate_bytes, expected_positions={(1, i) for i in range(1, 201)} | {(2, i) for i in range(1, 201)})
        result = verify_request_correlation(sources, parsed, max_correlation_pairs=50000)
        self.assertEqual(result.status, SectionStatus.REVIEW)
        self.assertIn("correlation_pair_limit_exceeded", result.section.reason_codes)
        outcome = audit_candidate(sources, candidate_bytes, profile="request", max_correlation_pairs=50000)
        self.assertEqual(outcome.report.exit_code, 3)
        prepared = prepare_candidate(sources, envelope_format=EnvelopeFormat.JSONL, max_correlation_pairs=100)
        self.assertIsNone(prepared.snapshot)
        self.assertNotEqual(prepared.exit_code, 0)

    def test_privacy_catches_escaped_residual_after_unclosed_quote(self):
        source_text = '{"request_id":"demo_user","status":504}\n'
        sources = _sources([{"request_id": "demo_user", "status": 504}], [])[:1]
        raw = b'Warning: stray " quote before payload {"extra":"\\u0064emo_user","tok":"\\u0067hp_abcdefghijklmnopqrstuvwxyz1234567890"}\n'
        parsed = parse_external_candidate(raw, expected_positions={(1, 1)})
        result = verify_privacy_residuals(sources, parsed)
        self.assertEqual(result.status, SectionStatus.FAIL)
        self.assertGreaterEqual(result.residual_hits, 1)
        self.assertGreaterEqual(result.new_high_risk_hits, 1)

    def test_privacy_catches_original_value_in_unknown_extra_field(self):
        sources = _sources([{"request_id": "r-17", "status": 504}], [])[:1]
        candidate = b'{"extra":"r-17"}\n'
        result = verify_privacy_residuals(sources, parse_external_candidate(candidate, expected_positions={(1, 1)}))
        self.assertEqual(result.status, SectionStatus.FAIL)
        self.assertGreater(result.residual_hits, 0)

    def test_partial_candidate_evidence_is_review_without_query_expansion(self):
        gateway_rows, app_rows = _rows(2)
        sources = _sources(gateway_rows, app_rows)
        candidate = _candidate(gateway_rows, app_rows[:1])
        parsed = parse_external_candidate(candidate, expected_positions={(1, 1), (1, 2), (2, 1), (2, 2)})
        result = verify_request_correlation(sources, parsed)
        self.assertEqual(result.status, SectionStatus.REVIEW)
        self.assertIn("record_alignment_incomplete", result.section.reason_codes)

    def test_same_request_value_in_different_source_scopes_is_isolated(self):
        sources = _sources(
            [{"request_id": "r-17", "status": 504}],
            [{"req": "r-17", "event": "TimeoutError", "line": 42}],
        )
        extra = read_sources([
            paste_input('{"req":"r-17","event":"OtherError","line":99}\n', declared_kind=InputKind.REQUEST_JSONL)
        ])[0]
        sources = tuple((*sources, extra))
        candidate = serialize_candidate(
            ShareHeader(format="traceveil-share-v1", version=1, profile="request", question=""),
            (
                ShareRecord(source=1, record=1, kind=RecordKind.REQUEST_GATEWAY, fields={"request": "alias-a", "status": 504}),
                ShareRecord(source=2, record=1, kind=RecordKind.REQUEST_APP, fields={"request": "alias-a", "event": "TimeoutError", "line": 42}),
                ShareRecord(source=3, record=1, kind=RecordKind.REQUEST_APP, fields={"request": "alias-a", "event": "OtherError", "line": 99}),
            ),
            envelope_format=EnvelopeFormat.JSONL,
        ).payload_bytes
        parsed = parse_external_candidate(candidate, expected_positions={(1, 1), (2, 1), (3, 1)})
        result = verify_request_correlation(sources, parsed, source_scopes={1: "tenant-a", 2: "tenant-a", 3: "tenant-b"})
        self.assertEqual(result.status, SectionStatus.FAIL)
        self.assertIn("query_504_mismatch", result.section.reason_codes)

    def test_audit_reuses_independent_request_parse_locally(self):
        gateway_rows, app_rows = _rows(2)
        sources = _sources(gateway_rows, app_rows)
        projection = project_sources(sources, profile="request")
        rendered = render_projection(projection, envelope_format=EnvelopeFormat.JSONL)
        with patch("traceveil.v2.service.adapt_jsonl_source", wraps=adapt_jsonl_source) as parser:
            outcome = audit_candidate(sources, rendered.payload_bytes, profile="request")
        self.assertEqual(outcome.report.exit_code, 0)
        self.assertEqual(parser.call_count, 2)

    def test_locked_sample_candidate_still_audits_cleanly(self):
        gateway, app = build_1mib_representative_sample(target_bytes=LOCKED_SAMPLE_BYTES)
        sources = read_sources([
            paste_input(gateway.decode("utf-8"), declared_kind=InputKind.REQUEST_JSONL),
            paste_input(app.decode("utf-8"), declared_kind=InputKind.REQUEST_JSONL),
        ])
        projection = project_sources(sources, profile="request", allowed_basenames={"client.py"})
        rendered = render_projection(projection, envelope_format=EnvelopeFormat.JSONL, allowed_basenames={"client.py"})
        outcome = audit_candidate(sources, rendered.payload_bytes, profile="request", allowed_basenames={"client.py"})
        self.assertEqual(outcome.report.exit_code, 0)
        parsed = parse_external_candidate(rendered.payload_bytes, expected_positions={(1, i) for i in range(1, 5060)} | {(2, i) for i in range(1, 5060)})
        request_result = verify_request_correlation(sources, parsed)
        self.assertEqual(request_result.original_match_count, 506)
        self.assertEqual(outcome.report.privacy.reason_codes, ("zero_residuals",))

    def test_grouped_mismatch_coordinates_match_legacy_for_gateway_alias_change(self):
        gateway_rows, app_rows = _rows(3)
        sources = _sources(gateway_rows, app_rows)
        changed_gateway = [dict(row, request_id=("other-request" if index == 2 else "alias"))
                           for index, row in enumerate(gateway_rows, 1)]
        parsed = parse_external_candidate(
            _candidate(changed_gateway, [dict(row, req="alias") for row in app_rows]),
            expected_positions={(1, i) for i in range(1, 4)} | {(2, i) for i in range(1, 4)},
        )
        result = verify_request_correlation(sources, parsed)
        original_rows = []
        for source in sources:
            adapted = adapt_jsonl_source(source)
            original_rows.extend(_extract_orig_row(rec, scope="shared", config=__import__(
                "traceveil.v2.adapter_jsonl", fromlist=["DEFAULT_REQUEST_CONFIG"]
            ).DEFAULT_REQUEST_CONFIG) for rec in adapted.records)
        candidate_rows = [_extract_cand_row(rec) for rec in parsed.records]
        missing = _compute_504_multiset(original_rows, scoped=True) - _compute_504_multiset(candidate_rows, scoped=False)
        expected = {pos for (gateway_pos, app_pos, _event, _line), count in missing.items() if count for pos in (gateway_pos, app_pos)}
        actual = {
            (issue.source, issue.record)
            for issue in result.issues
            if issue.code == "query_504_mismatch"
        }
        self.assertEqual(actual, expected)
        self.assertIn((1, 2), actual)
        self.assertNotIn((1, 1), actual)
        self.assertNotIn((1, 3), actual)

    def test_grouped_mismatch_coordinates_match_legacy_for_app_alias_change(self):
        gateway_rows, app_rows = _rows(2)
        sources = _sources(gateway_rows, app_rows)
        changed_app = [dict(row, req=("other-request" if index == 2 else "alias"))
                       for index, row in enumerate(app_rows, 1)]
        parsed = parse_external_candidate(
            _candidate([dict(row, request_id="alias") for row in gateway_rows], changed_app),
            expected_positions={(1, i) for i in range(1, 3)} | {(2, i) for i in range(1, 3)},
        )
        result = verify_request_correlation(sources, parsed)
        original_rows = []
        for source in sources:
            adapted = adapt_jsonl_source(source)
            original_rows.extend(_extract_orig_row(rec, scope="shared", config=__import__(
                "traceveil.v2.adapter_jsonl", fromlist=["DEFAULT_REQUEST_CONFIG"]
            ).DEFAULT_REQUEST_CONFIG) for rec in adapted.records)
        candidate_rows = [_extract_cand_row(rec) for rec in parsed.records]
        missing = _compute_504_multiset(original_rows, scoped=True) - _compute_504_multiset(candidate_rows, scoped=False)
        expected = {pos for (gateway_pos, app_pos, _event, _line), count in missing.items() if count for pos in (gateway_pos, app_pos)}
        actual = {
            (issue.source, issue.record)
            for issue in result.issues
            if issue.code == "query_504_mismatch"
        }
        self.assertEqual(actual, expected)
        self.assertEqual(actual, {(1, 1), (1, 2), (2, 2)})
        self.assertNotIn((2, 1), actual)

    def test_grouped_invalid_status_and_line_buckets_do_not_match_each_other(self):
        gateway_rows, app_rows = _rows(2)
        sources = _sources(gateway_rows, app_rows)
        changed_gateway = [
            dict(row, request_id="alias", status=(500 if index == 2 else 504))
            for index, row in enumerate(gateway_rows, 1)
        ]
        changed_app = [
            dict(row, req="alias", line=(43 if index == 2 else 42))
            for index, row in enumerate(app_rows, 1)
        ]
        parsed = parse_external_candidate(
            _candidate(changed_gateway, changed_app),
            expected_positions={(1, i) for i in range(1, 3)} | {(2, i) for i in range(1, 3)},
        )
        result = verify_request_correlation(sources, parsed)

        original_rows = []
        for source in sources:
            adapted = adapt_jsonl_source(source)
            original_rows.extend(
                _extract_orig_row(
                    record,
                    scope="shared",
                    config=__import__(
                        "traceveil.v2.adapter_jsonl", fromlist=["DEFAULT_REQUEST_CONFIG"]
                    ).DEFAULT_REQUEST_CONFIG,
                )
                for record in adapted.records
            )
        candidate_rows = [_extract_cand_row(record) for record in parsed.records]
        missing = (
            _compute_504_multiset(original_rows, scoped=True)
            - _compute_504_multiset(candidate_rows, scoped=False)
        )
        extra = (
            _compute_504_multiset(candidate_rows, scoped=False)
            - _compute_504_multiset(original_rows, scoped=True)
        )
        expected = {
            pos
            for pairs in (missing, extra)
            for (gateway_pos, app_pos, _event, _line), count in pairs.items()
            if count
            for pos in (gateway_pos, app_pos)
        }
        actual = {
            (issue.source, issue.record)
            for issue in result.issues
            if issue.code == "query_504_mismatch"
        }
        self.assertEqual(actual, expected)
        self.assertIn((1, 2), actual)
        self.assertIn((2, 2), actual)

    def test_structure_key_names_are_masked_but_leaked_values_fail(self):
        for sensitive in ("fields", "source"):
            sources = _sources([{"request_id": "safe-request", "status": 504}], [])[:1]
            clean = serialize_candidate(
                ShareHeader(format="traceveil-share-v1", version=1, profile="request", question=""),
                (ShareRecord(source=1, record=1, kind=RecordKind.REQUEST_GATEWAY,
                             fields={"request": "alias", "status": 504}),),
                envelope_format=EnvelopeFormat.JSONL,
            ).payload_bytes
            clean_result = verify_privacy_residuals(
                sources,
                parse_external_candidate(clean, expected_positions={(1, 1)}),
                extra_targets=((sensitive, FindingCategory.UNKNOWN),),
            )
            self.assertEqual(clean_result.status, SectionStatus.PASS, sensitive)
            leaked = serialize_candidate(
                ShareHeader(format="traceveil-share-v1", version=1, profile="request", question=""),
                (ShareRecord(source=1, record=1, kind=RecordKind.REQUEST_APP,
                             fields={"request": "alias", "event": sensitive, "line": 42}),),
                envelope_format=EnvelopeFormat.JSONL,
            ).payload_bytes
            leaked_result = verify_privacy_residuals(
                sources,
                parse_external_candidate(leaked, expected_positions={(1, 1)}),
                extra_targets=((sensitive, FindingCategory.UNKNOWN),),
            )
            self.assertEqual(leaked_result.status, SectionStatus.FAIL, sensitive)

    def test_line_change_and_self_location_match_legacy_counts(self):
        source_text = (
            '{"request_id":"same-request","status":504,"event":"TimeoutError","line":42}\n'
            '{"request_id":"same-request","event":"TimeoutError","line":42}\n'
        )
        sources = read_sources([paste_input(source_text, declared_kind=InputKind.REQUEST_JSONL)])
        clean = serialize_candidate(
            ShareHeader(format="traceveil-share-v1", version=1, profile="request", question=""),
            (
                ShareRecord(source=1, record=1, kind=RecordKind.REQUEST_RECORD,
                            fields={"request": "alias", "status": 504, "event": "TimeoutError", "line": 42}),
                ShareRecord(source=1, record=2, kind=RecordKind.REQUEST_RECORD,
                            fields={"request": "alias", "event": "TimeoutError", "line": 42}),
            ),
            envelope_format=EnvelopeFormat.JSONL,
        ).payload_bytes
        clean_parsed = parse_external_candidate(clean, expected_positions={(1, 1), (1, 2)})
        clean_result = verify_request_correlation(sources, clean_parsed)
        self.assertEqual(clean_result.status, SectionStatus.PASS)
        self.assertEqual(clean_result.original_match_count, 1)
        marker = b'"line":42}}'
        head, tail = clean.split(marker, 1)
        changed = head + marker + tail.replace(marker, b'"line":43}}', 1)
        changed_result = verify_request_correlation(
            sources,
            parse_external_candidate(changed, expected_positions={(1, 1), (1, 2)}),
        )
        self.assertEqual(changed_result.status, SectionStatus.FAIL)
        self.assertIn("diagnostic_field_mismatch", changed_result.section.reason_codes)
        self.assertIn("query_504_mismatch", changed_result.section.reason_codes)

    def test_pair_limit_has_no_partial_export_and_fail_precedes_review(self):
        gateway_rows, app_rows = _rows(200)
        sources = _sources(gateway_rows, app_rows)
        changed_app = [dict(row, line=(43 if index == 1 else 42)) for index, row in enumerate(app_rows, 1)]
        candidate_bytes = _candidate(gateway_rows, changed_app)
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            gateway_path = root / "gateway.jsonl"
            app_path = root / "app.jsonl"
            output_path = root / "candidate.jsonl"
            gateway_path.write_text(
                "".join(json.dumps(row, separators=(",", ":")) + "\n" for row in gateway_rows),
                encoding="utf-8",
            )
            app_path.write_text(
                "".join(json.dumps(row, separators=(",", ":")) + "\n" for row in app_rows),
                encoding="utf-8",
            )
            from traceveil.cli import main as cli_main

            with redirect_stdout(StringIO()):
                exit_code = cli_main([
                    "prepare",
                    "--source", str(gateway_path),
                    "--source", str(app_path),
                    "--kind", "request-jsonl",
                    "--format", "jsonl",
                    "--out", str(output_path),
                ])
            self.assertEqual(exit_code, 3)
            self.assertFalse(output_path.exists())
        audited = audit_candidate(sources, candidate_bytes, profile="request", max_correlation_pairs=50000)
        self.assertEqual(audited.report.exit_code, 1)
        self.assertIn("diagnostic_field_mismatch", audited.report.utility.reason_codes)
        self.assertIn("correlation_pair_limit_exceeded", audited.report.utility.reason_codes)

    def test_public_report_has_no_sensitive_value_and_module_has_no_input_cache(self):
        import traceveil.v2.verify_privacy as verify_privacy_module

        secret = "UNIQUE_V21_04_03_SECRET_9f7c"
        sources = _sources([{"request_id": secret, "status": 504}], [])[:1]
        candidate = b'{"extra":"' + secret.encode("utf-8") + b'"}\n'
        outcome = audit_candidate(sources, candidate, profile="request")
        public = repr(outcome.report.to_public_dict())
        self.assertNotIn(secret, public)
        self.assertNotIn(secret, repr(vars(verify_privacy_module)))


if __name__ == "__main__":
    unittest.main()
