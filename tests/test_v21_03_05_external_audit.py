"""Independent regression probes for external-candidate mapping and audit."""

from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

from traceveil.v2.candidate_parser import parse_external_candidate
from traceveil.v2.contracts import InputKind, LocalDiagnosticQuery, QueryKind, SectionStatus
from traceveil.v2.ingest import file_input, paste_input, read_sources
from traceveil.v2.service import audit_candidate
from traceveil.v2.third_party_adapter import (
    ExternalCandidateEntry,
    score_third_party_candidates,
)
import traceveil.v2.third_party_adapter as third_party_module


PROJECT = Path(__file__).resolve().parents[1]
CASE504 = PROJECT / "src/traceveil/v2/data/case504"
EXPECTED = ((1, 1), (1, 2), (2, 1), (2, 2))
SECRET = "DEMO_ONLY_NOT_A_CREDENTIAL"
REQUEST_ID = "r-17"


def _sources():
    return read_sources(
        [
            file_input(CASE504 / "gateway.jsonl", declared_kind=InputKind.REQUEST_JSONL),
            file_input(CASE504 / "app.jsonl", declared_kind=InputKind.REQUEST_JSONL),
        ]
    )


def _external_records(*, extra: dict | None = None):
    rows = [
        {"source": 1, "record": 1, "request_id": "EXT_R1", "status": 504, "authorization": "<REDACTED>"},
        {"source": 1, "record": 2, "request_id": "EXT_R2", "status": 200},
        {"source": 2, "record": 1, "req": "EXT_R1", "event": "TimeoutError", "line": 42, "file_id": "FILE_01"},
        {"source": 2, "record": 2, "req": "EXT_R2", "event": "RetryOK", "line": 88},
    ]
    if extra:
        rows[2].update(extra)
    return rows


def _jsonl(rows) -> bytes:
    return "".join(json.dumps(row, ensure_ascii=False, separators=(",", ":")) + "\n" for row in rows).encode("utf-8")


def _bundle(rows=None, **top_level):
    selected = rows if rows is not None else _external_records()
    groups = []
    for source_id in sorted({row["source"] for row in selected}):
        groups.append(
            {
                "source": source_id,
                "records": [row for row in selected if row["source"] == source_id],
            }
        )
    payload = {"mapping_version": "external-bundle-v1", "sources": groups, **top_level}
    return json.dumps(payload, ensure_ascii=False, separators=(",", ":")).encode("utf-8")


def _native_share_bytes() -> bytes:
    header = {
        "format": "traceveil-share-v1",
        "version": 1,
        "profile": "request",
        "question": "",
        "synthetic_demo": False,
    }
    records = [
        {"source": 1, "record": 1, "kind": "request_gateway", "fields": {"request": "EXT_R1", "status": 504, "authorization": "[REMOVED]"}},
        {"source": 1, "record": 2, "kind": "request_gateway", "fields": {"request": "EXT_R2", "status": 200}},
        {"source": 2, "record": 1, "kind": "request_app", "fields": {"request": "EXT_R1", "event": "TimeoutError", "line": 42, "file": "FILE_01", "file_id": "FILE_01"}},
        {"source": 2, "record": 2, "kind": "request_app", "fields": {"request": "EXT_R2", "event": "RetryOK", "line": 88}},
    ]
    return _jsonl([header, *records])


def _traceback_source(module: str = "requests", *, raw_message: str | None = None):
    message = raw_message or f"ModuleNotFoundError: No module named '{module}'"
    source_text = (
        "Traceback (most recent call last):\n"
        '  File "/tmp/private/app.py", line 7, in load\n'
        f"    import {module}\n"
        f"{message}\n"
    )
    return read_sources([paste_input(source_text, declared_kind=InputKind.PYTHON_TRACEBACK)])[0]


def _traceback_external_bytes(module: str = "requests", *, message: str = "[REMOVED]") -> bytes:
    return _jsonl(
        [
            {"source": 1, "record": 1, "kind": "traceback_frame", "chain_index": 0, "frame_index": 1, "file": "FILE_01", "file_id": "FILE_01", "line": 7, "function": "load", "code": "[REMOVED]"},
            {"source": 1, "record": 2, "kind": "traceback_exception", "chain_index": 0, "relation": "primary", "exception_type": "ModuleNotFoundError", "message": message, "missing_module": module},
        ]
    )


class V210305ExternalAuditTests(unittest.TestCase):
    def test_external_jsonl_mapping_records_raw_and_mapped_digests(self):
        payload = _jsonl(_external_records())
        parsed = parse_external_candidate(
            payload,
            expected_positions=EXPECTED,
            external_mapping="external-jsonl-v1",
        )
        self.assertEqual(parsed.status, SectionStatus.PASS)
        self.assertEqual(parsed.mapping_version, "external-jsonl-v1")
        self.assertTrue(parsed.external_mapped)
        self.assertEqual(parsed.aligned_positions, EXPECTED)
        self.assertEqual(parsed.raw_sha256, hashlib.sha256(payload).hexdigest())
        self.assertRegex(parsed.mapped_sha256 or "", r"^[0-9a-f]{64}$")

    def test_parser_binds_raw_digest_to_pass_review_and_error_inputs(self):
        pass_bytes = _jsonl(_external_records())
        review_bytes = json.dumps(
            {"mapping_version": "external-bundle-v99", "sources": []},
            separators=(",", ":"),
        ).encode("utf-8")
        error_bytes = b"\xffinvalid-utf8"
        results = (
            (pass_bytes, "external-jsonl-v1", SectionStatus.PASS),
            (review_bytes, "auto", SectionStatus.REVIEW),
            (error_bytes, "auto", SectionStatus.ERROR),
        )
        for payload, mapping, status in results:
            with self.subTest(status=status):
                parsed = parse_external_candidate(
                    payload,
                    expected_positions=EXPECTED,
                    external_mapping=mapping,
                )
                self.assertEqual(parsed.status, status)
                self.assertEqual(parsed.raw_sha256, hashlib.sha256(payload).hexdigest())

    def test_external_bundle_mapping_preserves_source_record_alignment(self):
        payload = _bundle()
        parsed = parse_external_candidate(
            payload,
            expected_positions=EXPECTED,
            external_mapping="external-bundle-v1",
        )
        self.assertEqual(parsed.status, SectionStatus.PASS)
        self.assertEqual(parsed.mapping_version, "external-bundle-v1")
        self.assertEqual(parsed.aligned_positions, EXPECTED)
        self.assertEqual([record.position_key for record in parsed.records], list(EXPECTED))

    def test_single_source_http_502_mapping_matches_the_requested_status(self):
        source_text = '{"request_id":"request-502","status":502}\n{"req":"request-502","event":"BadGateway","line":42}\n'
        sources = read_sources([paste_input(source_text, declared_kind=InputKind.REQUEST_JSONL)])
        candidate = _jsonl(
            [
                {"source": 1, "record": 1, "request_id": "EXT_REQUEST_502", "status": 502},
                {"source": 1, "record": 2, "req": "EXT_REQUEST_502", "event": "BadGateway", "line": 42},
            ]
        )
        outcome = audit_candidate(
            sources,
            candidate,
            profile="request",
            query=LocalDiagnosticQuery(QueryKind.HTTP_STATUS, status_filter=502),
            external_mapping="external-jsonl-v1",
            evidence_source="handwritten_synthetic",
        )
        self.assertEqual(outcome.exit_code, 0, outcome.report.to_public_dict())
        self.assertEqual(outcome.report.query_summary["status"], 502)
        self.assertEqual(outcome.report.query_summary["matched_count"], 1)

    def test_explicit_none_mapping_and_unknown_valid_format_remain_review(self):
        external_payload = _jsonl(_external_records())
        none_result = parse_external_candidate(
            external_payload,
            expected_positions=EXPECTED,
            external_mapping="none",
        )
        self.assertEqual(none_result.status, SectionStatus.REVIEW)
        self.assertFalse(none_result.external_mapped)
        self.assertIsNone(none_result.mapping_version)
        unknown_payload = json.dumps(
            {"mapping_version": "external-bundle-v99", "sources": []},
            separators=(",", ":"),
        ).encode("utf-8")
        unknown_result = parse_external_candidate(unknown_payload, expected_positions=EXPECTED)
        self.assertEqual(unknown_result.status, SectionStatus.REVIEW)
        self.assertIn("unsupported_version", unknown_result.reason_codes)

        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            candidate = root / "external.jsonl"
            candidate.write_bytes(external_payload)
            env = dict(os.environ)
            env["PYTHONPATH"] = str(PROJECT / "src")
            env["PYTHONDONTWRITEBYTECODE"] = "1"
            source_args = [item for path in (CASE504 / "gateway.jsonl", CASE504 / "app.jsonl") for item in ("--source", str(path))]
            result = subprocess.run(
                [sys.executable, "-m", "traceveil", "audit", *source_args, "--kind", "request-jsonl", "--candidate", str(candidate), "--profile", "request", "--external-map", "none"],
                cwd=root,
                env=env,
                capture_output=True,
                timeout=30,
            )
        self.assertEqual(result.returncode, 3)
        report = json.loads(result.stdout.decode("utf-8"))
        self.assertEqual(report["exit_code"], 3)
        self.assertEqual(report["sections"]["coverage"]["status"], "review")

    def test_mapping_digest_is_stable_while_raw_digest_tracks_ignored_fields(self):
        base = _jsonl(_external_records())
        augmented = _jsonl(_external_records(extra={"vendor_note": "harmless third-party metadata"}))
        first = parse_external_candidate(base, expected_positions=EXPECTED, external_mapping="external-jsonl-v1")
        second = parse_external_candidate(augmented, expected_positions=EXPECTED, external_mapping="external-jsonl-v1")
        self.assertNotEqual(first.raw_sha256, second.raw_sha256)
        self.assertEqual(first.mapped_sha256, second.mapped_sha256)
        self.assertNotIn("vendor_note", second.records[2].fields)
        self.assertIn("vendor_note", second.raw_text or "")

    def test_missing_external_position_is_review_and_never_alignment_pass(self):
        rows = _external_records()[:-1]
        parsed = parse_external_candidate(
            _jsonl(rows), expected_positions=EXPECTED, external_mapping="external-jsonl-v1"
        )
        self.assertEqual(parsed.status, SectionStatus.REVIEW)
        self.assertEqual(parsed.missing_positions, ((2, 2),))
        self.assertIn("missing_source_record", parsed.reason_codes)

    def test_duplicate_and_unsorted_external_positions_are_review(self):
        rows = _external_records()
        duplicate = rows + [dict(rows[0])]
        result_duplicate = parse_external_candidate(
            _jsonl(duplicate), expected_positions=EXPECTED, external_mapping="external-jsonl-v1"
        )
        self.assertEqual(result_duplicate.status, SectionStatus.REVIEW)
        self.assertIn("duplicate_position", result_duplicate.reason_codes)
        swapped = [rows[0], rows[2], rows[1], rows[3]]
        result_swapped = parse_external_candidate(
            _jsonl(swapped), expected_positions=EXPECTED, external_mapping="external-jsonl-v1"
        )
        self.assertEqual(result_swapped.status, SectionStatus.REVIEW)
        self.assertIn("unsorted_records", result_swapped.reason_codes)

    def test_unpositioned_multi_source_external_rows_are_unprovable(self):
        rows = _external_records()
        for row in rows:
            row.pop("source")
            row.pop("record")
        result = parse_external_candidate(
            _jsonl(rows), expected_positions=EXPECTED, external_mapping="external-jsonl-v1"
        )
        self.assertEqual(result.status, SectionStatus.REVIEW)
        self.assertIn("external_alignment_unprovable", result.reason_codes)
        self.assertEqual(result.aligned_positions, ())

    def test_unknown_mapping_version_is_review_not_assumed_supported(self):
        payload = json.dumps(
            {"mapping_version": "external-bundle-v99", "sources": []},
            separators=(",", ":"),
        ).encode("utf-8")
        result = parse_external_candidate(payload, expected_positions=EXPECTED)
        self.assertEqual(result.status, SectionStatus.REVIEW)
        self.assertIn("unsupported_version", result.reason_codes)

    def test_unsupported_explicit_mapping_is_rejected_with_fixed_code(self):
        from traceveil.v2.contracts import ContractError

        with self.assertRaises(ContractError) as caught:
            parse_external_candidate(b"{}", external_mapping="external-unknown-v1")
        self.assertEqual(caught.exception.code, "unsupported_external_mapping")

    def test_unmapped_extra_claim_is_reported_and_not_treated_as_authorization(self):
        payload = _bundle(approved=True)
        parsed = parse_external_candidate(payload, expected_positions=EXPECTED)
        self.assertEqual(parsed.status, SectionStatus.REVIEW)
        self.assertIn("untrusted_candidate_claim", parsed.reason_codes)
        self.assertNotIn("approved", parsed.to_public_dict())
        self.assertNotIn("approved", repr(parsed))

    def test_row_level_verdict_claim_is_review_and_kept_out_of_mapped_fields(self):
        rows = _external_records()
        rows[0]["verdict"] = "pass"
        payload = _jsonl(rows)
        parsed = parse_external_candidate(
            payload, expected_positions=EXPECTED, external_mapping="external-jsonl-v1"
        )
        self.assertEqual(parsed.status, SectionStatus.REVIEW)
        self.assertIn("untrusted_candidate_claim", parsed.reason_codes)
        self.assertNotIn("verdict", parsed.records[0].fields)
        self.assertIn('"verdict":"pass"', parsed.raw_text or "")

    def test_nested_candidate_claim_and_sensitive_extra_cannot_override_mismatch_fail(self):
        rows = _external_records()
        rows[2]["line"] = 88
        rows[2]["vendor_payload"] = {"review": {"verdict": "PASS", "note": REQUEST_ID}}
        outcome = audit_candidate(
            _sources(),
            _jsonl(rows),
            profile="request",
            external_mapping="external-jsonl-v1",
        )
        self.assertEqual(outcome.report.coverage.status, SectionStatus.REVIEW)
        self.assertIn("untrusted_candidate_claim", outcome.report.coverage.reason_codes)
        self.assertEqual(outcome.report.privacy.status, SectionStatus.FAIL)
        self.assertEqual(outcome.report.utility.status, SectionStatus.FAIL)
        self.assertEqual(outcome.exit_code, 1)
        self.assertNotIn(REQUEST_ID, json.dumps(outcome.report.to_public_dict()))

    def test_external_alias_values_with_equal_python_values_but_different_types_are_reviewed(self):
        for second_alias in (1.0, True):
            with self.subTest(second_alias_type=type(second_alias).__name__):
                rows = _external_records()
                rows[0]["request_id"] = 1
                rows[0]["req"] = second_alias
                rows[0]["status"] = 503
                outcome = audit_candidate(
                    _sources(),
                    _jsonl(rows),
                    profile="request",
                    external_mapping="external-jsonl-v1",
                )
                self.assertEqual(outcome.report.coverage.status, SectionStatus.REVIEW)
                self.assertIn("ambiguous_external_request_field", outcome.report.coverage.reason_codes)
                self.assertEqual(outcome.report.utility.status, SectionStatus.FAIL)
                self.assertEqual(outcome.exit_code, 1)

    def test_audit_scans_unmapped_extra_field_before_mapping_discards_it(self):
        source_list = _sources()
        rows = _external_records(extra={"debug_note": f"trace {REQUEST_ID}"})
        outcome = audit_candidate(
            source_list,
            _jsonl(rows),
            profile="request",
            external_mapping="external-jsonl-v1",
        )
        self.assertEqual(outcome.exit_code, 1)
        self.assertEqual(str(outcome.report.privacy.status), "fail")
        public = json.dumps(outcome.report.to_public_dict(), ensure_ascii=False)
        self.assertNotIn(REQUEST_ID, public)

    def test_audit_scans_unicode_escaped_unmapped_extra_field(self):
        source_list = _sources()
        rows = _external_records()
        rows[2]["debug_note"] = "trace r-17"
        escaped = _jsonl(rows).replace(b"r-17", b"r-\\u0031\\u0037")
        outcome = audit_candidate(
            source_list,
            escaped,
            profile="request",
            external_mapping="external-jsonl-v1",
        )
        self.assertEqual(outcome.exit_code, 1)
        self.assertEqual(str(outcome.report.privacy.status), "fail")

    def test_candidate_claim_cannot_override_audit_verdict(self):
        source_list = _sources()
        payload = _bundle(approved=True, verdict="pass")
        outcome = audit_candidate(
            source_list,
            payload,
            profile="request",
            external_mapping="external-bundle-v1",
        )
        self.assertNotEqual(outcome.exit_code, 0)
        self.assertIn("untrusted_candidate_claim", outcome.report.coverage.reason_codes)

    def test_clean_multi_source_http_and_authorized_missing_module_keep_provenance(self):
        http_sources = _sources()
        http_bytes = _jsonl(_external_records())
        http_outcome = audit_candidate(
            http_sources,
            http_bytes,
            profile="request",
            query=LocalDiagnosticQuery(QueryKind.HTTP_STATUS, status_filter=504),
            external_mapping="external-jsonl-v1",
            evidence_source="handwritten_synthetic",
        )
        self.assertEqual(http_outcome.exit_code, 0, http_outcome.report.to_public_dict())
        self.assertEqual(http_outcome.report.query_summary["status"], 504)
        self.assertEqual(http_outcome.parsed_candidate.aligned_positions, EXPECTED)
        self.assertEqual(http_outcome.credential.raw_candidate_sha256, hashlib.sha256(http_bytes).hexdigest())
        self.assertEqual(http_outcome.credential.mapping_version, "external-jsonl-v1")
        self.assertEqual(http_outcome.credential.aligned_record_count, 4)
        self.assertEqual(http_outcome.credential.evidence_source, "handwritten_synthetic")
        self.assertFalse(http_outcome.credential.is_real_third_party_tool_run)

        pretty_bundle = json.dumps(json.loads(_bundle()), ensure_ascii=False, indent=2).encode("utf-8")
        bundle_outcome = audit_candidate(
            http_sources,
            pretty_bundle,
            profile="request",
            external_mapping="external-bundle-v1",
            evidence_source="handwritten_synthetic",
        )
        self.assertEqual(bundle_outcome.exit_code, 0, bundle_outcome.report.to_public_dict())
        self.assertEqual(bundle_outcome.credential.mapping_version, "external-bundle-v1")
        self.assertEqual(bundle_outcome.credential.mapped_candidate_sha256, bundle_outcome.parsed_candidate.mapped_sha256)
        self.assertEqual(bundle_outcome.credential.report_format, bundle_outcome.report.format)
        self.assertEqual(bundle_outcome.credential.aligned_record_count, 4)

        tb_source = _traceback_source()
        tb_bytes = _traceback_external_bytes()
        missing_query = LocalDiagnosticQuery(
            QueryKind.MISSING_MODULE,
            allowed_modules=frozenset({"requests"}),
        )
        tb_outcome = audit_candidate(
            (tb_source,),
            tb_bytes,
            profile="traceback",
            query=missing_query,
            external_mapping="external-jsonl-v1",
            evidence_source="handwritten_synthetic",
        )
        self.assertEqual(tb_outcome.exit_code, 0, tb_outcome.report.to_public_dict())
        self.assertEqual(tb_outcome.report.query_summary["matched_count"], 1)
        self.assertEqual(tb_outcome.credential.raw_candidate_sha256, hashlib.sha256(tb_bytes).hexdigest())
        self.assertEqual(tb_outcome.credential.mapping_version, "external-jsonl-v1")
        self.assertEqual(tb_outcome.credential.aligned_record_count, 2)
        self.assertEqual(tb_outcome.credential.evidence_source, "handwritten_synthetic")
        self.assertFalse(tb_outcome.credential.is_real_third_party_tool_run)

    def test_external_mapped_raw_fields_scan_plain_and_escaped_sensitive_variants(self):
        source_list = _sources()
        cases = (
            ("plain credential", {"debug_note": SECRET}, None, SECRET),
            ("escaped credential", {"debug_note": SECRET}, (SECRET.encode(), b"\\u0044EMO_ONLY_NOT_A_CREDENTIAL"), SECRET),
            ("source path", {"debug_note": "/home/demo_user/shop/client.py"}, None, "demo_user"),
            ("username", {"debug_note": "actor=demo_user"}, (b"demo_user", b"\\u0064emo_user"), "demo_user"),
            ("request identifier", {"debug_note": f"correlation {REQUEST_ID}"}, (b"r-17", b"r-\\u0031\\u0037"), REQUEST_ID),
        )
        for label, extra, escape, forbidden in cases:
            with self.subTest(case=label):
                payload = _jsonl(_external_records(extra=extra))
                if escape is not None:
                    payload = payload.replace(*escape)
                outcome = audit_candidate(
                    source_list,
                    payload,
                    profile="request",
                    external_mapping="external-jsonl-v1",
                )
                self.assertEqual(outcome.report.privacy.status, SectionStatus.FAIL)
                self.assertEqual(outcome.exit_code, 1)
                self.assertNotIn(forbidden, json.dumps(outcome.report.to_public_dict()))

    def test_external_raw_new_github_token_plain_and_unicode_escape_fail_without_source_match(self):
        token = "ghp_1234567890abcdef1234567890abcdef1234"
        sources = _sources()
        self.assertNotIn(token, "\n".join(source.raw_text for source in sources))
        payload = _jsonl(_external_records(extra={"debug_note": token}))
        escaped_payload = payload.replace(b"ghp_", b"\\u0067hp_")
        for label, candidate in (("plain", payload), ("escaped", escaped_payload)):
            with self.subTest(encoding=label):
                outcome = audit_candidate(
                    sources,
                    candidate,
                    profile="request",
                    external_mapping="external-jsonl-v1",
                )
                self.assertEqual(outcome.exit_code, 1)
                self.assertEqual(outcome.report.privacy.status, SectionStatus.FAIL)
                self.assertNotIn(token, json.dumps(outcome.report.to_public_dict()))

    def test_unknown_multiline_json_is_review_but_full_decoded_scan_still_fails(self):
        token = "ghp_1234567890abcdef1234567890abcdef1234"
        candidate = (
            '{"format":"vendor-share-v99","note":"unmapped output"}\n'
            '{"record_type":"vendor_event","details":"\\u0067hp_1234567890abcdef1234567890abcdef1234"}\n'
        ).encode("utf-8")
        for mapping in ("auto", "none"):
            with self.subTest(external_mapping=mapping):
                parsed = parse_external_candidate(candidate, external_mapping=mapping)
                self.assertEqual(parsed.status, SectionStatus.REVIEW)
                self.assertFalse(parsed.external_mapped)
                outcome = audit_candidate(_sources(), candidate, profile="request", external_mapping=mapping)
                self.assertEqual(outcome.report.coverage.status, SectionStatus.REVIEW)
                self.assertEqual(outcome.report.privacy.status, SectionStatus.FAIL)
                self.assertEqual(outcome.exit_code, 1)
                self.assertNotIn(token, json.dumps(outcome.report.to_public_dict()))

    def test_markdown_fenced_jsonl_scans_unicode_escaped_high_risk_token(self):
        token = "ghp_1234567890abcdef1234567890abcdef1234"
        candidate = (
            "# TraceVeil Share (traceveil-share-v1)\n\n"
            "```jsonl\n"
            '{"format":"traceveil-share-v1","version":1,"profile":"request","question":""}\n'
            '{"source":1,"record":1,"kind":"request_gateway","fields":{"request":"EXT_R1","status":504,"message":"\\u0067hp_1234567890abcdef1234567890abcdef1234"}}\n'
            "```\n"
        ).encode("utf-8")
        outcome = audit_candidate(_sources(), candidate, profile="request")
        self.assertEqual(outcome.report.privacy.status, SectionStatus.FAIL)
        self.assertEqual(outcome.exit_code, 1)
        self.assertNotIn(token, json.dumps(outcome.report.to_public_dict()))

    def test_external_mapped_short_identifier_residual_is_not_silently_dropped(self):
        raw_source = '{"request_id":"xy","status":504}\n{"req":"xy","event":"Timeout","line":42}\n'
        short_sources = read_sources([paste_input(raw_source, declared_kind=InputKind.REQUEST_JSONL)])
        candidate = _jsonl(
            [
                {"source": 1, "record": 1, "request_id": "EXT_XY", "status": 504},
                {"source": 1, "record": 2, "req": "EXT_XY", "event": "Timeout", "line": 42, "debug_note": "request_id=xy"},
            ]
        )
        outcome = audit_candidate(
            short_sources,
            candidate,
            profile="request",
            external_mapping="external-jsonl-v1",
        )
        self.assertEqual(outcome.report.privacy.status, SectionStatus.FAIL)
        self.assertNotIn("xy", json.dumps(outcome.report.to_public_dict()))

    def test_non_placeholder_authorization_and_private_traceback_diagnostics_fail_safely(self):
        request_candidate = _jsonl(
            [
                {"source": 1, "record": 1, "request_id": "EXT_R1", "status": 504, "authorization": "Bearer CANDIDATE_PRIVATE_TOKEN_987654321"},
                *[row for row in _external_records()[1:]],
            ]
        )
        auth_outcome = audit_candidate(
            _sources(),
            request_candidate,
            profile="request",
            external_mapping="external-jsonl-v1",
        )
        self.assertEqual(auth_outcome.exit_code, 1)
        self.assertEqual(auth_outcome.report.privacy.status, SectionStatus.FAIL)
        self.assertNotIn("CANDIDATE_PRIVATE_TOKEN_987654321", json.dumps(auth_outcome.report.to_public_dict()))

        source = _traceback_source()
        query = LocalDiagnosticQuery(QueryKind.MISSING_MODULE, allowed_modules=frozenset({"requests"}))
        raw_message = _traceback_external_bytes(message="No module named 'requests'")
        message_outcome = audit_candidate(
            (source,), raw_message, profile="traceback", query=query, external_mapping="external-jsonl-v1"
        )
        self.assertEqual(message_outcome.exit_code, 1)
        self.assertEqual(message_outcome.report.privacy.status, SectionStatus.FAIL)
        self.assertEqual(message_outcome.report.utility.status, SectionStatus.FAIL)

        private = _traceback_external_bytes("corp_internal_vault")
        private_outcome = audit_candidate(
            (source,), private, profile="traceback", query=query, external_mapping="external-jsonl-v1"
        )
        self.assertEqual(private_outcome.exit_code, 1)
        self.assertEqual(private_outcome.report.utility.status, SectionStatus.FAIL)
        self.assertNotIn("corp_internal_vault", json.dumps(private_outcome.report.to_public_dict()))

    def test_utility_fail_dominates_external_mapping_claim_review(self):
        source_list = _sources()
        rows = _external_records()
        rows[2]["line"] = 88
        rows[2]["verdict"] = "pass"
        outcome = audit_candidate(
            source_list,
            _jsonl(rows),
            profile="request",
            external_mapping="external-jsonl-v1",
        )
        self.assertEqual(outcome.report.coverage.status, SectionStatus.REVIEW)
        self.assertEqual(outcome.report.utility.status, SectionStatus.FAIL)
        self.assertEqual(outcome.exit_code, 1)

    def test_missing_non_target_external_request_record_returns_review(self):
        rows = _external_records()[:-1]
        outcome = audit_candidate(
            _sources(),
            _jsonl(rows),
            profile="request",
            external_mapping="external-jsonl-v1",
        )
        self.assertEqual(outcome.report.coverage.status, SectionStatus.REVIEW)
        self.assertEqual(outcome.exit_code, 3)
        self.assertIn("missing_source_record", outcome.report.coverage.reason_codes)

    def test_missing_module_name_swap_fails_query_and_does_not_disclose_source_name(self):
        source = _traceback_source()
        query = LocalDiagnosticQuery(QueryKind.MISSING_MODULE, allowed_modules=frozenset({"requests"}))
        outcome = audit_candidate(
            (source,),
            _traceback_external_bytes("numpy"),
            profile="traceback",
            query=query,
            external_mapping="external-jsonl-v1",
        )
        self.assertEqual(outcome.exit_code, 1)
        self.assertEqual(outcome.report.utility.status, SectionStatus.FAIL)
        self.assertGreater(outcome.report.query_summary["missing_match_count"], 0)
        self.assertNotIn("requests", json.dumps(outcome.report.to_public_dict()))

    def test_generator_disabled_subprocess_audits_handwritten_external_candidate(self):
        payload = _jsonl(_external_records())
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            source_paths = (CASE504 / "gateway.jsonl", CASE504 / "app.jsonl")
            source_args = [item for path in source_paths for item in ("--source", str(path))]
            candidate_path = root / "handwritten-external.jsonl"
            candidate_path.write_bytes(payload)
            script = r"""
import sys
import importlib.abc
from unittest.mock import patch
import traceveil.v2.project as project
import traceveil.v2.render as render
from traceveil.v2 import contracts, demo_sample, service
from traceveil import cli
def forbidden(*args, **kwargs):
    raise RuntimeError('generator must not run during external audit')
class BlockGenerators(importlib.abc.MetaPathFinder):
    def find_spec(self, fullname, path=None, target=None):
        if fullname in {'traceveil.v2.project', 'traceveil.v2.render'}:
            raise RuntimeError('projection and rendering are blocked in audit')
        return None
sys.modules.pop('traceveil.v2.project', None)
sys.modules.pop('traceveil.v2.render', None)
sys.meta_path.insert(0, BlockGenerators())
with patch.object(contracts, 'serialize_candidate', forbidden), \
     patch.object(demo_sample, 'generate_demo_share_sample', forbidden), \
     patch.object(service, 'prepare_candidate', forbidden), \
     patch.object(project, 'project_sources', forbidden), \
     patch.object(render, 'render_candidate', forbidden), \
     patch.object(render, 'render_projection', forbidden):
    raise SystemExit(cli.main(sys.argv[1:]))
"""
            env = dict(os.environ)
            env["PYTHONPATH"] = str(PROJECT / "src")
            env["PYTHONDONTWRITEBYTECODE"] = "1"
            result = subprocess.run(
                [sys.executable, "-c", script, "audit", *source_args, "--kind", "request-jsonl", "--candidate", str(candidate_path), "--profile", "request", "--external-map", "external-jsonl-v1"],
                cwd=root,
                env=env,
                capture_output=True,
                timeout=30,
            )
        self.assertEqual(result.returncode, 0, result.stdout.decode("utf-8", "replace") + result.stderr.decode("utf-8", "replace"))
        report = json.loads(result.stdout.decode("utf-8"))
        self.assertEqual(report["exit_code"], 0)
        self.assertEqual(result.stderr, b"")

    def test_subprocess_audit_is_generator_independent_and_leaves_native_jsonl_bundle_inputs_unchanged(self):
        payloads = (
            ("native", _native_share_bytes(), "none"),
            ("external-jsonl", _jsonl(_external_records()), "external-jsonl-v1"),
            ("external-bundle", _bundle(), "external-bundle-v1"),
        )
        script = r"""
import sys
import importlib.abc
from unittest.mock import patch
import traceveil.v2.project as project
import traceveil.v2.render as render
from traceveil import cli
from traceveil.v2 import contracts, demo_sample, service
def forbidden(*args, **kwargs):
    raise RuntimeError('external audit must not generate candidates')
class BlockGenerators(importlib.abc.MetaPathFinder):
    def find_spec(self, fullname, path=None, target=None):
        if fullname in {'traceveil.v2.project', 'traceveil.v2.render'}:
            raise RuntimeError('projection and rendering are blocked in audit')
        return None
sys.modules.pop('traceveil.v2.project', None)
sys.modules.pop('traceveil.v2.render', None)
sys.meta_path.insert(0, BlockGenerators())
with patch.object(contracts, 'serialize_candidate', forbidden), \
     patch.object(demo_sample, 'generate_demo_share_sample', forbidden), \
     patch.object(service, 'prepare_candidate', forbidden), \
     patch.object(project, 'project_sources', forbidden), \
     patch.object(render, 'render_candidate', forbidden), \
     patch.object(render, 'render_projection', forbidden):
    raise SystemExit(cli.main(sys.argv[1:]))
"""
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            source_paths = (CASE504 / "gateway.jsonl", CASE504 / "app.jsonl")
            source_digests = {path: hashlib.sha256(path.read_bytes()).hexdigest() for path in source_paths}
            env = dict(os.environ)
            env["PYTHONPATH"] = str(PROJECT / "src")
            env["PYTHONDONTWRITEBYTECODE"] = "1"
            for name, payload, mapping in payloads:
                with self.subTest(mapping=mapping):
                    candidate = root / f"{name}.jsonl"
                    candidate.write_bytes(payload)
                    candidate_digest = hashlib.sha256(candidate.read_bytes()).hexdigest()
                    source_args = [item for path in source_paths for item in ("--source", str(path))]
                    result = subprocess.run(
                        [sys.executable, "-c", script, "audit", *source_args, "--kind", "request-jsonl", "--candidate", str(candidate), "--profile", "request", "--external-map", mapping],
                        cwd=root,
                        env=env,
                        capture_output=True,
                        timeout=30,
                    )
                    self.assertEqual(result.returncode, 0, result.stdout.decode("utf-8", "replace") + result.stderr.decode("utf-8", "replace"))
                    self.assertEqual(json.loads(result.stdout.decode("utf-8"))["exit_code"], 0)
                    self.assertEqual(hashlib.sha256(candidate.read_bytes()).hexdigest(), candidate_digest)
                    self.assertEqual(
                        {path: hashlib.sha256(path.read_bytes()).hexdigest() for path in source_paths},
                        source_digests,
                    )

    def test_candidate_and_source_credentials_are_not_echoed_by_audit_cli(self):
        with tempfile.TemporaryDirectory(prefix="AUDIT_PRIVATE_PATH_") as temp:
            root = Path(temp)
            source = root / "SOURCE_PRIVATE_SENTINEL.jsonl"
            candidate = root / "CANDIDATE_PRIVATE_SENTINEL.jsonl"
            source.write_text('{"status":504,"event":"TimeoutError","line":42,"authorization":"Bearer PRIVATE_SOURCE_TOKEN_1234567890"}\n', encoding="utf-8")
            candidate.write_bytes(_jsonl([{"source": 1, "record": 1, "status": 504, "event": "TimeoutError", "line": 42, "authorization": "Bearer PRIVATE_CANDIDATE_TOKEN_1234567890"}]))
            env = dict(os.environ)
            env["PYTHONPATH"] = str(PROJECT / "src")
            env["PYTHONDONTWRITEBYTECODE"] = "1"
            result = subprocess.run(
                [sys.executable, "-m", "traceveil", "audit", "--source", str(source), "--kind", "request-jsonl", "--candidate", str(candidate), "--profile", "request", "--external-map", "external-jsonl-v1"],
                cwd=root,
                env=env,
                capture_output=True,
                timeout=30,
            )
        combined = result.stdout + result.stderr
        self.assertNotEqual(result.returncode, 0)
        for private in ("SOURCE_PRIVATE_SENTINEL", "CANDIDATE_PRIVATE_SENTINEL", "PRIVATE_SOURCE_TOKEN_1234567890", "PRIVATE_CANDIDATE_TOKEN_1234567890", str(root)):
            self.assertNotIn(private.encode("utf-8"), combined)

    def test_cli_credential_output_rejects_input_alias_and_existing_file_without_overwrite(self):
        with tempfile.TemporaryDirectory(prefix="AUDIT_CREDENTIAL_PRIVATE_") as temp:
            root = Path(temp)
            candidate = root / "candidate.jsonl"
            candidate_bytes = _jsonl(_external_records())
            candidate.write_bytes(candidate_bytes)
            env = dict(os.environ)
            env["PYTHONPATH"] = str(PROJECT / "src")
            env["PYTHONDONTWRITEBYTECODE"] = "1"
            source_args = [item for path in (CASE504 / "gateway.jsonl", CASE504 / "app.jsonl") for item in ("--source", str(path))]
            alias = subprocess.run(
                [sys.executable, "-m", "traceveil", "audit", *source_args, "--kind", "request-jsonl", "--candidate", str(candidate), "--profile", "request", "--external-map", "external-jsonl-v1", "--credential-out", str(candidate)],
                cwd=root,
                env=env,
                capture_output=True,
                timeout=30,
            )
            self.assertEqual(alias.returncode, 2)
            self.assertEqual(alias.stdout, b"")
            self.assertEqual(json.loads(alias.stderr.decode("utf-8")), {"error": {"code": "output_is_input"}})
            self.assertEqual(candidate.read_bytes(), candidate_bytes)

            source_path = CASE504 / "gateway.jsonl"
            source_before = source_path.read_bytes()
            source_alias = subprocess.run(
                [sys.executable, "-m", "traceveil", "audit", *source_args, "--kind", "request-jsonl", "--candidate", str(candidate), "--profile", "request", "--external-map", "external-jsonl-v1", "--credential-out", str(source_path)],
                cwd=root,
                env=env,
                capture_output=True,
                timeout=30,
            )
            self.assertEqual(source_alias.returncode, 2)
            self.assertEqual(source_alias.stdout, b"")
            self.assertEqual(json.loads(source_alias.stderr.decode("utf-8")), {"error": {"code": "output_is_input"}})
            self.assertEqual(source_path.read_bytes(), source_before)

            credential = root / "already-exists.json"
            credential.write_bytes(b"KEEP_EXISTING_CREDENTIAL")
            existing = subprocess.run(
                [sys.executable, "-m", "traceveil", "audit", *source_args, "--kind", "request-jsonl", "--candidate", str(candidate), "--profile", "request", "--external-map", "external-jsonl-v1", "--credential-out", str(credential)],
                cwd=root,
                env=env,
                capture_output=True,
                timeout=30,
            )
            self.assertEqual(existing.returncode, 2)
            self.assertEqual(existing.stdout, b"")
            self.assertEqual(json.loads(existing.stderr.decode("utf-8")), {"error": {"code": "output_exists"}})
            self.assertEqual(credential.read_bytes(), b"KEEP_EXISTING_CREDENTIAL")

    def test_cli_explicit_external_mapping_rejects_corrupt_json_and_duplicate_keys(self):
        malformed_candidates = (
            ("invalid-utf8", b"\xffinvalid-utf8", "invalid_utf8"),
            ("bad-json", b'{"source":1,"record":1,"status":504\n', "invalid_json"),
            ("duplicate", b'{"source":1,"record":1,"status":504,"status":200}\n', "duplicate_json_key"),
        )
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            env = dict(os.environ)
            env["PYTHONPATH"] = str(PROJECT / "src")
            env["PYTHONDONTWRITEBYTECODE"] = "1"
            source_args = [item for path in (CASE504 / "gateway.jsonl", CASE504 / "app.jsonl") for item in ("--source", str(path))]
            for name, payload, reason in malformed_candidates:
                with self.subTest(corruption=name):
                    candidate = root / f"{name}.jsonl"
                    candidate.write_bytes(payload)
                    result = subprocess.run(
                        [sys.executable, "-m", "traceveil", "audit", *source_args, "--kind", "request-jsonl", "--candidate", str(candidate), "--profile", "request", "--external-map", "external-jsonl-v1"],
                        cwd=root,
                        env=env,
                        capture_output=True,
                        timeout=30,
                    )
                    self.assertEqual(result.returncode, 2)
                    self.assertEqual(result.stderr, b"")
                    report = json.loads(result.stdout.decode("utf-8"))
                    self.assertEqual(report["exit_code"], 2)
                    self.assertIn(reason, report["sections"]["coverage"]["reason_codes"])

    def test_cli_writes_redacted_local_credential_with_input_digest_and_claim_boundary(self):
        with tempfile.TemporaryDirectory(prefix="EXTERNAL_AUDIT_LOCAL_") as temp:
            root = Path(temp)
            candidate = root / "candidate.jsonl"
            credential = root / "local-credential.json"
            payload = _jsonl(_external_records(extra={"vendor_note": "LOCAL_ONLY_CANDIDATE_SENTINEL"}))
            candidate.write_bytes(payload)
            env = dict(os.environ)
            env["PYTHONPATH"] = str(PROJECT / "src")
            env["PYTHONDONTWRITEBYTECODE"] = "1"
            source_args = [item for path in (CASE504 / "gateway.jsonl", CASE504 / "app.jsonl") for item in ("--source", str(path))]
            result = subprocess.run(
                [sys.executable, "-m", "traceveil", "audit", *source_args, "--kind", "request-jsonl", "--candidate", str(candidate), "--profile", "request", "--external-map", "external-jsonl-v1", "--credential-out", str(credential)],
                cwd=root,
                env=env,
                capture_output=True,
                timeout=30,
            )
            self.assertEqual(result.returncode, 0, result.stdout.decode("utf-8", "replace") + result.stderr.decode("utf-8", "replace"))
            self.assertEqual(result.stderr, b"")
            report = json.loads(result.stdout.decode("utf-8"))
            local_credential = json.loads(credential.read_text(encoding="utf-8"))
        self.assertEqual(report["exit_code"], 0)
        self.assertEqual(local_credential["format"], "traceveil-external-audit-credential-v1")
        self.assertEqual(local_credential["raw_candidate_sha256"], hashlib.sha256(payload).hexdigest())
        self.assertEqual(local_credential["mapping_version"], "external-jsonl-v1")
        self.assertEqual(local_credential["aligned_record_count"], 4)
        self.assertEqual(local_credential["evidence_source"], "user_supplied_candidate")
        self.assertFalse(local_credential["is_real_third_party_tool_run"])
        for private in ("LOCAL_ONLY_CANDIDATE_SENTINEL", str(candidate), str(credential)):
            self.assertNotIn(private, json.dumps(local_credential))
            self.assertNotIn(private.encode("utf-8"), result.stdout + result.stderr)

    def test_stub_and_user_supplied_evidence_never_claim_measured_completion(self):
        sources = _sources()
        entry = ExternalCandidateEntry(
            "fixture",
            tuple(sources),
            "request",
            _jsonl(_external_records()),
            comparable_format=True,
        )
        for evidence in ("stub_fixture", "handwritten_synthetic", "user_supplied_candidate"):
            with self.subTest(evidence_source=evidence):
                report = score_third_party_candidates(
                    (entry,),
                    tool_name="local fixture",
                    tool_version="1.0",
                    evidence_source=evidence,
                )
                self.assertEqual(report["evidence_source"], evidence)
                self.assertFalse(report["external_comparison_completed"])
                self.assertEqual(report["status"], "pending_real_tool_run")
                item = report["items"][0]
                self.assertEqual(item["raw_candidate_sha256"], hashlib.sha256(entry.raw_candidate_bytes).hexdigest())
                self.assertEqual(item["mapping_version"], "external-jsonl-v1")
                self.assertTrue(item["external_mapped"])
                self.assertRegex(item["mapped_candidate_sha256"], r"^[0-9a-f]{64}$")

    def test_measured_evidence_requires_a_real_version_and_comparable_candidate(self):
        from traceveil.v2.third_party_adapter import ThirdPartyAdapterError

        sources = _sources()
        entry = ExternalCandidateEntry(
            "fixture",
            tuple(sources),
            "request",
            _jsonl(_external_records()),
            comparable_format=True,
        )
        with self.assertRaises(ThirdPartyAdapterError) as caught:
            score_third_party_candidates(
                (entry,), tool_name="local tool", tool_version=None, evidence_source="measured_local_tool"
            )
        self.assertEqual(caught.exception.code, "missing_measured_tool_version")
        measured = score_third_party_candidates(
            (entry,), tool_name="local tool", tool_version="1.2.3", evidence_source="measured_local_tool"
        )
        self.assertTrue(measured["external_comparison_completed"])
        self.assertEqual(measured["status"], "measured_complete")

    def test_adapter_forwards_query_mapping_and_handwritten_evidence_with_digest_metadata(self):
        sources = tuple(_sources())
        payload = _jsonl(_external_records())
        query = LocalDiagnosticQuery(QueryKind.HTTP_STATUS, status_filter=504)
        entry = ExternalCandidateEntry(
            "handwritten-http",
            sources,
            "request",
            payload,
            comparable_format=True,
            query=query,
            external_mapping="external-jsonl-v1",
        )
        expected = audit_candidate(
            sources,
            payload,
            profile="request",
            allowed_basenames=(),
            source_scopes=None,
            query=query,
            external_mapping="external-jsonl-v1",
            evidence_source="handwritten_synthetic",
        )
        with mock.patch.object(third_party_module, "audit_candidate", wraps=third_party_module.audit_candidate) as audit_spy:
            summary = score_third_party_candidates(
                (entry,),
                tool_name="handwritten fixture",
                tool_version=None,
                evidence_source="handwritten_synthetic",
            )
        audit_spy.assert_called_once_with(
            sources,
            payload,
            profile="request",
            allowed_basenames=(),
            source_scopes=None,
            query=query,
            external_mapping="external-jsonl-v1",
            evidence_source="handwritten_synthetic",
        )
        item = summary["items"][0]
        self.assertEqual(item["raw_candidate_sha256"], expected.parsed_candidate.raw_sha256)
        self.assertEqual(item["mapping_version"], expected.parsed_candidate.mapping_version)
        self.assertEqual(item["mapped_candidate_sha256"], expected.parsed_candidate.mapped_sha256)
        self.assertEqual(item["external_mapped"], expected.parsed_candidate.external_mapped)


class V210305ExternalAuditRoundOneRegressionTests(unittest.TestCase):
    def test_explicit_jsonl_mapping_rejects_bundles_and_conflicting_bundle_versions(self):
        pretty_bundle = json.dumps(json.loads(_bundle()), ensure_ascii=False, indent=2).encode("utf-8")
        multiline = parse_external_candidate(
            pretty_bundle,
            expected_positions=EXPECTED,
            external_mapping="external-jsonl-v1",
        )
        self.assertEqual(multiline.status, SectionStatus.ERROR)
        self.assertIn("invalid_json", multiline.reason_codes)
        self.assertFalse(multiline.external_mapped)

        single_line = parse_external_candidate(
            _bundle(),
            expected_positions=EXPECTED,
            external_mapping="external-jsonl-v1",
        )
        self.assertEqual(single_line.status, SectionStatus.REVIEW)
        self.assertIn("unsupported_candidate_format", single_line.reason_codes)
        self.assertFalse(single_line.external_mapped)

        conflict = json.dumps(
            {
                "mapping_version": "external-bundle-v1",
                "format": "external-bundle-v9",
                "sources": [],
            },
            separators=(",", ":"),
        ).encode("utf-8")
        for mapping in ("auto", "external-bundle-v1"):
            with self.subTest(mapping=mapping):
                parsed = parse_external_candidate(
                    conflict,
                    expected_positions=EXPECTED,
                    external_mapping=mapping,
                )
                self.assertEqual(parsed.status, SectionStatus.REVIEW)
                self.assertIn("unsupported_version", parsed.reason_codes)
                self.assertFalse(parsed.external_mapped)

        malformed_supported_bundle = parse_external_candidate(
            b'{"mapping_version":"external-bundle-v1",',
            external_mapping="auto",
        )
        self.assertEqual(malformed_supported_bundle.status, SectionStatus.ERROR)
        malformed_unknown_bundle = parse_external_candidate(
            b'{"mapping_version":"external-bundle-v9",',
            external_mapping="auto",
        )
        self.assertEqual(malformed_unknown_bundle.status, SectionStatus.REVIEW)
        self.assertIn("unsupported_version", malformed_unknown_bundle.reason_codes)

    def test_jsonl_record_metadata_does_not_trigger_bundle_version_routing(self):
        rows = _external_records()
        rows[2]["mapping_version"] = "external-jsonl-v1"
        rows[2]["meta"] = {"format": "external-bundle-v9"}
        payload = _jsonl(rows)
        parsed = parse_external_candidate(
            payload,
            expected_positions=EXPECTED,
            external_mapping="external-jsonl-v1",
        )
        self.assertEqual(parsed.status, SectionStatus.PASS, parsed.reason_codes)
        self.assertEqual(parsed.mapping_version, "external-jsonl-v1")
        self.assertTrue(parsed.external_mapped)

        audited = audit_candidate(
            _sources(),
            payload,
            profile="request",
            query=LocalDiagnosticQuery(QueryKind.HTTP_STATUS, status_filter=504),
            external_mapping="external-jsonl-v1",
        )
        self.assertEqual(audited.exit_code, 0, audited.report.to_public_dict())

    def test_unclosed_quote_does_not_hide_unicode_escaped_residuals_or_tokens(self):
        sources = _sources()
        username_candidate = (
            b'Warning: stray " quote before payload {"extra": "\\u0064emo_user"}\n'
        )
        token = "ghp_abcdefghijklmnopqrstuvwxyz1234567890"
        token_candidate = (
            'Warning: stray " quote before payload {"extra": "\\u0067hp_abcdefghijklmnopqrstuvwxyz1234567890"}\n'
        ).encode("utf-8")
        for label, candidate in (
            ("escaped username", username_candidate),
            ("escaped token", token_candidate),
        ):
            with self.subTest(case=label):
                outcome = audit_candidate(sources, candidate, profile="request")
                self.assertEqual(outcome.report.privacy.status, SectionStatus.FAIL)
                self.assertEqual(outcome.exit_code, 1)
        self.assertNotIn(token, json.dumps(audit_candidate(sources, token_candidate, profile="request").report.to_public_dict()))

    def test_leading_whitespace_bundle_and_single_source_implicit_positions_pass(self):
        source_text_with_protocol_word = (
            '{"request_id":"sources","status":504,"authorization":"DEMO_ONLY_NOT_A_CREDENTIAL"}\n'
            '{"req":"sources","event":"TimeoutError","line":42,"file":"/home/demo_user/shop/client.py"}\n'
        )
        source_with_protocol_word = read_sources(
            [paste_input(source_text_with_protocol_word, declared_kind=InputKind.REQUEST_JSONL)]
        )
        source_rows = [
            {"request_id": "EXT_R1", "status": 504, "authorization": "[REMOVED]"},
            {"req": "EXT_R1", "event": "TimeoutError", "line": 42, "file_id": "FILE_01"},
        ]
        grouped_with_protocol_word = json.dumps(
            {
                "mapping_version": "external-bundle-v1",
                "sources": [{"source": 1, "records": source_rows}],
            },
            ensure_ascii=False,
            separators=(",", ":"),
        ).encode("utf-8")
        leading_whitespace = audit_candidate(
            source_with_protocol_word,
            b"\n" + grouped_with_protocol_word,
            profile="request",
            query=LocalDiagnosticQuery(QueryKind.HTTP_STATUS, status_filter=504),
        )
        self.assertEqual(leading_whitespace.exit_code, 0, leading_whitespace.report.to_public_dict())

        source_text = (
            '{"request_id":"r-17","status":504,"authorization":"DEMO_ONLY_NOT_A_CREDENTIAL"}\n'
            '{"req":"r-17","event":"TimeoutError","line":42,"file":"/home/demo_user/shop/client.py"}\n'
        )
        one_source = read_sources([paste_input(source_text, declared_kind=InputKind.REQUEST_JSONL)])
        rows = [
            {"request_id": "EXT_R1", "status": 504, "authorization": "[REMOVED]"},
            {"req": "EXT_R1", "event": "TimeoutError", "line": 42, "file_id": "FILE_01"},
        ]
        query = LocalDiagnosticQuery(QueryKind.HTTP_STATUS, status_filter=504)
        jsonl_outcome = audit_candidate(
            one_source,
            _jsonl(rows),
            profile="request",
            query=query,
            external_mapping="external-jsonl-v1",
        )
        self.assertEqual(jsonl_outcome.exit_code, 0, jsonl_outcome.report.to_public_dict())

        grouped_bundle = json.dumps(
            {
                "mapping_version": "external-bundle-v1",
                "sources": [{"source": 1, "records": rows}],
            },
            ensure_ascii=False,
            indent=2,
        ).encode("utf-8")
        bundle_outcome = audit_candidate(
            one_source,
            grouped_bundle,
            profile="request",
            query=query,
            external_mapping="external-bundle-v1",
        )
        self.assertEqual(bundle_outcome.exit_code, 0, bundle_outcome.report.to_public_dict())

    def test_bundle_record_claim_is_reported_once_with_exact_position(self):
        rows = _external_records()
        rows[0]["verdict"] = "PASS"
        parsed = parse_external_candidate(
            _bundle(rows=rows),
            expected_positions=EXPECTED,
            external_mapping="external-bundle-v1",
        )
        claims = [issue for issue in parsed.issues if issue.code == "untrusted_candidate_claim"]
        self.assertEqual(len(claims), 1)
        self.assertEqual((claims[0].source, claims[0].record, claims[0].line), (1, 1, 1))


if __name__ == "__main__":
    unittest.main()
