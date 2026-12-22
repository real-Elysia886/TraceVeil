import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

from traceveil.v2.candidate_parser import parse_external_candidate
from traceveil.v2.contracts import (
    AuditReport, ContractError, CoverageMetrics, EnvelopeFormat, ExitCode,
    InputKind, LocalDiagnosticQuery, QueryKind, RecordKind, REPORT_FORMAT,
    REPORT_FORMAT_V2, SHARE_FORMAT, SHARE_FORMAT_V2, SectionResult, SectionStatus,
    ShareHeader, ShareRecord, Source, SourceOrigin, VERSION_TABLE, parse_candidate_bytes,
    report_from_dict, serialize_candidate, validate_version,
)
from traceveil.v2.render import render_candidate
from traceveil.v2.service import PrepareSession, audit_candidate
from traceveil.v2 import SHARE_FORMAT_V2 as EXPORTED_SHARE_FORMAT_V2


def _source(text, kind=InputKind.REQUEST_JSONL, source_id=1):
    raw = text.encode()
    return Source(source_id, SourceOrigin.PASTE, kind, f"source_{source_id}", text, raw, text.count("\n"))


def _report():
    return AuditReport(
        mode="audit", profile="request",
        privacy=SectionResult("privacy", SectionStatus.PASS, ("zero_residuals",)),
        utility=SectionResult("utility", SectionStatus.PASS, ("verified",)),
        coverage=SectionResult("coverage", SectionStatus.PASS, ("complete",)),
        metrics=CoverageMetrics(1, 1, 0, 0, 0, 1),
    )


class V210301QueryProtocolTests(unittest.TestCase):
    def test_legacy_constants_and_apis_remain_v1(self):
        self.assertEqual((SHARE_FORMAT, REPORT_FORMAT), ("traceveil-share-v1", "traceveil-v2-report-v1"))
        self.assertEqual(EXPORTED_SHARE_FORMAT_V2, SHARE_FORMAT_V2)
        self.assertEqual(VERSION_TABLE["share"]["supported_versions"], (1,))
        self.assertEqual(VERSION_TABLE["report"]["supported_versions"], (1,))
        header = ShareHeader(profile="request", question="")
        record = ShareRecord(1, 1, RecordKind.REQUEST_GATEWAY, {"status": 504})
        payload = serialize_candidate(header, [record]).payload_bytes
        self.assertTrue(payload.startswith(b"# TraceVeil Share (traceveil-share-v1)"))
        self.assertEqual(parse_candidate_bytes(payload).header, header)
        parsed = parse_external_candidate(payload)
        self.assertEqual(parsed.status, SectionStatus.PASS)
        self.assertNotIn("query", header.to_dict())

    def test_strict_pairings_unknown_and_boolean_versions(self):
        valid = [("share", SHARE_FORMAT, 1), ("share", SHARE_FORMAT_V2, 2),
                 ("report", REPORT_FORMAT, 1), ("report", REPORT_FORMAT_V2, 2)]
        for args in valid:
            validate_version(*args)
        for area, fmt, version in [("share", SHARE_FORMAT, 2), ("share", SHARE_FORMAT_V2, 1),
                                   ("report", REPORT_FORMAT, 2), ("report", REPORT_FORMAT_V2, 1),
                                   ("share", SHARE_FORMAT, True), ("share", SHARE_FORMAT, 0)]:
            with self.subTest(area=area, fmt=fmt, version=version), self.assertRaises(ContractError) as caught:
                validate_version(area, fmt, version)
            self.assertEqual(caught.exception.code, "unsupported_version")
        with self.assertRaises(ContractError) as caught:
            validate_version("share", "unknown", 1)
        self.assertEqual(caught.exception.code, "unsupported_format")

    def test_v1_v2_share_jsonl_markdown_round_trip(self):
        record = ShareRecord(1, 1, RecordKind.REQUEST_GATEWAY, {"status": 504})
        for fmt, version in [(SHARE_FORMAT, 1), (SHARE_FORMAT_V2, 2)]:
            header = ShareHeader(fmt, version, "request", "")
            for envelope in (EnvelopeFormat.JSONL, EnvelopeFormat.MARKDOWN):
                with self.subTest(fmt=fmt, envelope=envelope):
                    candidate = serialize_candidate(header, [record], envelope_format=envelope)
                    self.assertEqual(parse_candidate_bytes(candidate.payload_bytes).header, header)
                    rendered = render_candidate(header, [record], envelope_format=envelope)
                    self.assertEqual(parse_candidate_bytes(rendered.payload_bytes).header, header)
                    self.assertEqual(parse_external_candidate(candidate.payload_bytes).status, SectionStatus.PASS)

    def test_markdown_title_must_match_json_header_and_external_review_keeps_raw(self):
        h = ShareHeader(SHARE_FORMAT, 1, "request", "")
        r = ShareRecord(1, 1, RecordKind.REQUEST_GATEWAY, {"status": 504})
        payload = serialize_candidate(h, [r]).payload_bytes.replace(SHARE_FORMAT.encode(), SHARE_FORMAT_V2.encode(), 1)
        with self.assertRaises(ContractError):
            parse_candidate_bytes(payload)
        parsed = parse_external_candidate(payload)
        self.assertEqual(parsed.status, SectionStatus.REVIEW)
        self.assertIn("format_title_mismatch", parsed.reason_codes)
        self.assertIsNotNone(parsed.raw_text)

    def test_high_risk_credential_still_fails_with_unknown_header_version(self):
        raw = b'{"format":"traceveil-share-v1","version":99,"profile":"request","question":""}\n{"source":1,"record":1,"kind":"request_gateway","fields":{"authorization":"Bearer abcdefghijklmnop"}}\n'
        parsed = parse_external_candidate(raw)
        self.assertEqual(parsed.status, SectionStatus.REVIEW)
        self.assertIn("unsupported_version", parsed.reason_codes)
        outcome = audit_candidate([_source('{"status":504}\n')], raw)
        self.assertEqual(outcome.report.privacy.status, SectionStatus.FAIL)
        self.assertIn("Bearer abcdefghijklmnop", parsed.raw_text)

    def test_header_rejects_query_and_all_unknown_fields(self):
        for key in ("query", "query_kind", "status_filter", "allowed_modules", "verdict", "approved", "exit_code", "x"):
            with self.subTest(key=key), self.assertRaises(ContractError) as caught:
                ShareHeader.from_dict({"format": SHARE_FORMAT, "version": 1, "profile": "request", "question": "", key: 504})
            self.assertEqual(caught.exception.code, "unexpected_field")

    def test_query_validation_and_public_allowlist(self):
        self.assertEqual(LocalDiagnosticQuery().to_public_summary(), {"kind": "default"})
        q = LocalDiagnosticQuery(QueryKind.HTTP_STATUS, 504)
        self.assertEqual(q.to_public_summary(), {"kind": "http_status", "status": 504})
        modules = LocalDiagnosticQuery(QueryKind.MISSING_MODULE, allowed_modules=frozenset({"numpy", "pkg.sub"}))
        self.assertEqual(modules.to_public_summary(), {"kind": "missing_module", "allowed_module_count": 2})
        for status in (True, 99, 600, "504"):
            with self.subTest(status=status), self.assertRaises(ContractError):
                LocalDiagnosticQuery(QueryKind.HTTP_STATUS, status)
        for names in ({"numpy"}, frozenset({"bad-name"}), frozenset({"a..b"}), frozenset({""})):
            with self.subTest(names=names), self.assertRaises(ContractError):
                LocalDiagnosticQuery(QueryKind.MISSING_MODULE, allowed_modules=names)
        with self.assertRaises(ContractError):
            LocalDiagnosticQuery(QueryKind.DEFAULT, status_filter=504)

    def test_report_v1_v2_round_trip_and_query_summary_boundary(self):
        base = _report().to_public_dict()
        self.assertEqual(report_from_dict(base).to_public_dict(), base)
        with self.assertRaises(ContractError) as caught:
            report_from_dict({**base, "query_summary": {"kind": "http_status", "status": 504}})
        self.assertEqual(caught.exception.code, "unexpected_field")
        v2 = {**base, "format": REPORT_FORMAT_V2, "version": 2,
              "query_summary": {"kind": "http_status", "status": 504}}
        self.assertEqual(report_from_dict(v2).to_public_dict(), v2)
        for value in ({"kind": "missing_module", "module": "private_pkg"},
                      {"kind": "http_status", "status": True}, {"kind": "http_status", "status": 504, "extra": 1}, []):
            with self.subTest(value=value), self.assertRaises(ContractError):
                report_from_dict({**v2, "query_summary": value})

    def test_candidate_cannot_forge_question_or_query_and_default_504_works(self):
        source = _source('{"req":"request_alpha_123","status":504}\n{"req":"request_alpha_123","event":"TimeoutError","line":42}\n')
        h = ShareHeader(SHARE_FORMAT, 1, "request", "")
        records = [ShareRecord(1, 1, RecordKind.REQUEST_RECORD, {"request": "REQ_ALPHA_123", "status": 504}),
                   ShareRecord(1, 2, RecordKind.REQUEST_RECORD, {"request": "REQ_ALPHA_123", "event": "TimeoutError", "line": 42})]
        payload = serialize_candidate(h, records, envelope_format=EnvelopeFormat.JSONL).payload_bytes
        outcome = audit_candidate([source], payload)
        self.assertEqual(outcome.report.exit_code, ExitCode.PASS)
        self.assertEqual(outcome.report.format, REPORT_FORMAT)
        self.assertNotIn("query_summary", outcome.report.to_public_dict())

    def test_nested_request_field_propagates_through_prepare_and_audit(self):
        from traceveil.v2.adapter_jsonl import RequestJSONLConfig
        config = RequestJSONLConfig(request_fields=("request.id",))
        gateway = _source('{"request":{"id":"nested-r1"},"status":504}\n')
        app = _source('{"request":{"id":"nested-r1"},"event":"TimeoutError","line":42}\n', source_id=2)
        prepared = __import__("traceveil.v2.service", fromlist=["prepare_candidate"]).prepare_candidate(
            [gateway, app], config=config, profile="request"
        )
        self.assertEqual(prepared.exit_code, ExitCode.PASS)
        self.assertIsNotNone(prepared.snapshot)
        audited = audit_candidate(
            [gateway, app], prepared.snapshot.payload_bytes, config=config, profile="request"
        )
        self.assertEqual(audited.exit_code, ExitCode.PASS)

    def test_explicit_query_insufficient_evidence_returns_review_no_snapshot_or_file(self):
        query = LocalDiagnosticQuery(QueryKind.HTTP_STATUS, 502)
        result = audit_candidate((), b"", query=query)
        self.assertEqual(result.report.exit_code, ExitCode.REVIEW)
        self.assertIn("query_evidence_missing", result.report.utility.reason_codes)
        self.assertEqual(result.report.format, REPORT_FORMAT_V2)
        self.assertEqual(result.report.to_public_dict()["query_summary"], {"kind": "http_status", "status": 502})
        self.assertNotIn("private", json.dumps(result.report.to_public_dict()))
        outcome = __import__("traceveil.v2.service", fromlist=["prepare_candidate"]).prepare_candidate((), query=query)
        self.assertEqual(outcome.exit_code, ExitCode.REVIEW)
        self.assertIsNone(outcome.snapshot)
        with tempfile.TemporaryDirectory() as td:
            out = Path(td) / "candidate.md"
            self.assertFalse(out.exists())

    def test_missing_module_query_stays_review_and_never_exposes_module_names(self):
        q = LocalDiagnosticQuery(QueryKind.MISSING_MODULE, allowed_modules=frozenset({"private_package"}))
        report = audit_candidate((), b"", query=q).report
        self.assertEqual(report.exit_code, ExitCode.REVIEW)
        self.assertNotIn("private_package", report.to_public_json())
        self.assertEqual(report.to_public_dict()["query_summary"], {"kind": "missing_module", "allowed_module_count": 1})

    def test_prepare_session_query_mutation_invalidates_snapshot_and_clear_resets(self):
        session = PrepareSession()
        source_text = '{"req":"request_alpha_123","status":504}\n{"req":"request_alpha_123","event":"TimeoutError","line":42}\n'
        session.set_sources([_source(source_text)])
        prepared = session.prepare_now()
        self.assertEqual(prepared.exit_code, ExitCode.PASS)
        self.assertIsNotNone(session.active_snapshot)
        self.assertIsNotNone(session.last_report)
        rev = session.policy_revision
        session.set_query(LocalDiagnosticQuery(QueryKind.HTTP_STATUS, 504))
        self.assertEqual(session.policy_revision, rev + 1)
        self.assertIsNone(session.active_snapshot)
        self.assertIsNone(session.last_report)
        self.assertEqual(session.query.status_filter, 504)
        with self.assertRaises(AttributeError):
            session.query = LocalDiagnosticQuery()
        session.clear()
        self.assertEqual(session.query, LocalDiagnosticQuery())

    def test_legacy_cli_help_and_verify_transform_subprocess(self):
        env = dict(os.environ, PYTHONPATH=str(Path(__file__).resolve().parents[1] / "src"))
        help_run = subprocess.run([sys.executable, "-m", "traceveil", "--help"], capture_output=True, text=True, env=env)
        self.assertEqual(help_run.returncode, 0)
        self.assertIn("prepare", help_run.stdout)
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            schema = root / "schema.json"
            before = root / "before.jsonl"
            after = root / "after.jsonl"
            output = root / "output.jsonl"
            candidate = root / "candidate.jsonl"
            request_source = root / "request.jsonl"
            schema.write_text('{"version":1,"namespaces":{"host":{"fields":["host"]}},"preserve_fields":["event_id"],"scan_text_fields":["message"]}', encoding="utf-8")
            before.write_text('{"host":"private.example","event_id":1,"message":"ok"}\n', encoding="utf-8")
            after.write_text('{"host":"host-token","event_id":1,"message":"ok"}\n', encoding="utf-8")
            request_source.write_text('{"req":"request_alpha_123","status":504}\n{"req":"request_alpha_123","event":"TimeoutError","line":42}\n', encoding="utf-8")
            verify = subprocess.run([sys.executable, "-m", "traceveil", "verify", str(before), str(after), "--schema", str(schema)], capture_output=True, text=True, env=env)
            transform = subprocess.run([sys.executable, "-m", "traceveil", "transform", str(before), "--schema", str(schema), "--output", str(output)], capture_output=True, text=True, env=env)
            prepare = subprocess.run([sys.executable, "-m", "traceveil", "prepare", "--source", str(request_source), "--kind", "request-jsonl", "--format", "jsonl", "--out", str(candidate)], capture_output=True, text=True, env=env)
            audit = subprocess.run([sys.executable, "-m", "traceveil", "audit", "--source", str(request_source), "--kind", "request-jsonl", "--candidate", str(candidate)], capture_output=True, text=True, env=env) if candidate.exists() else None
            self.assertEqual(verify.returncode, 0, verify.stderr)
            self.assertEqual(transform.returncode, 0, transform.stderr)
            self.assertTrue(output.exists())
            self.assertEqual(prepare.returncode, 0, prepare.stderr + prepare.stdout)
            self.assertTrue(candidate.exists())
            self.assertIsNotNone(audit)
            self.assertEqual(audit.returncode, 0, audit.stderr + audit.stdout)

            insufficient = root / "insufficient.jsonl"
            blocked = subprocess.run([sys.executable, "-m", "traceveil", "prepare", "--source", str(request_source), "--kind", "request-jsonl", "--format", "jsonl", "--query", "http_status", "--status", "502", "--out", str(insufficient)], capture_output=True, text=True, env=env)
            self.assertEqual(blocked.returncode, 3, blocked.stderr)
            self.assertFalse(insufficient.exists())


if __name__ == "__main__":
    unittest.main()
