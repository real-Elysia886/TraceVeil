import json
import os
from pathlib import Path
from dataclasses import replace
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

from traceveil.v2.contracts import ContractError, EnvelopeFormat, InputKind, LocalDiagnosticQuery, QueryKind, ShareHeader, ShareRecord, parse_candidate_bytes, report_from_dict, serialize_candidate
from traceveil.v2.ingest import paste_input, read_sources
from traceveil.v2.service import prepare_candidate
from traceveil.v2.candidate_parser import parse_external_candidate
from traceveil.v2.verify_request import verify_request_correlation
import traceveil.v2.verify_request as verify_request_module


class HTTPStatusQueryTests(unittest.TestCase):
    def sources(self, status):
        raw = (json.dumps({"request_id": "a", "status": status}) + "\n" +
               json.dumps({"request_id": "a", "event": "Timeout", "line": 42}) + "\n").encode()
        return read_sources([paste_input(raw.decode(), declared_kind=InputKind.REQUEST_JSONL)])

    def test_status_values_prepare_and_query_summary(self):
        for status in (404, 429, 500, 502, 503, 504):
            with self.subTest(status=status):
                result = prepare_candidate(self.sources(status), query=LocalDiagnosticQuery(QueryKind.HTTP_STATUS, status))
                self.assertEqual(result.exit_code, 0, result.report.to_public_dict())
                self.assertIsNotNone(result.snapshot)
                self.assertEqual(result.report.query_summary, {
                    "kind": "http_status", "status": status,
                    "matched_count": 1, "missing_match_count": 0, "extra_match_count": 0,
                })
                self.assertEqual(
                    LocalDiagnosticQuery(QueryKind.HTTP_STATUS, status).to_public_summary(),
                    {"kind": "http_status", "status": status},
                )
                report_dict = result.report.to_public_dict()
                for bad_value in (True, -1):
                    bad_report = json.loads(json.dumps(report_dict))
                    bad_report["query_summary"]["matched_count"] = bad_value
                    with self.assertRaises(ContractError):
                        report_from_dict(bad_report)
                bad_report = json.loads(json.dumps(report_dict))
                bad_report["query_summary"]["other_count"] = 0
                with self.assertRaises(ContractError):
                    report_from_dict(bad_report)

    def test_no_answer_reviews_without_snapshot(self):
        result = prepare_candidate(self.sources(200), query=LocalDiagnosticQuery(QueryKind.HTTP_STATUS, 502))
        self.assertEqual(result.exit_code, 3)
        self.assertIsNone(result.snapshot)

    def test_cli_rejects_invalid_and_conflicting_status(self):
        env = dict(os.environ, PYTHONPATH=str(Path(__file__).resolve().parents[1] / "src"))
        for extra in (("--status", "99"), ("--status", "400", "--status", "401"), ("--query", "http_status"), ("--query", "missing_module", "--status", "400"), ("--query", "default", "--status", "400")):
            with self.subTest(extra=extra), tempfile.TemporaryDirectory() as tmp:
                source = Path(tmp) / "source.jsonl"
                source.write_text('{"request_id":"x","status":400}\n', encoding="utf-8")
                proc = subprocess.run([sys.executable, "-m", "traceveil", "prepare", "--source", str(source), "--kind", "request-jsonl", *extra], env=env, capture_output=True, text=True)
                self.assertEqual(proc.returncode, 2)
                self.assertFalse(proc.stdout)

    def _source_for_rows(self, rows):
        text = "".join(json.dumps(row, separators=(",", ":")) + "\n" for row in rows)
        return read_sources([paste_input(text, declared_kind=InputKind.REQUEST_JSONL)])

    def _candidate(self, sources, mutations=None, duplicates=1, order=None, status=502, envelope=EnvelopeFormat.JSONL, scopes=None):
        result = prepare_candidate(sources, envelope_format=envelope, query=LocalDiagnosticQuery(QueryKind.HTTP_STATUS, status), source_scopes=scopes)
        self.assertIsNotNone(result.snapshot)
        if envelope is EnvelopeFormat.MARKDOWN:
            parsed = parse_candidate_bytes(result.snapshot.payload_bytes)
            header = parsed.header.to_dict()
            records = [record.to_dict() for record in parsed.records]
        else:
            lines = result.snapshot.payload_bytes.decode().splitlines()
            header = json.loads(lines[0])
            records = [json.loads(line) for line in lines[1:]]
        if mutations:
            mutations(records)
        repeated = []
        for record in records:
            if record.get("kind") == "request_app":
                repeated.extend([record] * (duplicates - 1))
            repeated.append(record)
        if order:
            repeated.sort(key=order)
        if envelope is EnvelopeFormat.MARKDOWN:
            return serialize_candidate(
                ShareHeader.from_dict(header),
                [ShareRecord.from_dict(record) for record in repeated],
                envelope_format=envelope,
            ).payload_bytes
        return json.dumps(header, separators=(",", ":")).encode() + b"\n" + b"".join(
            json.dumps(record, separators=(",", ":")).encode() + b"\n" for record in repeated
        )

    def test_independent_multiset_expected_and_shuffled_record_order(self):
        sources = self._source_for_rows([
            {"request_id": 17, "status": 502}, {"request_id": 17, "status": 502},
            {"request_id": 17, "event": "Timeout", "line": 42},
            {"request_id": 17, "event": "Reset", "line": 43},
            {"request_id": "17", "status": 502}, {"request_id": "17", "event": "Other", "line": 44},
        ])
        candidate = self._candidate(sources)
        parsed = parse_external_candidate(candidate)
        result = verify_request_correlation(sources, parsed, target_status=502)
        # Hand-built expected physical-position multiset: int ID joins only int IDs,
        # and the two gateways each join both app rows, while string ID joins once.
        self.assertEqual(result.original_match_count, 5)
        self.assertEqual(result.candidate_match_count, 5)
        shuffled = self._candidate(sources, order=lambda rec: rec["record"])
        shuffled_result = verify_request_correlation(sources, parse_external_candidate(shuffled), target_status=502)
        self.assertEqual(shuffled_result.status, result.status)
        self.assertEqual(shuffled_result.original_match_count, 5)

    def test_alias_and_diagnostic_tampering_have_physical_coordinates(self):
        sources = self._source_for_rows([
            {"request_id": "a", "status": 502}, {"request_id": "a", "event": "Timeout", "line": 42},
            {"request_id": "b", "status": 502}, {"request_id": "b", "event": "Reset", "line": 88},
        ])
        baseline = prepare_candidate(sources, envelope_format=EnvelopeFormat.JSONL, query=LocalDiagnosticQuery(QueryKind.HTTP_STATUS, 502))
        self.assertEqual(baseline.exit_code, 0)
        base_records = [json.loads(line) for line in baseline.snapshot.payload_bytes.decode().splitlines()[1:]]
        variants = [
            lambda records: (records[0]["fields"].update(request="forged")),
            lambda records: (records[2]["fields"].update(request=records[0]["fields"]["request"])),
            lambda records: (records[1]["fields"].update(line=99)),
            lambda records: (records[0]["fields"].update(status=503)),
        ]
        for mutate in variants:
            rows = json.loads(json.dumps(base_records))
            mutate(rows)
            # Keep the envelope valid and alter only record content.
            header = json.loads(baseline.snapshot.payload_bytes.decode().splitlines()[0])
            candidate = json.dumps(header).encode()+b"\n"+b"".join(json.dumps(row).encode()+b"\n" for row in rows)
            result = verify_request_correlation(sources, parse_external_candidate(candidate), target_status=502)
            self.assertEqual(result.status.value, "fail")
            query_issues = [issue for issue in result.issues if issue.code == "query_status_mismatch"]
            if query_issues:
                self.assertTrue(all(issue.source is not None and issue.record is not None for issue in query_issues))

    def test_pair_limit_reviews_and_duplicate_multiset_counts(self):
        sources = self._source_for_rows([
            {"request_id": "a", "status": 502}, {"request_id": "a", "status": 502},
            {"request_id": "a", "event": "Timeout", "line": 42}, {"request_id": "a", "event": "Reset", "line": 43},
        ])
        result = prepare_candidate(sources, envelope_format=EnvelopeFormat.JSONL, query=LocalDiagnosticQuery(QueryKind.HTTP_STATUS, 502))
        parsed = parse_external_candidate(result.snapshot.payload_bytes)
        limited = verify_request_correlation(sources, parsed, target_status=502, max_correlation_pairs=1)
        self.assertEqual(limited.exit_code, 3)
        self.assertIn("correlation_pair_limit_exceeded", limited.section.reason_codes)
        full = verify_request_correlation(sources, parsed, target_status=502, max_correlation_pairs=100)
        self.assertEqual(full.status.value, "pass")
        self.assertEqual(full.original_match_count, 4)

    def test_audit_cli_status_match_and_tamper(self):
        env = dict(os.environ, PYTHONPATH=str(Path(__file__).resolve().parents[1] / "src"))
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            source = root / "source.jsonl"
            source.write_text('{"request_id":"x","status":502}\n{"request_id":"x","event":"Timeout","line":42}\n', encoding="utf-8")
            prepared = prepare_candidate(self._source_for_rows([
                {"request_id": "x", "status": 502}, {"request_id": "x", "event": "Timeout", "line": 42}
            ]), envelope_format=EnvelopeFormat.JSONL, query=LocalDiagnosticQuery(QueryKind.HTTP_STATUS, 502))
            candidate = root / "candidate.md"
            candidate.write_bytes(prepared.snapshot.payload_bytes)
            proc = subprocess.run([sys.executable, "-m", "traceveil", "audit", "--source", str(source), "--kind", "request-jsonl", "--candidate", str(candidate), "--query", "http_status", "--status", "502", "--profile", "request"], env=env, capture_output=True, text=True)
            self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
            self.assertEqual(json.loads(proc.stdout)["query_summary"], {
                "kind": "http_status", "status": 502, "matched_count": 1,
                "missing_match_count": 0, "extra_match_count": 0,
            })
            tampered = candidate.read_text(encoding="utf-8").replace('"line":42', '"line":99')
            candidate.write_text(tampered, encoding="utf-8")
            failed = subprocess.run([sys.executable, "-m", "traceveil", "audit", "--source", str(source), "--kind", "request-jsonl", "--candidate", str(candidate), "--query", "http_status", "--status", "502", "--profile", "request"], env=env, capture_output=True, text=True)
            self.assertEqual(failed.returncode, 1, failed.stdout + failed.stderr)
            summary = json.loads(failed.stdout)["query_summary"]
            self.assertEqual(summary["matched_count"], 0)
            self.assertEqual(summary["missing_match_count"], 1)
            self.assertEqual(summary["extra_match_count"], 1)

    def test_six_statuses_mutation_matrix_with_independent_truth(self):
        for status in (404, 429, 500, 502, 503, 504):
            with self.subTest(status=status):
                # App records are deliberately shuffled around their gateways.
                rows = [
                    {"request_id": "a", "event": "Timeout", "line": 42},
                    {"request_id": "b", "status": status},
                    {"request_id": "a", "status": status},
                    {"request_id": "a", "event": "Reset", "line": 43},
                    {"request_id": "b", "event": "Other", "line": 88},
                ]
                sources = self._source_for_rows(rows)
                # Independent truth: status gateways join every distinct app row
                # with the same strict-typed ID. Here a has two and b has one.
                expected_pairs = {("a", "Timeout", 42), ("a", "Reset", 43), ("b", "Other", 88)}
                baseline = self._candidate(sources, status=status)
                result = verify_request_correlation(sources, parse_external_candidate(baseline), target_status=status)
                self.assertEqual(result.status.value, "pass")
                self.assertEqual(result.original_match_count, len(expected_pairs))
                self.assertEqual(result.candidate_match_count, len(expected_pairs))

                variants = (
                    lambda recs: recs[0]["fields"].update(request="ALIAS_SWAP"),
                    lambda recs: recs[0]["fields"].update(request=recs[-1]["fields"].get("request")),
                    lambda recs: recs[-1]["fields"].update(request="ALIAS_SPLIT"),
                    lambda recs: next(r for r in recs if r.get("fields", {}).get("line") == 42)["fields"].update(line=88),
                    lambda recs: recs.append(dict(next(r for r in recs if r.get("kind") == "request_app"))),
                    lambda recs: next(r for r in recs if r.get("fields", {}).get("status") == status)["fields"].update(status=501),
                )
                # The same-count line alteration is a hard failure; structural
                # duplicate positions can be REVIEW while still detecting mismatch.
                for mutate in variants:
                    candidate = self._candidate(sources, mutations=mutate, status=status)
                    checked = verify_request_correlation(sources, parse_external_candidate(candidate), target_status=status)
                    self.assertIn(checked.status.value, ("fail", "review"))
                    self.assertNotEqual(checked.status.value, "pass")

                no_answer = self._source_for_rows([
                    {"request_id": "a", "status": 200},
                    {"request_id": "a", "event": "Timeout", "line": 42},
                ])
                self.assertEqual(
                    prepare_candidate(no_answer, query=LocalDiagnosticQuery(QueryKind.HTTP_STATUS, status)).exit_code,
                    3,
                )

                markdown = self._candidate(sources, status=status, envelope=EnvelopeFormat.MARKDOWN)
                markdown_result = verify_request_correlation(sources, parse_external_candidate(markdown), target_status=status)
                self.assertEqual(markdown_result.status.value, "pass")

    def test_markdown_mismatch_uses_physical_lines_and_deduplicates_issue_refs(self):
        rows = [
            {"request_id": "x", "event": "Timeout", "line": 42},
            {"request_id": "x", "status": 502},
            {"request_id": "x", "event": "Timeout", "line": 42},
        ]
        sources = self._source_for_rows(rows)
        duplicate_event_candidate = self._candidate(sources, status=502, envelope=EnvelopeFormat.MARKDOWN)
        duplicate_event_result = verify_request_correlation(
            sources, parse_external_candidate(duplicate_event_candidate), target_status=502
        )
        self.assertEqual(duplicate_event_result.status.value, "pass")
        self.assertEqual(duplicate_event_result.original_match_count, 2)
        def misalign(records):
            next(r for r in records if r.get("fields", {}).get("line") == 42)["fields"]["line"] = 88
        candidate = self._candidate(sources, mutations=misalign, status=502, envelope=EnvelopeFormat.MARKDOWN)
        checked = verify_request_correlation(sources, parse_external_candidate(candidate), target_status=502)
        issues = [i for i in checked.issues if i.code == "query_status_mismatch"]
        self.assertEqual(checked.status.value, "fail")
        self.assertTrue(issues)
        self.assertTrue(all(i.line in (1, 2, 3) for i in issues))
        coordinates = [(i.code, i.source, i.record, i.line) for i in issues]
        self.assertEqual(len(coordinates), len(set(coordinates)))

    def test_pair_limit_with_existing_fail_skips_multiset_expansion(self):
        sources = self._source_for_rows([
            {"request_id": "x", "status": 502},
            {"request_id": "x", "event": "Timeout", "line": 42},
            {"request_id": "x", "event": "Reset", "line": 43},
        ])
        prepared = prepare_candidate(sources, envelope_format=EnvelopeFormat.JSONL, query=LocalDiagnosticQuery(QueryKind.HTTP_STATUS, 502))
        records = [json.loads(line) for line in prepared.snapshot.payload_bytes.decode().splitlines()[1:]]
        records[0]["fields"]["status"] = 503
        header = json.loads(prepared.snapshot.payload_bytes.decode().splitlines()[0])
        payload = json.dumps(header).encode() + b"\n" + b"".join(json.dumps(r).encode() + b"\n" for r in records)
        parsed = parse_external_candidate(payload)
        with mock.patch.object(verify_request_module, "_compute_504_multiset", wraps=verify_request_module._compute_504_multiset) as compute:
            result = verify_request_correlation(sources, parsed, target_status=502, max_correlation_pairs=1)
        compute.assert_not_called()
        self.assertEqual(result.status.value, "fail")
        self.assertEqual((result.original_match_count, result.candidate_match_count), (0, 0))
        self.assertEqual(result.target_status, 502)
        self.assertIn("diagnostic_field_mismatch", result.section.reason_codes)
        self.assertIn("correlation_pair_limit_exceeded", result.section.reason_codes)

    def test_source_scopes_keep_request_correlation_isolated(self):
        source_a = self._source_for_rows([{"request_id": "same", "status": 502}])[0]
        source_b = self._source_for_rows([{"request_id": "same", "event": "Timeout", "line": 42}])[0]
        # Rebind source ids through read_sources as independent files and verify
        # that an explicitly separated scope cannot create a cross-source pair.
        from traceveil.v2.ingest import Source
        sources = (source_a, replace(source_b, source_id=2))
        candidate = self._candidate(sources, status=502)
        result = verify_request_correlation(sources, parse_external_candidate(candidate), target_status=502, source_scopes={1: "left", 2: "right"})
        self.assertEqual(result.original_match_count, 0)
        self.assertEqual(result.candidate_match_count, 1)
        self.assertEqual(result.status.value, "fail")

    def test_cli_query_defaults_kind_and_profile_conflicts(self):
        env = dict(os.environ, PYTHONPATH=str(Path(__file__).resolve().parents[1] / "src"))
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            source = root / "s.jsonl"
            source.write_text('{"request_id":"x","status":502}\n{"request_id":"x","event":"Timeout","line":42}\n', encoding="utf-8")
            candidate = root / "candidate.jsonl"
            good = prepare_candidate(self._source_for_rows([
                {"request_id": "x", "status": 502}, {"request_id": "x", "event": "Timeout", "line": 42}
            ]), envelope_format=EnvelopeFormat.JSONL, query=LocalDiagnosticQuery(QueryKind.HTTP_STATUS, 502))
            candidate.write_bytes(good.snapshot.payload_bytes)
            cases = [
                (["prepare", "--source", str(source), "--kind", "request-jsonl", "--query", "default", "--status", "502"], root / "default.out"),
                (["prepare", "--source", str(source), "--kind", "terminal-text", "--status", "502"], root / "kind-conflict.out"),
                (["audit", "--source", str(source), "--kind", "request-jsonl", "--candidate", str(candidate), "--query", "default", "--status", "502"], None),
                (["audit", "--source", str(source), "--kind", "request-jsonl", "--candidate", str(candidate), "--status", "502", "--status", "503"], None),
                (["audit", "--source", str(source), "--kind", "terminal-text", "--candidate", str(candidate), "--status", "502"], None),
                (["audit", "--source", str(source), "--kind", "request-jsonl", "--candidate", str(candidate), "--status", "502", "--profile", "traceback"], None),
            ]
            for args, output in cases:
                if output is not None:
                    args.extend(["--out", str(output)])
                proc = subprocess.run([sys.executable, "-m", "traceveil", *args], env=env, capture_output=True, text=True)
                self.assertEqual(proc.returncode, 2)
                self.assertEqual(proc.stdout, "")
                if output is not None:
                    self.assertFalse(output.exists())

            bare_status_output = root / "bare-status.md"
            bare = subprocess.run([
                sys.executable, "-m", "traceveil", "prepare", "--source", str(source),
                "--kind", "request-jsonl", "--format", "jsonl", "--status", "502",
                "--out", str(bare_status_output),
            ], env=env, capture_output=True, text=True)
            self.assertEqual(bare.returncode, 0, bare.stdout + bare.stderr)
            self.assertTrue(bare_status_output.exists())


if __name__ == "__main__":
    unittest.main()
