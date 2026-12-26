from __future__ import annotations

import json
import os
from pathlib import Path
import socket
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

from traceveil.v2.contracts import ContractError, EnvelopeFormat, InputKind, LocalDiagnosticQuery, QueryKind, report_from_dict
from traceveil.v2.candidate_parser import parse_external_candidate
from traceveil.v2.ingest import paste_input, read_sources
from traceveil.v2.service import audit_candidate, prepare_candidate
import importlib
import builtins


def make_source(modules=("requests", "numpy"), *, message_overrides=None):
    chunks = []
    for index, name in enumerate(modules):
        if index:
            chunks += ["The above exception was the direct cause of the following exception:"]
        chunks += [
            "Traceback (most recent call last):",
            f'  File "/tmp/private{index}/app.py", line {index + 1}, in load',
            "    import missing_module",
            ((message_overrides or {}).get(name) or f"ModuleNotFoundError: No module named '{name}'"),
        ]
    text = "\n".join(chunks) + "\n"
    return read_sources([paste_input(text, declared_kind=InputKind.PYTHON_TRACEBACK)])[0]


def query(*names):
    return LocalDiagnosticQuery(QueryKind.MISSING_MODULE, allowed_modules=frozenset(names))


class V210303MissingModuleTests(unittest.TestCase):
    def test_unapproved_exception_has_its_own_physical_line_and_logical_record(self):
        source = make_source(("requests", "second_private"))
        original = prepare_candidate([source])
        for selected, record, line in ((query("requests"), 4, 9), (query("second_private"), 2, 4)):
            for outcome in (prepare_candidate([source], query=selected),
                            audit_candidate([source], original.snapshot.payload_bytes, query=selected)):
                reviews = [i for i in outcome.report.issues if i.code == "query_evidence_missing"]
                self.assertEqual([(i.source, i.record, i.line) for i in reviews], [(1, record, line)])
                self.assertNotEqual(outcome.exit_code, 0)
                self.assertNotIn("second_private", outcome.report.to_public_json())

    def test_builtin_module_not_found_default_authorized_and_private_leak(self):
        source = make_source(("requests",), message_overrides={"requests": "builtins.ModuleNotFoundError: No module named 'requests'"})
        default = prepare_candidate([source])
        self.assertEqual(default.exit_code, 0)
        self.assertIn(b"builtins.ModuleNotFoundError", default.snapshot.payload_bytes)
        allowed = prepare_candidate([source], query=query("requests"))
        self.assertEqual(allowed.exit_code, 0, allowed.report.to_public_dict())
        self.assertEqual(audit_candidate([source], allowed.snapshot.payload_bytes, query=query("requests")).exit_code, 0)
        private = make_source(("corp_private_mod",), message_overrides={"corp_private_mod": "builtins.ModuleNotFoundError: No module named 'corp_private_mod'"})
        self.assertEqual(prepare_candidate([private], query=query("requests")).exit_code, 3)
        private_default = prepare_candidate([private])
        self.assertEqual(private_default.exit_code, 0)
        leaked = private_default.snapshot.payload_bytes.replace(
            b'"question":""', b'"question":"corp_private_mod"'
        )
        self.assertEqual(audit_candidate([private], leaked).exit_code, 1)

    def test_empty_allowlist_does_not_skip_privacy_or_audit_provenance(self):
        source = make_source(("requests",))
        prepared = prepare_candidate([source], query=query("requests"))
        candidate = prepared.snapshot.payload_bytes
        result = audit_candidate([source], candidate, query=query())
        self.assertEqual(result.report.mode, "audit")
        self.assertEqual(result.report.privacy.status.value, "fail")
        self.assertEqual(result.exit_code, 1)
        self.assertIn("query_evidence_missing", result.report.utility.reason_codes)
        self.assertEqual(result.credential.raw_candidate_bytes, len(candidate))
        self.assertNotIn("requests", result.report.to_public_json())

    def test_two_character_re_authorization_and_question_leak(self):
        source = make_source(("re",))
        good = prepare_candidate([source], query=query("re"))
        self.assertEqual(good.exit_code, 0, good.report.to_public_dict())
        leaked = good.snapshot.payload_bytes.replace(b'"question":""', b'"question":"re"')
        self.assertEqual(audit_candidate([source], leaked, query=query("re")).exit_code, 1)

    def test_nonstandard_module_messages_remain_private(self):
        for message in ("ModuleNotFoundError: import failed for requests", "ModuleNotFoundError: No module named 'requests'; 'requests' is not a package"):
            source = make_source(("requests",), message_overrides={"requests": message})
            result = prepare_candidate([source], query=query("requests"))
            self.assertEqual(result.exit_code, 3)
            self.assertIsNone(result.snapshot)

    def test_unicode_escaped_private_values_fail_and_demo_is_safe(self):
        source = make_source(("corp_private_mod",), message_overrides={"corp_private_mod": "ModuleNotFoundError: No module named 'corp_private_mod'"})
        credentialed = prepare_candidate([make_source(("requests",))], query=query("requests"))
        for secret in (b"requests",):
            forged = credentialed.snapshot.payload_bytes.replace(b'"question":""', b'"question":"' + secret + b'"')
            encoded = forged.replace(secret, "".join("\\u%04x" % b for b in secret).encode())
            checked = audit_candidate([make_source(("requests",))], encoded, query=query("requests"))
            self.assertEqual(checked.report.privacy.status.value, "fail")
        self.assertEqual(prepare_candidate([source], query=query("requests")).exit_code, 3)

    def test_fail_dominates_review_and_counter_relation_type_duplicates(self):
        source = make_source(("requests",))
        good = prepare_candidate([source], query=query("requests"))
        forged = good.snapshot.payload_bytes.replace(b'"question":""', b'"question":"requests"')
        result = audit_candidate([source], forged, query=query("requests"))
        self.assertEqual(result.report.privacy.status.value, "fail")
        summary = result.report.query_summary
        self.assertEqual(summary["matched_count"], 1)
        self.assertEqual(summary["missing_match_count"], 0)

    def test_invalid_evidence_emits_single_review_issue_and_no_fields(self):
        for selected in (query("renamed"), query()):
            result = prepare_candidate([make_source(("requests",))], query=selected)
            self.assertEqual(result.exit_code, 3)
            self.assertIsNone(result.snapshot)
            self.assertEqual(sum(i.code == "query_evidence_missing" for i in result.report.issues), 1)

    def test_mixed_http_status_forged_missing_module_rejected(self):
        source = make_source(("requests",))
        result = prepare_candidate([source], query=query("requests"))
        raw = result.snapshot.payload_bytes.replace(b'"missing_module":"requests"', b'"missing_module":"numpy"')
        self.assertEqual(audit_candidate([source], raw, query=query("requests")).exit_code, 1)

    def test_mixed_missing_module_and_runtime_error_evidence(self):
        source = make_source(("requests", "RuntimeError"), message_overrides={"RuntimeError": "RuntimeError: unrelated"})
        result = prepare_candidate([source], query=query("requests"))
        self.assertEqual(result.exit_code, 0, result.report.to_public_dict())
        records = [r for r in parse_external_candidate(result.snapshot.payload_bytes).records if r.kind == "traceback_exception"]
        self.assertEqual([r.fields.get("missing_module") for r in records], ["requests", None])
        forged = result.snapshot.payload_bytes.replace(b'"exception_type":"RuntimeError"', b'"exception_type":"RuntimeError","missing_module":"requests"')
        self.assertEqual(audit_candidate([source], forged, query=query("requests")).exit_code, 1)

    def test_nonstandard_chained_module_evidence_reviews_without_fields(self):
        source = make_source(("requests", "corp_private_mod"), message_overrides={"corp_private_mod": "ModuleNotFoundError: failed to load corp_private_mod"})
        result = prepare_candidate([source], query=query("requests", "corp_private_mod"))
        self.assertEqual(result.exit_code, 3)
        self.assertIsNone(result.snapshot)

    def test_project_sources_rejects_nonstandard_module_chain_without_fields(self):
        from traceveil.v2.contracts import SectionStatus
        from traceveil.v2.project import project_sources

        source = make_source(
            ("requests", "corp_private_mod"),
            message_overrides={"corp_private_mod": "ModuleNotFoundError: failed to load corp_private_mod"},
        )
        projection = project_sources([source], query=query("requests"))
        self.assertEqual(projection.status, SectionStatus.REVIEW)
        self.assertTrue(any(issue.code == "query_evidence_missing" for issue in projection.issues))
        exception_records = [record for record in projection.records if str(record.kind) == "traceback_exception"]
        self.assertTrue(exception_records)
        self.assertTrue(all("missing_module" not in record.fields for record in exception_records))

    def test_markdown_physical_lines_and_cli_omitted_kind_and_mixed_source(self):
        source = make_source(("requests",))
        result = prepare_candidate([source], envelope_format=EnvelopeFormat.MARKDOWN, query=query("requests"))
        self.assertEqual(result.exit_code, 0)
        parsed = parse_external_candidate(result.snapshot.payload_bytes)
        self.assertTrue(all(record.line_number > 1 for record in parsed.records))
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            path = root / "trace.txt"
            path.write_text(source.raw_text, encoding="utf-8")
            env = dict(os.environ, PYTHONPATH=str(Path(__file__).resolve().parents[1] / "src"), PYTHONDONTWRITEBYTECODE="1")
            omitted = subprocess.run([sys.executable, "-m", "traceveil", "prepare", "--source", str(path), "--allow-module", "requests"], env=env, capture_output=True, text=True)
            self.assertEqual(omitted.returncode, 2)
            mixed = subprocess.run([sys.executable, "-m", "traceveil", "prepare", "--source", str(path), "--kind", "python-traceback", "--allow-module", "requests"], env=env, capture_output=True, text=True)
            self.assertEqual(mixed.returncode, 0, mixed.stdout + mixed.stderr)

    def test_authorized_distinctions_round_trip_and_tampering_counters(self):
        source = make_source()
        for envelope in (EnvelopeFormat.JSONL, EnvelopeFormat.MARKDOWN):
            with self.subTest(envelope=envelope):
                result = prepare_candidate([source], envelope_format=envelope, query=query("requests", "numpy"))
                self.assertEqual(result.exit_code, 0, result.report.to_public_dict())
                self.assertIsNotNone(result.snapshot)
                records = [r for r in parse_external_candidate(result.snapshot.payload_bytes).records if r.kind == "traceback_exception"]
                self.assertEqual([r.fields.get("missing_module") for r in records], ["requests", "numpy"])
                self.assertEqual([r.fields.get("message") for r in records], ["[REMOVED]", "[REMOVED]"])
                audit = audit_candidate([source], result.snapshot.payload_bytes, query=query("requests", "numpy"))
                self.assertEqual(audit.exit_code, 0)
                raw = result.snapshot.payload_bytes
                variants = [raw.replace(b'"missing_module":"requests"', b'"missing_module":"numpy"', 1), raw.replace(b',"missing_module":"requests"', b'', 1)]
                for candidate in variants:
                    checked = audit_candidate([source], candidate, query=query("requests", "numpy"))
                    self.assertEqual(checked.exit_code, 1, checked.report.to_public_dict())
                    self.assertTrue(checked.report.query_summary["missing_match_count"] > 0 or checked.report.query_summary["extra_match_count"] > 0)
                    issues = [issue for issue in checked.report.issues if issue.code == "missing_module_mismatch"]
                    self.assertTrue(issues)
                    self.assertTrue(all(issue.source == 1 and issue.line in (4, 9) and issue.record in (2, 4) for issue in issues))
                    coords = [(issue.source, issue.record, issue.line) for issue in issues]
                    self.assertEqual(len(coords), len(set(coords)))
                swapped = audit_candidate([source], variants[0], query=query("requests", "numpy"))
                self.assertEqual(swapped.report.query_summary["matched_count"], 1)
                self.assertEqual(swapped.report.query_summary["missing_match_count"], 1)
                self.assertEqual(swapped.report.query_summary["extra_match_count"], 1)

    def test_allow_list_and_malformed_evidence_reviews_without_leaks(self):
        cases = [
            (make_source(("corp_internal_vault",)), query("requests")),
            (make_source(("requests",)), query()),
            (make_source(("pkg.sub",)), query("pkg")),
            (make_source(("requests",), message_overrides={"requests": "ModuleNotFoundError: No module named 'requests'; 'requests' is not a package"}), query("requests")),
            (make_source(("requests",), message_overrides={"requests": "ModuleNotFoundError: import failed for requests"}), query("requests")),
            (make_source(("requests",), message_overrides={"requests": "ModuleNotFoundError: No module named 'requests DEMO_ONLY_NOT_A_CREDENTIAL'"}), query("requests")),
        ]
        for source, selected in cases:
            with self.subTest(source=source.raw_text):
                result = prepare_candidate([source], query=selected)
                self.assertEqual(result.exit_code, 3, result.report.to_public_dict())
                self.assertIsNone(result.snapshot)
                public = result.report.to_public_json()
                for secret in ("corp_internal_vault", "requests", "pkg.sub", "DEMO_ONLY_NOT_A_CREDENTIAL"):
                    self.assertNotIn(secret, public)

    def test_parent_does_not_authorize_child_but_exact_name_does(self):
        source = make_source(("pkg.sub",))
        self.assertEqual(prepare_candidate([source], query=query("pkg")).exit_code, 3)
        exact = prepare_candidate([source], query=query("pkg.sub"))
        self.assertEqual(exact.exit_code, 0, exact.report.to_public_dict())

    def test_invalid_names_and_missing_query_summary_counter_validation(self):
        for invalid in ("", "bad-name", "a..b", "pkg.", "a/b"):
            with self.subTest(name=invalid), self.assertRaises(ContractError):
                LocalDiagnosticQuery(QueryKind.MISSING_MODULE, allowed_modules=frozenset({invalid}))
        report = prepare_candidate([make_source(("requests",))], query=query("requests")).report.to_public_dict()
        for key, value in (("matched_count", True), ("missing_match_count", -1), ("extra_match_count", False), ("leak", 1)):
            bad = json.loads(json.dumps(report))
            bad["query_summary"][key] = value
            with self.subTest(counter=(key, value)), self.assertRaises(ContractError):
                report_from_dict(bad)

    def test_review_cli_outputs_do_not_disclose_private_module_and_do_not_write(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            source = root / "private.txt"
            output = root / "candidate.md"
            source.write_text(make_source(("corp_internal_vault",)).raw_text, encoding="utf-8")
            env = dict(os.environ, PYTHONPATH=str(Path(__file__).resolve().parents[1] / "src"), PYTHONDONTWRITEBYTECODE="1")
            proc = subprocess.run([sys.executable, "-m", "traceveil", "prepare", "--source", str(source), "--kind", "python-traceback", "--query", "missing_module", "--allow-module", "requests", "--out", str(output)], env=env, capture_output=True, text=True)
            self.assertEqual(proc.returncode, 3, proc.stdout + proc.stderr)
            self.assertFalse(output.exists())
            for value in (proc.stdout, proc.stderr):
                self.assertNotIn("corp_internal_vault", value)
                self.assertNotIn("requests", value)

    def test_cli_request_kind_and_audit_profile_conflicts(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            source = root / "tb.txt"
            source.write_text(make_source(("requests",)).raw_text, encoding="utf-8")
            env = dict(os.environ, PYTHONPATH=str(Path(__file__).resolve().parents[1] / "src"), PYTHONDONTWRITEBYTECODE="1")
            cases = [
                ["prepare", "--source", str(source), "--kind", "request-jsonl", "--allow-module", "requests"],
                ["prepare", "--source", str(source), "--kind", "python-traceback", "--allow-module", "bad-name"],
            ]
            for args in cases:
                proc = subprocess.run([sys.executable, "-m", "traceveil", *args], env=env, capture_output=True, text=True)
                self.assertEqual(proc.returncode, 2)
                self.assertEqual(proc.stdout, "")
            prepared = prepare_candidate([make_source(("requests",))], query=query("requests"))
            candidate = root / "candidate.md"
            candidate.write_bytes(prepared.snapshot.payload_bytes)
            audit = subprocess.run([sys.executable, "-m", "traceveil", "audit", "--source", str(source), "--kind", "python-traceback", "--candidate", str(candidate), "--allow-module", "requests", "--profile", "request"], env=env, capture_output=True, text=True)
            self.assertEqual(audit.returncode, 2)
            self.assertEqual(audit.stdout, "")

    def test_no_missing_exception_and_default_mode_minimal(self):
        source = make_source(("ValueError",), message_overrides={"ValueError": "ValueError: No module named 'requests'"})
        review = prepare_candidate([source], query=query("requests"))
        self.assertEqual(review.exit_code, 3)
        self.assertIsNone(review.snapshot)
        plain = make_source(("requests",))
        prepared = prepare_candidate([plain])
        self.assertEqual(prepared.exit_code, 0)
        payload = prepared.snapshot.payload_bytes
        self.assertNotIn(b"missing_module", payload)
        self.assertNotIn(b"No module named", payload)
        extra = payload.replace(
            b'"exception_type":"ModuleNotFoundError"',
            b'"exception_type":"ModuleNotFoundError","missing_module":"requests"',
            1,
        )
        blocked = audit_candidate([plain], extra)
        self.assertEqual(blocked.exit_code, 1)
        self.assertIn("unauthorized_diagnostic_field", blocked.report.utility.reason_codes)

    def test_dangling_connector_is_review_and_candidate_leaks_fail_privacy(self):
        source = make_source(("requests",))
        dangling = read_sources([paste_input(source.raw_text + "The above exception was the direct cause of the following exception:\n", declared_kind=InputKind.PYTHON_TRACEBACK)])[0]
        outcome = prepare_candidate([dangling], query=query("requests"))
        self.assertEqual(outcome.exit_code, 3)
        good = prepare_candidate([source], query=query("requests"))
        candidate = good.snapshot.payload_bytes.replace(b'"question":""', b'"question":"requests"')
        checked = audit_candidate([source], candidate, query=query("requests"))
        self.assertEqual(checked.report.privacy.status.value, "fail")

    def test_cli_validation_and_bare_allow_module(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            source = root / "tb.txt"
            source.write_text(make_source(("requests",)).raw_text, encoding="utf-8")
            env = dict(os.environ, PYTHONPATH=str(Path(__file__).resolve().parents[1] / "src;" / ""))
            env["PYTHONPATH"] = str(Path(__file__).resolve().parents[1] / "src")
            env["PYTHONDONTWRITEBYTECODE"] = "1"
            good = subprocess.run([sys.executable, "-m", "traceveil", "prepare", "--source", str(source), "--kind", "python-traceback", "--allow-module", "requests"], env=env, capture_output=True, text=True)
            self.assertEqual(good.returncode, 0, good.stdout + good.stderr)
            for args in (("--allow-module", "bad-name"), ("--allow-module", "a..b"), ("--allow-module", "",), ("--allow-module", "requests", "--status", "502")):
                failed = subprocess.run([sys.executable, "-m", "traceveil", "prepare", "--source", str(source), "--kind", "python-traceback", *args], env=env, capture_output=True, text=True)
                self.assertEqual(failed.returncode, 2, failed.stdout + failed.stderr)
                self.assertEqual(failed.stdout, "")

    def test_zero_import_and_network_side_effects(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            sentinel = root / "executed"
            (root / "requests.py").write_text(f"from pathlib import Path\nPath({str(sentinel)!r}).write_text('yes')\n", encoding="utf-8")
            sys.path.insert(0, str(root))
            try:
                source = make_source(("requests",))
                with mock.patch.object(importlib, "import_module", side_effect=AssertionError("import_module called")), mock.patch.object(builtins, "__import__", wraps=builtins.__import__) as importer, mock.patch.object(socket, "create_connection", side_effect=AssertionError("network called")):
                    result = prepare_candidate([source], query=query("requests"))
                    self.assertEqual(result.exit_code, 0, result.report.to_public_dict())
                    self.assertFalse(any(call.args and call.args[0] == "requests" for call in importer.call_args_list))
                    audit = audit_candidate([source], result.snapshot.payload_bytes, query=query("requests"))
                    self.assertEqual(audit.exit_code, 0)
                self.assertFalse(sentinel.exists())
            finally:
                sys.path.remove(str(root))


if __name__ == "__main__":
    unittest.main()
