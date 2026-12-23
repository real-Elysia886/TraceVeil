"""External report examples, model round trips, and CLI compatibility."""

from __future__ import annotations

import copy
from itertools import product
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

from traceveil.v2.contracts import REPORT_FORMAT_V2, ContractError, report_from_dict
from traceveil.v2.report_contract import (
    ReportContractError,
    load_frozen_report_example,
    validate_legacy_audit_report,
    validate_v2_report,
)

PROJECT = Path(__file__).resolve().parents[1]
CASE504 = PROJECT / "src/traceveil/v2/data/case504"
EXAMPLES = PROJECT / "examples"


class V20501ReportContractTests(unittest.TestCase):
    def _run_cli(self, cwd: Path, *args: str) -> subprocess.CompletedProcess[str]:
        env = dict(
            os.environ,
            PYTHONPATH=str(PROJECT / "src"),
            PYTHONDONTWRITEBYTECODE="1",
            PYTHONIOENCODING="utf-8",
        )
        return subprocess.run(
            [sys.executable, "-m", "traceveil", *args],
            cwd=cwd,
            env=env,
            capture_output=True,
            text=True,
            encoding="utf-8",
            timeout=30,
        )

    def test_v2_05_01_four_frozen_examples_pass_validator_and_contain_zero_raw_values(self):
        expected_codes = {"pass": 0, "fail": 1, "error": 2, "review": 3}
        for name, expected_exit in expected_codes.items():
            with self.subTest(example=name):
                doc = load_frozen_report_example(name)
                validated = validate_v2_report(doc)
                self.assertEqual(report_from_dict(validated).to_public_dict(), validated)
                self.assertEqual(validated["exit_code"], expected_exit)
                serialized = json.dumps(validated)
                for forbidden in ("DEMO_ONLY_NOT_A_CREDENTIAL", "demo_user", "/home/", "r-17", "r-28"):
                    self.assertNotIn(forbidden, serialized)

    def test_extensions_and_query_summary_round_trip_without_shared_mutable_state(self):
        counts = {"matched_count": 2, "missing_match_count": 1, "extra_match_count": 0}
        summaries = (
            None,
            {"kind": "default"},
            {"kind": "http_status", "status": 504, **counts},
            {"kind": "missing_module", "allowed_module_count": 1, **counts},
        )
        examples = ("pass", "fail", "error", "review")
        extensions = ({}, {"x_note": "sample", "x_count": 0, "x_flag": False})
        for name, summary, extra in product(examples, summaries, extensions):
            with self.subTest(name=name, summary=summary, extensions=extra):
                doc = load_frozen_report_example(name)
                doc["extensions"] = dict(extra)
                if summary is not None:
                    doc.update(format=REPORT_FORMAT_V2, version=2, query_summary=dict(summary))
                original = copy.deepcopy(doc)
                report = report_from_dict(validate_v2_report(doc))
                doc["extensions"]["x_note"] = "changed"
                if summary is not None:
                    doc["query_summary"].clear()
                    with self.assertRaises(TypeError):
                        report.query_summary["kind"] = "changed"
                self.assertEqual(json.loads(report.to_public_json()), original)
                with self.assertRaises(TypeError):
                    report.extensions["x_note"] = "changed"

    def test_nested_issue_coordinates_and_explicit_nulls_round_trip(self):
        doc = load_frozen_report_example("fail")
        doc["issues"][0].update(
            span={"start": 1, "end": 4, "raw_start": 2, "raw_end": 6},
            rule_id="request.field", category="request_id",
        )
        doc["issues"][1].update(source=None, record=None, line=None, span=None, category=None, rule_id=None)
        self.assertEqual(report_from_dict(validate_v2_report(doc)).to_public_dict(), doc)

    def test_external_reports_retain_the_public_mode_section_and_rule_id_allowlists(self):
        for field, value, expected in (
            ("mode", "demo", "invalid_mode"),
            ("section", "system", "invalid_issue_section"),
            ("rule_id", "PrivateRule", "invalid_issue_metadata"),
        ):
            with self.subTest(field=field):
                doc = load_frozen_report_example("fail")
                target = doc if field == "mode" else doc["issues"][0]
                target[field] = value
                with self.assertRaises(ReportContractError) as caught:
                    validate_v2_report(doc)
                self.assertEqual(caught.exception.code, expected)

    def test_both_entry_points_enforce_coverage_before_accepting_a_pass(self):
        for metric, value in (("source_count", 0), ("parsed_records", 0), ("uncovered_segments", 1)):
            with self.subTest(metric=metric):
                doc = load_frozen_report_example("pass")
                doc["metrics"][metric] = value
                for check, error in ((validate_v2_report, ReportContractError), (report_from_dict, ContractError)):
                    with self.assertRaises(error) as raised:
                        check(doc)
                    self.assertEqual(raised.exception.code, "inconsistent_exit_code")
                doc["exit_code"] = 3
                self.assertEqual(report_from_dict(validate_v2_report(doc)).to_public_dict(), doc)

    def test_malformed_fields_raise_only_fixed_contract_errors(self):
        base = load_frozen_report_example("fail")
        v2 = {**base, "format": REPORT_FORMAT_V2, "version": 2}
        invalid = [
            {**base, "format": []},
            {**base, "extensions": None},
            {**base, "extensions": {"x_detail": {"raw": "private_marker"}}},
            {**base, "extensions": {"x_detail": "/home/private_marker/a"}},
            {**v2, "query_summary": {"kind": "default", "matched_count": 0}},
            {**v2, "query_summary": {"kind": "http_status", "status": 504, "matched_count": 0}},
            {**v2, "query_summary": {"kind": "missing_module", "allowed_module_count": False}},
        ]
        for key, value in (
            ("section", {}), ("severity", []), ("category", "private_marker"),
            ("code", "1.invalid"), ("rule_id", "x" * 65),
            ("span", {"start": 0, "end": 2, "raw_start": 0}),
            ("span", {"start": 0, "end": 2, "raw_start": 1, "raw_end": True}),
        ):
            doc = copy.deepcopy(base)
            doc["issues"][0][key] = value
            invalid.append(doc)
        for index, doc in enumerate(invalid):
            for check, error in ((validate_v2_report, ReportContractError), (report_from_dict, ContractError)):
                with self.subTest(case=index, check=check.__name__):
                    with self.assertRaises(error) as raised:
                        check(doc)
                    self.assertNotIn("private_marker", str(raised.exception))

    def test_v2_05_01_live_cli_scan_prepare_audit_and_legacy_verify_all_match_contract(self):
        with tempfile.TemporaryDirectory() as tmp:
            cwd = Path(tmp)
            out_md = cwd / "cand.md"

            sources = (
                "--source", str(CASE504 / "gateway.jsonl"),
                "--source", str(CASE504 / "app.jsonl"),
                "--kind", "request-jsonl",
            )
            commands = (
                ("prepare", 0, (*sources, "--format", "markdown", "--out", str(out_md))),
                ("audit", 0, (*sources, "--candidate", str(out_md), "--profile", "request")),
                ("scan", 1, (str(CASE504 / "gateway.jsonl"), "--kind", "request-jsonl")),
            )
            for mode, expected_exit, args in commands:
                with self.subTest(mode=mode):
                    completed = self._run_cli(cwd, mode, *args)
                    self.assertEqual(completed.returncode, expected_exit, completed.stderr)
                    doc = validate_v2_report(json.loads(completed.stdout))
                    self.assertEqual(doc["mode"], mode)
                    self.assertEqual(doc["exit_code"], expected_exit)
                    self.assertEqual(report_from_dict(doc).to_public_dict(), doc)

            leg = self._run_cli(
                cwd,
                "verify",
                str(EXAMPLES / "sysmon.before.jsonl"),
                str(EXAMPLES / "sysmon.valid.jsonl"),
                "--schema",
                str(PROJECT / "schemas" / "sysmon.json"),
            )
            self.assertEqual(leg.returncode, 0, leg.stderr)
            leg_doc = validate_legacy_audit_report(json.loads(leg.stdout))
            self.assertEqual(leg_doc["status"], "PASS")

    def test_v2_05_01_mutations_fail_and_extensions_round_trip(self):
        base = load_frozen_report_example("pass")

        with_ext = {**base, "extensions": {"x_runner_id": "local_check", "x_count": 1, "x_flag": True}}
        self.assertEqual(report_from_dict(validate_v2_report(with_ext)).to_public_dict(), with_ext)

        missing = dict(base)
        del missing["metrics"]
        path = copy.deepcopy(base)
        path["sections"]["privacy"]["reason_codes"] = ["/home/demo_user/secret.log"]
        cases = (
            (missing, "missing_required_key", "missing_required_field"),
            (path, "raw_path_forbidden", "invalid_reason_code"),
            ({**base, "extensions": {"x_path": r"C:\Users\demo\secret.jsonl"}},
             "raw_path_forbidden", "raw_path_forbidden"),
            ({**base, "metrics": {**base["metrics"], "parsed_records": True}},
             "invalid_metric_value", "invalid_count"),
            ({**base, "version": 2}, "unsupported_version", "unsupported_version"),
            ({**base, "raw_preview": "leaked"}, "unexpected_top_level_key", "unexpected_field"),
            ({**base, "extensions": {"exit_code": 0}}, "invalid_extension_key", "invalid_extension_key"),
            ({**base, "metrics": {**base["metrics"], "uncovered_segments": 1}},
             "inconsistent_exit_code", "inconsistent_exit_code"),
        )
        for doc, external_code, model_code in cases:
            with self.subTest(code=external_code):
                with self.assertRaises(ReportContractError) as external:
                    validate_v2_report(doc)
                self.assertEqual(external.exception.code, external_code)
                with self.assertRaises(ContractError) as model:
                    report_from_dict(doc)
                self.assertEqual(model.exception.code, model_code)


if __name__ == "__main__":
    unittest.main()
