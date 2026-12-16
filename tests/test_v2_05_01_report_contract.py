"""Tests for V2-05-01: frozen V2 external report examples and standalone contract validator."""

from __future__ import annotations

import copy
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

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
                self.assertEqual(validated["exit_code"], expected_exit)
                serialized = json.dumps(validated)
                for forbidden in ("DEMO_ONLY_NOT_A_CREDENTIAL", "demo_user", "/home/", "r-17", "r-28"):
                    self.assertNotIn(forbidden, serialized)

    def test_v2_05_01_live_cli_scan_prepare_audit_and_legacy_verify_all_match_contract(self):
        with tempfile.TemporaryDirectory() as tmp:
            cwd = Path(tmp)
            out_md = cwd / "cand.md"

            # Live cli prepare -> exit 0, passes standalone V2 validator!
            prep = self._run_cli(
                cwd,
                "prepare",
                "--source",
                str(CASE504 / "gateway.jsonl"),
                "--source",
                str(CASE504 / "app.jsonl"),
                "--kind",
                "request-jsonl",
                "--format",
                "markdown",
                "--out",
                str(out_md),
            )
            self.assertEqual(prep.returncode, 0, prep.stderr)
            prep_doc = validate_v2_report(json.loads(prep.stdout))
            self.assertEqual(prep_doc["mode"], "prepare")
            self.assertEqual(prep_doc["exit_code"], 0)

            # Live cli audit -> exit 0, passes standalone V2 validator!
            aud = self._run_cli(
                cwd,
                "audit",
                "--source",
                str(CASE504 / "gateway.jsonl"),
                "--source",
                str(CASE504 / "app.jsonl"),
                "--kind",
                "request-jsonl",
                "--candidate",
                str(out_md),
                "--profile",
                "request",
            )
            self.assertEqual(aud.returncode, 0, aud.stderr)
            aud_doc = validate_v2_report(json.loads(aud.stdout))
            self.assertEqual(aud_doc["mode"], "audit")
            self.assertEqual(aud_doc["exit_code"], 0)

            # Live cli scan -> exit 1 (secret detected), passes standalone V2 validator!
            sc = self._run_cli(cwd, "scan", str(CASE504 / "gateway.jsonl"), "--kind", "request-jsonl")
            self.assertEqual(sc.returncode, 1, sc.stderr)
            sc_doc = validate_v2_report(json.loads(sc.stdout))
            self.assertEqual(sc_doc["mode"], "scan")
            self.assertEqual(sc_doc["exit_code"], 1)

            # Legacy 0.1.0 verify report still validates against traceveil-audit-v1!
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

    def test_v2_05_01_mutations_missing_key_raw_path_bad_type_unknown_version_and_extensions_fail(self):
        base = load_frozen_report_example("pass")

        # Valid x_-prefixed extension passes without altering core semantics.
        with_ext = copy.deepcopy(base)
        with_ext["extensions"] = {"x_runner_id": "local_check", "x_count": 1, "x_flag": True}
        validate_v2_report(with_ext)

        # 1. Missing required key -> rejected!
        m_missing = copy.deepcopy(base)
        del m_missing["metrics"]
        with self.assertRaises(ReportContractError) as ctx:
            validate_v2_report(m_missing)
        self.assertEqual(ctx.exception.code, "missing_required_key")

        # 2. Raw path injected into reason_code or extension -> rejected!
        m_path = copy.deepcopy(base)
        m_path["sections"]["privacy"]["reason_codes"] = ["/home/demo_user/secret.log"]
        with self.assertRaises(ReportContractError) as ctx:
            validate_v2_report(m_path)
        self.assertEqual(ctx.exception.code, "raw_path_forbidden")

        m_win_path = copy.deepcopy(base)
        m_win_path["extensions"] = {"x_path": "C:\\Users\\demo\\secret.jsonl"}
        with self.assertRaises(ReportContractError) as ctx:
            validate_v2_report(m_win_path)
        self.assertEqual(ctx.exception.code, "raw_path_forbidden")

        # 3. Wrong type (bool masquerading as int) -> rejected!
        m_type = copy.deepcopy(base)
        m_type["metrics"]["parsed_records"] = True
        with self.assertRaises(ReportContractError) as ctx:
            validate_v2_report(m_type)
        self.assertEqual(ctx.exception.code, "invalid_metric_value")

        # 4. Upgraded unknown version -> rejected!
        m_ver = copy.deepcopy(base)
        m_ver["version"] = 2
        with self.assertRaises(ReportContractError) as ctx:
            validate_v2_report(m_ver)
        self.assertEqual(ctx.exception.code, "unsupported_version")

        # 5. Unexpected top-level field (trying to leak raw value) -> rejected!
        m_extra = copy.deepcopy(base)
        m_extra["raw_preview"] = "leaked"
        with self.assertRaises(ReportContractError) as ctx:
            validate_v2_report(m_extra)
        self.assertEqual(ctx.exception.code, "unexpected_top_level_key")

        # 6. Non-x_ extension key -> rejected!
        m_bad_ext = copy.deepcopy(base)
        m_bad_ext["extensions"] = {"exit_code": 0}
        with self.assertRaises(ReportContractError) as ctx:
            validate_v2_report(m_bad_ext)
        self.assertEqual(ctx.exception.code, "invalid_extension_key")

        # 7. Contradictory exit_code (uncovered_segments > 0 claiming exit 0) -> rejected!
        m_contra = copy.deepcopy(base)
        m_contra["metrics"]["uncovered_segments"] = 1
        with self.assertRaises(ReportContractError) as ctx:
            validate_v2_report(m_contra)
        self.assertEqual(ctx.exception.code, "inconsistent_exit_code")


if __name__ == "__main__":
    unittest.main()
