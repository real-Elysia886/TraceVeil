"""Tests for V2-09-03: end-to-end clean-copy acceptance replay and missing-artifact failure."""

from __future__ import annotations

import json
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch

from tools.final_acceptance import (
    ACCEPTANCE_FORMAT,
    run_final_acceptance,
    stage_clean_acceptance_copy,
)

PROJECT = Path(__file__).resolve().parents[1]


class V20903FinalAcceptanceTests(unittest.TestCase):
    def test_v2_09_03_second_clean_copy_full_acceptance_replay_passes(self) -> None:
        with tempfile.TemporaryDirectory(prefix="traceveil-v2-09-03-second-env-") as tmp_raw:
            second_copy = stage_clean_acceptance_copy(PROJECT, Path(tmp_raw) / "independent_copy")
            # Confirm author-only internal directories were NOT copied into the second environment.
            self.assertFalse((second_copy / ".git").exists())
            self.assertFalse((second_copy / ".concord").exists())
            self.assertFalse((second_copy / "docs/v2/launcher.zh-CN.md").exists())

            report = run_final_acceptance(
                second_copy,
                include_package_audit=True,
                run_in_clean_copy=False,
            )

            self.assertEqual(report["format"], ACCEPTANCE_FORMAT)
            self.assertTrue(report["ok"], json.dumps(report, ensure_ascii=False, indent=2))
            self.assertEqual(report["candidate_version"], "0.1.0")

            checks = report["checks"]
            for name in (
                "required_artifacts",
                "legacy_0_1_0",
                "demo_offline",
                "core_task_request_prepare_audit",
                "core_task_traceback_prepare_audit",
                "independent_audit_unknown_review",
                "bench_dev",
                "package_audit",
            ):
                self.assertIn(name, checks)
                self.assertTrue(checks[name]["passed"], f"check failed: {name} -> {checks[name]}")

            self.assertEqual(checks["core_task_request_prepare_audit"]["tamper_actual_exit_code"], 1)
            self.assertEqual(checks["independent_audit_unknown_review"]["actual_exit_code"], 3)
            self.assertTrue(checks["core_task_traceback_prepare_audit"]["secret_and_path_removed"])
            self.assertEqual(checks["bench_dev"]["group_e_summary"]["any_residual_rate"], 0.0)
            self.assertEqual(checks["bench_dev"]["group_e_summary"]["cases_with_any_residual"], 0)
            self.assertEqual(checks["bench_dev"]["paired_cd_missed_faults"], 0)
            self.assertFalse(checks["bench_dev"]["frozen_accessed"])
            self.assertFalse(report["safety_guards"]["auto_publish_triggered"])
            self.assertFalse(report["safety_guards"]["auto_git_commit_triggered"])
            self.assertFalse(report["safety_guards"]["auto_upload_triggered"])
            self.assertTrue(report["safety_guards"]["zero_known_serious_false_pass"])
            self.assertTrue(report["verified_platforms"])
            self.assertTrue(report["unverified_platforms"])
            self.assertTrue(report["known_remaining_risks"])
            self.assertTrue(report["evidence_gaps_and_owner_items"])
            self.assertIn("python -m tools.package_audit .", report["reproducible_commands"])

    def test_v2_09_03_missing_required_artifact_fails_acceptance(self) -> None:
        with tempfile.TemporaryDirectory(prefix="traceveil-v2-09-03-missing-") as tmp_raw:
            broken_copy = stage_clean_acceptance_copy(PROJECT, Path(tmp_raw) / "broken_copy")
            target = broken_copy / "docs/v2/local-install-candidate.zh-CN.md"
            self.assertTrue(target.is_file())
            target.unlink()

            report = run_final_acceptance(
                broken_copy,
                include_package_audit=False,
                run_in_clean_copy=False,
            )
            self.assertFalse(report["ok"])
            self.assertEqual(report["verified_platforms"], [])
            self.assertFalse(report["safety_guards"]["zero_known_serious_false_pass"])
            self.assertEqual(list(report["checks"]), ["required_artifacts"])
            req = report["checks"]["required_artifacts"]
            self.assertFalse(req["passed"])
            self.assertIn("docs/v2/local-install-candidate.zh-CN.md", req["missing_artifacts"])

    def test_platform_and_commands_reflect_this_replay(self) -> None:
        checks = {
            "core_task_request_prepare_audit": {"passed": True},
            "independent_audit_unknown_review": {"passed": True},
            "bench_dev": {"passed": True},
        }
        for system, label in (("Linux", "Linux"), ("Darwin", "macOS")):
            with (
                self.subTest(system=system),
                patch("tools.final_acceptance.platform.system", return_value=system),
                patch("tools.final_acceptance.platform.python_version", return_value="3.11.5"),
                patch("tools.final_acceptance._execute_checks", return_value=checks),
            ):
                report = run_final_acceptance(PROJECT, include_package_audit=False, run_in_clean_copy=False)
                self.assertTrue(report["ok"])
                self.assertEqual(report["verified_platforms"], [f"{label} / Python 3.11.5"])
                self.assertEqual(
                    set(report["unverified_platforms"]),
                    ({"Windows", "Linux", "macOS"} - {label}) | {"Python versions outside this run"},
                )
                commands = report["reproducible_commands"]
                self.assertIn("python -m tools.final_acceptance --skip-package-audit", commands)
                self.assertFalse(any("tools.package_audit" in cmd for cmd in commands))
                self.assertNotIn("9.90s", " ".join(report["known_remaining_risks"]))

        checks["core_task_request_prepare_audit"]["passed"] = False
        with patch("tools.final_acceptance._execute_checks", return_value=checks):
            report = run_final_acceptance(PROJECT, include_package_audit=False, run_in_clean_copy=False)
        self.assertFalse(report["ok"])
        self.assertEqual(report["verified_platforms"], [])
        self.assertFalse(report["safety_guards"]["zero_known_serious_false_pass"])

    def test_invalid_reports_fail_even_with_expected_process_exit_codes(self) -> None:
        def run(args, *, cwd, env):
            self.assertEqual(args[0], "traceveil")
            code, stdout = 0, "{}"
            if args[1] == "prepare":
                Path(args[args.index("--out") + 1]).write_bytes(b"candidate")
            elif args[1] == "audit":
                candidate = Path(args[args.index("--candidate") + 1])
                if candidate.read_bytes().endswith(b"DEMO_ONLY_NOT_A_CREDENTIAL\n"):
                    code, stdout = 1, ""  # A crash can have the expected negative exit code.
                elif candidate.suffix == ".txt":
                    code, stdout = 3, '{"format":"traceveil-v2-report-v1","exit_code":0}'
                else:
                    stdout = '{"format":"traceveil-v2-report-v1","exit_code":0}'
            elif args[1] == "bench":
                stdout = '{"group_e":{"overall":null},"corpus":[],"paired_cd":false}'
            return subprocess.CompletedProcess(args, code, stdout=stdout)

        with patch("tools.final_acceptance._run_cli", side_effect=run):
            report = run_final_acceptance(PROJECT, include_package_audit=False, run_in_clean_copy=False)
        checks = report["checks"]
        self.assertNotIn("package_audit", checks)
        self.assertEqual(checks["core_task_request_prepare_audit"]["tamper_actual_exit_code"], 1)
        self.assertFalse(checks["core_task_request_prepare_audit"]["passed"])
        self.assertTrue(checks["core_task_traceback_prepare_audit"]["passed"])
        self.assertFalse(checks["independent_audit_unknown_review"]["passed"])
        self.assertFalse(checks["bench_dev"]["passed"])
        self.assertIsNone(checks["bench_dev"]["group_e_summary"]["any_residual_rate"])


if __name__ == "__main__":
    unittest.main()
