"""CI suite selection, structured test results, dev gates and matrix reporting."""

from __future__ import annotations

import json
import os
from pathlib import Path
import py_compile
import subprocess
import sys
import tempfile
from textwrap import dedent
import unittest
from unittest.mock import patch

from scripts import ci_local
from tools.bench_quality import dev_bench_failure_reasons
from traceveil.v2.report_contract import load_frozen_report_example

PROJECT = Path(__file__).resolve().parents[1]
WORKFLOW = PROJECT / ".github/workflows/ci.yml"
CI_SCRIPT = PROJECT / "scripts/ci_local.py"


def _smoke_report(mode, exit_code=0):
    report = load_frozen_report_example("pass" if exit_code == 0 else "fail")
    report["mode"] = mode
    return json.dumps(report)


def _passing_bench_report():
    categories = {
        name: {
            "case_count": count, "supported_cases": count, "supported_completed": count,
            "supported_completion_rate": 1.0, "any_residual_rate": 0.0,
            "residual_denominator": count, "cases_with_any_residual": 0,
            "applicable_queries": count, "exact_query_matches": count, "query_exact_match_rate": 1.0,
            "exit_counts": {"0": count, "1": 0, "2": 0, "3": 0},
        }
        for name, count in (("request", 20), ("traceback", 10), ("terminal", 10))
    }
    categories["insufficient_evidence"] = {"case_count": 20, "exit_counts": {"0": 0, "1": 0, "2": 0, "3": 20}}
    return {
        "format": "traceveil-v2-bench-v1",
        "version": 1,
        "suite": "dev",
        "suite_role": "dev_regression",
        "synthetic_only": True,
        "frozen_accessed": False,
        "official_frozen_evidence": False,
        "corpus": {
            "total_cases": 120,
            "split_counts": {"dev": 60, "validation": 20, "frozen": 40},
            "accessed_suite": "dev",
            "accessed_case_count": 60,
            "frozen_accessed": False,
        },
        "groups_abc": {
            name: {"cases_run": 60, "effective_entities": count, "removed_spans": 90, "aliased_spans": 180}
            for name, count in (("A", 120), ("B", 170), ("C", 120))
        },
        "paired_cd": {
            "pairing_verified": True, "total_candidates": 40, "clean_denominator": 20,
            "known_fault_denominator": 20, "clean_passed": 20, "clean_ties_with_c": 20,
            "effective_interceptions": 15, "fault_review_only": 5, "missed_faults": 0,
            "false_blocks": 0, "fault_errors": 0, "clean_errors": 0, "clean_review": 0,
        },
        "group_e": {
            "overall": {
                "case_count": 60, "supported_cases": 40, "supported_completed": 40,
                "supported_completion_rate": 1.0, "residual_denominator": 40,
                "any_residual_rate": 0.0, "cases_with_any_residual": 0,
                "applicable_queries": 40, "exact_query_matches": 40, "query_exact_match_rate": 1.0,
                "exit_counts": {"0": 40, "1": 0, "2": 0, "3": 20},
            },
            "by_category": categories,
        },
    }


class V20408CITests(unittest.TestCase):
    def setUp(self):
        self.counts = {
            "tests_run": 7, "tests_passed": 5, "tests_failed": 0, "tests_errors": 0,
            "tests_skipped": 2, "expected_failures": 0, "unexpected_successes": 0,
        }
        self.bench = _passing_bench_report()
        self.demo_rc = 0

    def runner(self, cmd, *, cwd, env):
        if "unittest" in cmd:
            return 0, json.dumps(self.counts), "Ran 999 tests\nFAILED (failures=99)\n"
        if "demo" in cmd:
            return self.demo_rc, '{"status":"PASS"}', ""
        if "bench" in cmd:
            return 0, json.dumps(self.bench), ""
        if "prepare" in cmd:
            Path(cmd[cmd.index("--out") + 1]).write_text("synthetic candidate", encoding="utf-8")
            return 0, _smoke_report("prepare"), ""
        if "audit" in cmd:
            return 0, _smoke_report("audit"), ""
        return 0, "{}", ""

    def test_cli_smokes_require_pass_reports_and_prepare_artifact(self):
        for name, document, expected in (
            ("smoke_prepare", "{}", "smoke_invalid_report"),
            ("smoke_prepare", _smoke_report("audit"), "smoke_wrong_mode"),
            ("smoke_audit", _smoke_report("audit", 1), "smoke_not_pass"),
            ("smoke_audit", "not json", "smoke_invalid_report"),
        ):
            with self.subTest(name=name, expected=expected):
                self.assertEqual(ci_local._check_output({"step": name}, document), expected)

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "src/traceveil/v2/data/case504").mkdir(parents=True)
            for name in ("gateway.jsonl", "app.jsonl"):
                (root / "src/traceveil/v2/data/case504" / name).write_text("{}\n", encoding="utf-8")

            def missing_candidate(cmd, *, cwd, env):
                if "unittest" in cmd:
                    return 0, json.dumps(self.counts), ""
                if "demo" in cmd:
                    return 0, '{"status":"PASS"}', ""
                if "bench" in cmd:
                    return 0, json.dumps(self.bench), ""
                if "prepare" in cmd:
                    return 0, _smoke_report("prepare"), ""
                raise AssertionError("audit must not run when prepare did not create a candidate")

            _, summary = ci_local.run_ci_local(repo_root=root, runner=missing_candidate)
        prepare = next(step for step in summary["steps"] if step["step"] == "smoke_prepare")
        self.assertFalse(prepare["ok"])
        self.assertEqual(prepare["reason"], "smoke_candidate_missing")

    def test_v2_04_08_workflow_matrix_read_only_and_script_syntax(self):
        text = WORKFLOW.read_text(encoding="utf-8")
        self.assertIn("contents: read", text)
        self.assertIn("ubuntu-latest", text)
        self.assertIn("windows-latest", text)
        self.assertIn('"3.11"', text)
        self.assertIn('"3.13"', text)
        self.assertIn("TRACEVEIL_MATRIX_OS: ${{ matrix.os }}", text)
        self.assertIn("TRACEVEIL_MATRIX_PYTHON: ${{ matrix.python-version }}", text)
        self.assertEqual(text.count("scripts/ci_local.py --full --summary-out ci-summary.json"), 1)
        self.assertNotIn("unittest discover", text)
        self.assertNotIn("secrets.", text)
        self.assertNotIn("--suite release", text)
        self.assertNotIn("contents: write", text)
        with tempfile.TemporaryDirectory() as tmp:
            py_compile.compile(str(CI_SCRIPT), cfile=str(Path(tmp) / "ci_local.pyc"), doraise=True)

    def test_v2_04_08_zero_tests_and_nonzero_substep_stubs_both_fail_propagation(self):
        self.counts.update(tests_run=0, tests_passed=0, tests_skipped=0)
        rc, summary = ci_local.run_ci_local(runner=self.runner)
        self.assertNotEqual(rc, 0)
        self.assertFalse(summary["passed"])
        self.assertEqual(summary["steps"][0]["reason"], "zero_tests_discovered")

        self.counts.update(tests_run=5, tests_passed=5)
        self.demo_rc = 1
        rc, summary = ci_local.run_ci_local(runner=self.runner)
        self.assertNotEqual(rc, 0)
        self.assertFalse(summary["passed"])
        self.assertEqual(summary["steps"][1]["reason"], "nonzero_exit_1")

    def test_bad_counts_skipped_only_and_timeout_are_not_verified(self):
        for change, expected in (
            ({"tests_run": True}, "invalid_test_summary"),
            ({"tests_passed": 8}, "invalid_test_summary"),
            ({"tests_passed": 0, "tests_skipped": 7}, "no_tests_passed"),
            ({"unexpected_successes": 1}, "test_failures_reported"),
        ):
            with self.subTest(change=change), patch.dict(self.counts, change):
                rc, summary = ci_local.run_ci_local(runner=self.runner)
                self.assertEqual(rc, 1)
                self.assertEqual(summary["steps"][0]["reason"], expected)

        def timed_out(cmd, *, cwd, env):
            if "unittest" in cmd:
                raise subprocess.TimeoutExpired(cmd, 1)
            return self.runner(cmd, cwd=cwd, env=env)

        rc, summary = ci_local.run_ci_local(runner=timed_out)
        self.assertEqual(rc, 1)
        self.assertEqual(summary["steps"][0]["reason"], "timeout")
        self.assertTrue(all(step["ok"] for step in summary["steps"][1:]))

    def test_v2_04_08_benchmark_metrics_gate_and_unittest_counts_are_reported(self):
        with patch.dict(os.environ, {"GITHUB_ACTIONS": "false", "RUNNER_OS": "Linux"}):
            rc, summary = ci_local.run_ci_local(runner=self.runner)
        self.assertEqual(rc, 0, summary)
        self.assertIsNone(summary["local_cell"])
        self.assertIn("Python", summary["actual_platform"])
        self.assertEqual(summary["unverified_cells"], [
            "ubuntu-latest:py3.11", "ubuntu-latest:py3.13",
            "windows-latest:py3.11", "windows-latest:py3.13",
        ])
        for key, expected in self.counts.items():
            self.assertEqual(summary["steps"][0][key], expected)

        self.bench["version"] = True
        self.bench["group_e"]["overall"]["supported_completion_rate"] = 0.9
        rc, summary = ci_local.run_ci_local(runner=self.runner)
        bench = next(step for step in summary["steps"] if step["step"] == "v2_dev_bench")
        self.assertEqual(rc, 1)
        self.assertEqual(bench["returncode"], 0)
        self.assertFalse(bench["ok"])
        self.assertEqual(bench["reason"], "benchmark_metrics_failed")
        self.assertIn("unexpected_suite", bench["failure_reasons"])
        self.assertIn("supported_completion_rate_below_target", bench["failure_reasons"])

    def test_each_dev_group_and_denominator_must_pass_independently(self):
        self.assertEqual(dev_bench_failure_reasons(self.bench), ())
        for path, value in (
            ("corpus.accessed_case_count", 59), ("corpus.split_counts.dev", 60.0),
            ("official_frozen_evidence", True), ("corpus.frozen_accessed", True),
            ("groups_abc", {}), ("groups_abc.A.cases_run", 59),
            ("groups_abc.B.removed_spans", False), ("groups_abc.C", None),
            ("paired_cd.pairing_verified", 1), ("paired_cd.clean_denominator", 0),
            ("paired_cd.effective_interceptions", 20), ("paired_cd.fault_review_only", 0),
            ("paired_cd.missed_faults", False), ("paired_cd.false_blocks", 1),
            ("group_e.overall", []), ("group_e.overall.supported_completed", 39),
            ("group_e.overall.exact_query_matches", 39), ("group_e.overall.residual_denominator", 0),
            ("group_e.overall.query_exact_match_rate", True), ("group_e.overall.any_residual_rate", 0.1),
            ("group_e.overall.cases_with_any_residual", 1),
            ("group_e.by_category.request.supported_completed", 19),
            ("group_e.by_category.request.supported_completion_rate", 0.5),
            ("group_e.by_category.traceback.any_residual_rate", 0.5),
            ("group_e.by_category.terminal.query_exact_match_rate", 0.5),
            ("group_e.by_category.traceback.exact_query_matches", 0),
            ("group_e.by_category.terminal.cases_with_any_residual", 1),
            ("group_e.by_category.insufficient_evidence.exit_counts.0", 1),
        ):
            with self.subTest(field=path):
                report = _passing_bench_report()
                target = report
                *parts, key = path.split(".")
                for part in parts:
                    target = target[part]
                target[key] = value
                self.assertTrue(dev_bench_failure_reasons(report))

    def test_full_discovery_counts_successes_subtests_and_fixture_events(self):
        # Discover a tiny separate suite. Running the repository suite here would recurse.
        source = dedent('''
            import unittest

            class Cases(unittest.TestCase):
                def test_success(self):
                    print("Ran 9876 tests with errors=30")

                def test_subtests(self):
                    for index in range(2):
                        with self.subTest(index=index):
                            self.fail("synthetic")
                    with self.subTest(example="error"):
                        raise RuntimeError()
                    with self.subTest(example="skip"):
                        self.skipTest("synthetic")

                @unittest.skip("synthetic")
                def test_skip(self): pass

                @unittest.expectedFailure
                def test_expected_failure(self): self.fail()

                @unittest.expectedFailure
                def test_unexpected_success(self): pass

            class Broken(unittest.TestCase):
                @classmethod
                def setUpClass(cls): raise RuntimeError("fixture error")
                def test_never_started(self): pass

            class Skipped(unittest.TestCase):
                @classmethod
                def setUpClass(cls): raise unittest.SkipTest("fixture skip")
                def test_never_started(self): pass
        ''')

        def run_fixture(cmd, *, cwd, env):
            if "unittest" not in cmd:
                return self.runner(cmd, cwd=cwd, env=env)
            proc = subprocess.run(cmd, cwd=cwd, env=env, capture_output=True, text=True, timeout=30)
            return proc.returncode, proc.stdout, proc.stderr

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "tests").mkdir()
            (root / "tests/test_mixed.py").write_text(source, encoding="utf-8")
            rc, summary = ci_local.run_ci_local(repo_root=root, runner=run_fixture, full=True)
        self.assertEqual(rc, 1)
        self.assertFalse(summary["passed"])
        regression = summary["steps"][0]
        self.assertEqual(regression["step"], "full_regression")
        self.assertEqual(regression["reason"], "test_failures_reported")
        self.assertEqual(regression["tests_run"], 5)
        self.assertEqual(regression["tests_passed"], 1)
        self.assertEqual(regression["tests_failed"], 2)
        self.assertEqual(regression["tests_errors"], 2)
        self.assertEqual(regression["tests_skipped"], 3)
        self.assertEqual(regression["expected_failures"], 1)
        self.assertEqual(regression["unexpected_successes"], 1)

    def test_v2_04_08_matrix_label_requires_a_github_runner(self):
        env = {
            "GITHUB_ACTIONS": "true", "RUNNER_OS": "Windows",
            "TRACEVEIL_MATRIX_OS": "windows-latest", "TRACEVEIL_MATRIX_PYTHON": "3.13",
        }
        with patch.object(ci_local.platform, "system", return_value="Windows"):
            self.assertIsNone(ci_local._matrix_cell({"RUNNER_OS": "Linux"}, "3.13"))
            self.assertIsNone(ci_local._matrix_cell({"GITHUB_ACTIONS": "true", "RUNNER_OS": "Windows"}, "3.13"))
            self.assertEqual(ci_local._matrix_cell(env, "3.13"), "windows-latest:py3.13")
            self.assertIsNone(ci_local._matrix_cell(env, "3.11"))
        with patch.object(ci_local.platform, "system", return_value="Linux"):
            self.assertIsNone(ci_local._matrix_cell(env, "3.13"))

    def test_only_a_successful_full_run_verifies_a_matrix_cell(self):
        cell = "windows-latest:py3.13"
        with patch.object(ci_local, "_matrix_cell", return_value=cell):
            rc, summary = ci_local.run_ci_local(runner=self.runner)
            self.assertEqual(rc, 0)
            self.assertIn(cell, summary["unverified_cells"])
            rc, summary = ci_local.run_ci_local(runner=self.runner, full=True)
            self.assertEqual(rc, 0)
            self.assertEqual(summary["verified_local_cells"], [cell])
            self.assertNotIn(cell, summary["unverified_cells"])
            self.counts.update(tests_failed=1, tests_errors=2, tests_skipped=3, tests_passed=1)
            rc, summary = ci_local.run_ci_local(runner=self.runner, full=True)
            self.assertEqual(rc, 1)
            self.assertFalse(summary["passed"])
            self.assertIn(cell, summary["unverified_cells"])
            self.assertEqual(summary["verified_local_cells"], [])
            for key, expected in self.counts.items():
                self.assertEqual(summary["steps"][0][key], expected)

    def test_v2_04_08_real_local_branch_passes_and_marks_unrun_platforms_and_remote_ci_unverified(self):
        with tempfile.TemporaryDirectory() as tmp, patch.dict(os.environ, {"GITHUB_ACTIONS": "false"}):
            out_json = Path(tmp) / "summary.json"
            proc = subprocess.run(
                [sys.executable, str(CI_SCRIPT), "--summary-out", str(out_json)],
                cwd=PROJECT, capture_output=True, text=True, encoding="utf-8", timeout=120,
            )
            self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
            summary = json.loads(proc.stdout)
            self.assertTrue(summary["passed"])
            self.assertTrue(summary["synthetic_only"])
            self.assertEqual(summary["remote_ci_status"], "unverified_not_triggered")
            self.assertEqual(json.loads(out_json.read_text(encoding="utf-8")), summary)
            self.assertTrue(any("ubuntu-latest" in cell for cell in summary["unverified_cells"]))
            legacy = next(step for step in summary["steps"] if step["step"] == "legacy_regression")
            self.assertGreater(legacy["tests_run"], 0)


if __name__ == "__main__":
    unittest.main()
