"""Tests for V2-04-08: dual-platform CI matrix config and local-equivalent runner."""

from __future__ import annotations

import importlib.util
from pathlib import Path
import py_compile
import tempfile
import unittest

PROJECT = Path(__file__).resolve().parents[1]
WORKFLOW = PROJECT / ".github/workflows/ci.yml"
CI_SCRIPT = PROJECT / "scripts/ci_local.py"


def _load_ci_local():
    spec = importlib.util.spec_from_file_location("ci_local_mod", CI_SCRIPT)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class V20408CITests(unittest.TestCase):
    def test_v2_04_08_workflow_matrix_read_only_and_script_syntax(self):
        text = WORKFLOW.read_text(encoding="utf-8")
        # Read-only permissions, exact Windows/Linux x Python 3.11/3.13 matrix, zero secrets/frozen/publish keys.
        self.assertIn("contents: read", text)
        self.assertIn("ubuntu-latest", text)
        self.assertIn("windows-latest", text)
        self.assertIn('"3.11"', text)
        self.assertIn('"3.13"', text)
        self.assertIn("scripts/ci_local.py", text)
        self.assertNotIn("secrets.", text)
        self.assertNotIn("--suite release", text)
        self.assertNotIn("contents: write", text)

        # Verify ci_local.py compiles cleanly without writing into source tree.
        with tempfile.TemporaryDirectory() as tmp:
            py_compile.compile(str(CI_SCRIPT), cfile=str(Path(tmp) / "ci_local.pyc"), doraise=True)

    def test_v2_04_08_zero_tests_and_nonzero_substep_stubs_both_fail_propagation(self):
        mod = _load_ci_local()

        # 1. Zero-test discovery stub -> MUST fail with reason="zero_tests_discovered"!
        def zero_test_stub(cmd, *, cwd, env):
            if "unittest" in cmd:
                return 0, "", "Ran 0 tests in 0.000s\n\nOK\n"
            if "demo" in cmd:
                return 0, '{"status":"PASS"}\n', ""
            return 0, "{}\n", ""

        rc_zero, sum_zero = mod.run_ci_local(repo_root=PROJECT, runner=zero_test_stub)
        self.assertNotEqual(rc_zero, 0)
        self.assertFalse(sum_zero["passed"])
        self.assertEqual(sum_zero["steps"][0]["reason"], "zero_tests_discovered")

        # 2. Non-zero failing substep stub -> MUST propagate non-zero exit!
        def failing_stub(cmd, *, cwd, env):
            if "unittest" in cmd:
                return 0, "", "Ran 5 tests in 0.01s\n\nOK\n"
            if "demo" in cmd:
                return 1, "", "simulated_demo_fail"
            return 0, "{}\n", ""

        rc_fail, sum_fail = mod.run_ci_local(repo_root=PROJECT, runner=failing_stub)
        self.assertNotEqual(rc_fail, 0)
        self.assertFalse(sum_fail["passed"])
        self.assertEqual(sum_fail["steps"][1]["reason"], "nonzero_exit_1")

    def test_v2_04_08_real_local_branch_passes_and_marks_unrun_platforms_and_remote_ci_unverified(self):
        mod = _load_ci_local()
        with tempfile.TemporaryDirectory() as tmp:
            out_json = Path(tmp) / "summary.json"
            rc, summary = mod.run_ci_local(repo_root=PROJECT, summary_out=out_json)
            self.assertEqual(rc, 0, summary)
            self.assertTrue(summary["passed"])
            self.assertTrue(summary["synthetic_only"])
            self.assertEqual(summary["remote_ci_status"], "unverified_not_triggered")
            self.assertTrue(out_json.exists())
            # Unrun matrix cells (Linux / Python 3.11) remain explicitly marked unverified!
            self.assertTrue(any("ubuntu-latest" in c for c in summary["unverified_cells"]))
            legacy_step = next(s for s in summary["steps"] if s["step"] == "legacy_regression")
            self.assertGreater(legacy_step["tests_run"], 0)


if __name__ == "__main__":
    unittest.main()
