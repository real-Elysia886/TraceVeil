"""Tests for V2-01-08: clean-copy cold-start reproduction and onboarding materials."""

from __future__ import annotations

import json
from pathlib import Path
import sys
import tempfile
import unittest

from traceveil.v2.coldstart import (
    _isolated_env,
    _run_step,
    copy_public_tree,
    verify_clean_copy,
)
from traceveil.v2.manifest import scan_public_manifest

PROJECT = Path(__file__).resolve().parents[1]


class V20108ColdStartTests(unittest.TestCase):
    def test_v2_01_08_clean_copy_reproduces_demo_and_compat_without_workspace_pythonpath(self):
        with tempfile.TemporaryDirectory(prefix="tv-v2-01-08-") as tmp:
            copy_dir = Path(tmp) / "clean-copy"
            copied = copy_public_tree(PROJECT, copy_dir)
            self.assertGreater(copied["copied_count"], 20)

            # Excluded private/agent/git/cache directories must NOT exist in clean copy.
            for forbidden_dir in (
                ".concord",
                ".git",
                ".codex",
                ".agents",
                "collaboration",
                "artifacts",
                "research",
                "src/traceveil/__pycache__",
            ):
                self.assertFalse((copy_dir / forbidden_dir).exists(), forbidden_dir)

            # Verify onboarding & trial templates were included in manifest copy.
            for doc in (
                "docs/v2/getting-started.zh-CN.md",
                "docs/v2/feedback-template.zh-CN.md",
                "docs/v2/trial-log-template.zh-CN.md",
            ):
                self.assertTrue((copy_dir / doc).is_file(), doc)

            report = verify_clean_copy(copy_dir)
            self.assertEqual(report["format"], "traceveil-coldstart-v1")
            self.assertTrue(report["passed"], json.dumps(report, indent=2))
            self.assertTrue(report["checks"]["module_origin"]["passed"])
            self.assertTrue(report["checks"]["demo_human"]["passed"])
            self.assertTrue(report["checks"]["demo_json"]["passed"])
            self.assertTrue(report["checks"]["compat_tests"]["passed"])
            self.assertTrue(report["checks"]["demo_tests"]["passed"])
            self.assertTrue(report["checks"]["v2_tasks_tool_tests"]["passed"])
            self.assertTrue(report["environment"]["os"])
            self.assertTrue(report["environment"]["python_version"])
            self.assertTrue(report["unverified_platforms"])
            self.assertEqual(
                report["independent_third_party_trial_status"],
                "pending_confirmation",
            )

    def test_v2_01_08_missing_bundled_sample_makes_coldstart_check_fail(self):
        with tempfile.TemporaryDirectory(prefix="tv-v2-01-08-neg-") as tmp:
            copy_dir = Path(tmp) / "broken-copy"
            copy_public_tree(PROJECT, copy_dir)
            # Intentionally delete a bundled 504 fixture inside the clean copy.
            (copy_dir / "src/traceveil/v2/data/case504/app.jsonl").unlink()
            report = verify_clean_copy(copy_dir)
            self.assertFalse(report["passed"])
            self.assertFalse(report["checks"]["demo_json"]["passed"])
            self.assertNotEqual(report["checks"]["demo_human"]["exit_code"], 0)

    def test_v2_01_08_trial_log_is_blank_and_feedback_template_is_synthetic_only(self):
        trial = (PROJECT / "docs/v2/trial-log-template.zh-CN.md").read_text(encoding="utf-8")
        for code in ("U-01", "U-02", "U-03", "U-04", "U-05"):
            self.assertIn(f"| {code} | | | | | | | |", trial)
        self.assertIn("pending_confirmation", trial)
        self.assertIn("0 / 5", trial)

        feedback = (PROJECT / "docs/v2/feedback-template.zh-CN.md").read_text(encoding="utf-8")
        self.assertIn("合成", feedback)
        self.assertIn("严禁", feedback)

        manifest = scan_public_manifest(PROJECT)
        self.assertTrue(manifest["complete"])
        self.assertIn("docs/v2/getting-started.zh-CN.md", manifest["included"])
        self.assertIn("docs/v2/trial-log-template.zh-CN.md", manifest["included"])
        self.assertIn("docs/v2/feedback-template.zh-CN.md", manifest["included"])

    def test_v2_01_08_isolated_subprocess_preserves_utf8_stderr_on_zero_and_nonzero_exit(self):
        env = _isolated_env(PROJECT)
        self.assertEqual(env.get("PYTHONIOENCODING"), "utf-8")
        self.assertEqual(env.get("PYTHONUTF8"), "1")
        ok_proc = _run_step(
            [sys.executable, "-c", "import sys; sys.stderr.write(chr(0x5408)+chr(0x6210))"],
            cwd=PROJECT,
            env=env,
        )
        self.assertEqual(ok_proc.returncode, 0)
        self.assertEqual(ok_proc.stderr, "合成")

        fail_proc = _run_step(
            [sys.executable, "-c", "import sys; sys.stderr.write(chr(0x5408)+chr(0x6210)); raise SystemExit(1)"],
            cwd=PROJECT,
            env=env,
        )
        self.assertEqual(fail_proc.returncode, 1)
        self.assertEqual(fail_proc.stderr, "合成")


if __name__ == "__main__":
    unittest.main()
