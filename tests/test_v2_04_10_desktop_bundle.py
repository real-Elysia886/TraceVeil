"""Tests for V2-04-10: reproducible Windows desktop packaging and real-window smoke."""

from __future__ import annotations

import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

from traceveil.v2.desktop_bundle import (
    EVIDENCE_HEADLESS_DOUBLE,
    EVIDENCE_REAL_WINDOWS_TK,
    build_windows_desktop_artifact,
    check_build_script_config,
    run_headless_double_smoke,
    run_real_window_smoke,
)

PROJECT = Path(__file__).resolve().parents[1]


class V20410DesktopBundleTests(unittest.TestCase):
    def test_v2_04_10_build_script_check_and_headless_double_not_real_evidence(self) -> None:
        cfg = check_build_script_config(PROJECT)
        self.assertTrue(cfg["ok"])
        self.assertTrue(cfg["build_script_exists"])
        self.assertTrue(cfg["pyproject_runtime_deps_empty"])

        double_res = run_headless_double_smoke()
        self.assertTrue(double_res["ok"])
        self.assertEqual(double_res["evidence_level"], EVIDENCE_HEADLESS_DOUBLE)
        self.assertFalse(double_res["counts_as_real_machine_evidence"])
        self.assertEqual(double_res["clipboard_reads"], 0)

    def test_v2_04_10_build_script_cli_check_mode_and_rejects_in_repo_out_dir(self) -> None:
        env = os.environ.copy()
        env["PYTHONDONTWRITEBYTECODE"] = "1"
        proc = subprocess.run(
            [sys.executable, str(PROJECT / "scripts/build_windows_desktop.py"), "--check"],
            cwd=PROJECT,
            env=env,
            capture_output=True,
            text=True,
            timeout=30,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        payload = json.loads(proc.stdout)
        self.assertTrue(payload["ok"])
        self.assertTrue(payload["build_script_check"]["ok"])
        self.assertFalse(payload["headless_double_regression"]["counts_as_real_machine_evidence"])

        bad = subprocess.run(
            [
                sys.executable,
                str(PROJECT / "scripts/build_windows_desktop.py"),
                "--build",
                "--out-dir",
                str(PROJECT / "dist"),
            ],
            cwd=PROJECT,
            env=env,
            capture_output=True,
            text=True,
            timeout=30,
        )
        self.assertEqual(bad.returncode, 2)
        self.assertFalse((PROJECT / "dist").exists())

    @unittest.skipUnless(sys.platform == "win32", "Real Windows desktop smoke requires Windows.")
    def test_v2_04_10_real_windows_artifact_launches_from_empty_dir_with_real_tk_window(self) -> None:
        cfg = check_build_script_config(PROJECT)
        if not cfg["can_build_real_windows_artifact"]:
            self.skipTest("Tkinter or clean build environment unavailable on this host.")

        had_build = (PROJECT / "build").exists()
        had_dist = (PROJECT / "dist").exists()
        had_specs = list(PROJECT.glob("*.spec"))

        with tempfile.TemporaryDirectory(prefix="traceveil-v2-04-10-out-") as out_raw:
            out_dir = Path(out_raw)
            build_res = build_windows_desktop_artifact(PROJECT, out_dir, mode="auto")
            self.assertTrue(build_res.executable_path.is_file())
            self.assertGreater(build_res.file_count, 0)
            self.assertEqual(len(build_res.executable_sha256), 64)
            if cfg["pyinstaller_available"]:
                self.assertEqual(build_res.artifact_kind, "pyinstaller_onedir_exe")
                self.assertEqual(build_res.executable_path.suffix.lower(), ".exe")

            with tempfile.TemporaryDirectory(prefix="traceveil-v2-04-10-empty-") as empty_raw:
                smoke = run_real_window_smoke(
                    build_res.executable_path,
                    work_dir=Path(empty_raw),
                    forbidden_dev_paths=(str(PROJECT), str(Path.home())),
                )

            self.assertTrue(smoke["ok"], json.dumps(smoke, ensure_ascii=False))
            self.assertEqual(smoke["exit_code"], 0)
            self.assertEqual(smoke["work_dir_entries_after"], [])
            rep = smoke["smoke_report"]
            self.assertEqual(rep["evidence_level"], EVIDENCE_REAL_WINDOWS_TK)
            self.assertTrue(rep["counts_as_real_machine_evidence"])
            self.assertTrue(rep["tk_window_created"])
            self.assertTrue(rep["initial_copy_disabled"])
            self.assertTrue(rep["demo_loaded_offline"])
            self.assertTrue(rep["preview_populated"])
            self.assertTrue(rep["revision_invalidation_verified"])
            self.assertTrue(rep["clear_verified"])
            self.assertEqual(rep["clipboard_reads"], 0)
            self.assertEqual(rep["leaked_dev_paths"], [])
            if build_res.artifact_kind == "pyinstaller_onedir_exe":
                self.assertTrue(rep["frozen_executable"])

        self.assertEqual((PROJECT / "build").exists(), had_build)
        self.assertEqual((PROJECT / "dist").exists(), had_dist)
        self.assertEqual(list(PROJECT.glob("*.spec")), had_specs)


if __name__ == "__main__":
    unittest.main()
