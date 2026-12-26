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
    DESKTOP_ARTIFACT_NAME,
    EVIDENCE_HEADLESS_DOUBLE,
    EVIDENCE_REAL_WINDOWS_TK,
    run_desktop_entrypoint,
    run_headless_double_smoke,
)
from tools.desktop_build import (
    build_windows_desktop_artifact,
    check_build_script_config,
    run_real_window_smoke,
)

PROJECT = Path(__file__).resolve().parents[1]


def _run_build_script(*args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, str(PROJECT / "scripts/build_windows_desktop.py"), *args],
        cwd=PROJECT,
        env=dict(os.environ, PYTHONDONTWRITEBYTECODE="1"),
        capture_output=True,
        text=True,
        timeout=30,
    )


class V20410DesktopBundleTests(unittest.TestCase):
    def test_existing_smoke_report_is_left_untouched(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            saved = Path(temporary) / 'report.json'
            saved.write_bytes(b'previous evidence')
            self.assertEqual(run_desktop_entrypoint(['--withdraw', '--smoke-verify', str(saved)]), 2)
            self.assertEqual(saved.read_bytes(), b'previous evidence')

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
        proc = _run_build_script("--check")
        self.assertEqual(proc.returncode, 0, proc.stderr)
        payload = json.loads(proc.stdout)
        self.assertTrue(payload["ok"])
        self.assertTrue(payload["build_script_check"]["ok"])
        self.assertFalse(payload["headless_double_regression"]["counts_as_real_machine_evidence"])

        dist = PROJECT / "dist"
        had_dist = dist.exists()
        bad = _run_build_script("--build", "--out-dir", str(dist))
        self.assertEqual(bad.returncode, 2, bad.stderr)
        self.assertEqual(json.loads(bad.stdout), {"ok": False, "error": "out_dir_must_be_outside_repo_root"})
        self.assertEqual(dist.exists(), had_dist)

    def test_build_requires_an_explicit_output_directory(self) -> None:
        proc = _run_build_script("--build")
        self.assertEqual(proc.returncode, 2, proc.stderr)
        self.assertEqual(json.loads(proc.stdout), {"ok": False, "error": "build_requires_out_dir"})

    def test_nonempty_output_preserves_existing_desktop_artifacts(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            out = Path(temporary)
            old_files = {
                out / f"{DESKTOP_ARTIFACT_NAME}.cmd": b"old launcher",
                out / "venv_desktop/Scripts/python.exe": b"old interpreter",
                out / "dist" / DESKTOP_ARTIFACT_NAME / f"{DESKTOP_ARTIFACT_NAME}.exe": b"old desktop",
            }
            for path, content in old_files.items():
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_bytes(content)

            for mode in ("venv_launcher", "pyinstaller"):
                with self.subTest(mode=mode):
                    with self.assertRaisesRegex(ValueError, "^desktop_output_not_empty$"):
                        build_windows_desktop_artifact(PROJECT, out, mode=mode)
                    proc = _run_build_script("--build", "--mode", mode, "--out-dir", str(out))
                    self.assertEqual(proc.returncode, 2, proc.stderr)
                    self.assertEqual(json.loads(proc.stdout), {"ok": False, "error": "desktop_output_not_empty"})
                    self.assertEqual({p: p.read_bytes() for p in out.rglob("*") if p.is_file()}, old_files)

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
            self.assertTrue(rep["brief_roundtrip_verified"])
            self.assertTrue(rep["brief_tamper_rejected"])
            self.assertTrue(rep["reply_verified"])
            self.assertTrue(rep["wrong_reply_located"])
            self.assertTrue(rep["wrong_cell_located"])
            self.assertTrue(rep["reply_edit_recovered"])
            self.assertTrue(rep["reply_format_recovered"])
            self.assertTrue(rep["duplicate_with_gap_rejected"])
            self.assertTrue(rep["encoded_imports_verified"])
            self.assertTrue(rep["evidence_recovery_verified"])
            self.assertTrue(rep["placeholder_recovery_verified"])
            self.assertTrue(rep["old_file_recheck_verified"])
            self.assertTrue(rep["dotted_import_verified"])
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
