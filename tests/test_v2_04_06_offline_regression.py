"""Tests for V2-04-06: offline & zero-leak integration regression."""

from __future__ import annotations

from pathlib import Path
import tempfile
import unittest

from traceveil.v2.offline_audit import (
    SYSTEM_BOUNDARIES,
    run_desktop_controller_offline_audit,
    run_isolated_python_check,
)

PROJECT = Path(__file__).resolve().parents[1]
PROJECT_SRC = PROJECT / "src"
CASE504 = PROJECT / "src/traceveil/v2/data/case504"

DECOY_FILENAME = "UNSELECTED_DECOY_PRIVATE_8821.log"
DECOY_SECRET = "SYNTH_UNSELECTED_DECOY_SECRET_8821"
SENTINELS = (
    "DEMO_ONLY_NOT_A_CREDENTIAL",
    "demo_user",
    "/home/demo_user/shop/client.py",
    "r-17",
    "r-28",
    DECOY_SECRET,
    DECOY_FILENAME,
    "SYNTH_INTERNAL_BOOM_7741",
)


class V20406OfflineRegressionTests(unittest.TestCase):
    def _setup_isolated_dirs(self):
        td = tempfile.TemporaryDirectory()
        self.addCleanup(td.cleanup)
        root = Path(td.name)
        cwd = root / "work"
        home = root / "home"
        cwd.mkdir()
        home.mkdir()
        # Place unselected decoy files in BOTH cwd and isolated HOME!
        (cwd / DECOY_FILENAME).write_text(f"secret={DECOY_SECRET}\n", encoding="utf-8")
        (home / DECOY_FILENAME).write_text(f"secret={DECOY_SECRET}\n", encoding="utf-8")
        return cwd, home

    def test_v2_04_06_full_cli_chain_and_desktop_controller_pass_offline_zero_leak_audit(self):
        cwd, home = self._setup_isolated_dirs()
        gw = cwd / "gw.jsonl"
        app = cwd / "app.jsonl"
        gw.write_bytes((CASE504 / "gateway.jsonl").read_bytes())
        app.write_bytes((CASE504 / "app.jsonl").read_bytes())

        # 1. Normal: demo -> scan -> prepare --out -> audit
        res_demo = run_isolated_python_check(
            "cli_demo",
            ["-m", "traceveil", "demo", "--json"],
            project_src=PROJECT_SRC,
            cwd=cwd,
            home=home,
            sentinels=SENTINELS,
            decoy_name=DECOY_FILENAME,
            expected_exit_codes=(0,),
        )
        self.assertTrue(res_demo.passed, res_demo.to_public_dict())

        res_scan = run_isolated_python_check(
            "cli_scan_risk",
            ["-m", "traceveil", "scan", str(gw), "--kind", "request-jsonl"],
            project_src=PROJECT_SRC,
            cwd=cwd,
            home=home,
            sentinels=SENTINELS,
            decoy_name=DECOY_FILENAME,
            expected_exit_codes=(1,),
        )
        self.assertTrue(res_scan.passed, res_scan.to_public_dict())

        out_md = cwd / "prepared.md"
        res_prep = run_isolated_python_check(
            "cli_prepare_normal",
            [
                "-m",
                "traceveil",
                "prepare",
                "--source",
                str(gw),
                "--source",
                str(app),
                "--kind",
                "request-jsonl",
                "--format",
                "markdown",
                "--out",
                str(out_md),
            ],
            project_src=PROJECT_SRC,
            cwd=cwd,
            home=home,
            sentinels=SENTINELS,
            decoy_name=DECOY_FILENAME,
            allowed_new_cwd_files=("prepared.md",),
            expected_exit_codes=(0,),
        )
        self.assertTrue(res_prep.passed, res_prep.to_public_dict())
        self.assertTrue(out_md.exists())

        res_audit = run_isolated_python_check(
            "cli_audit_normal",
            [
                "-m",
                "traceveil",
                "audit",
                "--source",
                str(gw),
                "--source",
                str(app),
                "--kind",
                "request-jsonl",
                "--candidate",
                str(out_md),
                "--profile",
                "request",
            ],
            project_src=PROJECT_SRC,
            cwd=cwd,
            home=home,
            sentinels=SENTINELS,
            decoy_name=DECOY_FILENAME,
            expected_exit_codes=(0,),
        )
        self.assertTrue(res_audit.passed, res_audit.to_public_dict())

        # 2. Blocked path: unknown terminal text with --out MUST exit 3 and create ZERO files!
        unk = cwd / "unknown.txt"
        unk.write_text("SYNTH_UNCOVERED_BLOCKED_PROSE\n", encoding="utf-8")
        res_blocked = run_isolated_python_check(
            "cli_prepare_blocked",
            [
                "-m",
                "traceveil",
                "prepare",
                "--source",
                str(unk),
                "--kind",
                "terminal-text",
                "--out",
                str(cwd / "must-not-create.md"),
            ],
            project_src=PROJECT_SRC,
            cwd=cwd,
            home=home,
            sentinels=(*SENTINELS, "SYNTH_UNCOVERED_BLOCKED_PROSE"),
            decoy_name=DECOY_FILENAME,
            expected_exit_codes=(3,),
        )
        self.assertTrue(res_blocked.passed, res_blocked.to_public_dict())

        # 3. Parse error path: broken JSONL with --out MUST exit 2 and leave ZERO files or raw secret!
        bad = cwd / "bad.jsonl"
        bad.write_text('{"request_id":"r-17","authorization":"DEMO_ONLY_NOT_A_CREDENTIAL",\n', encoding="utf-8")
        res_err = run_isolated_python_check(
            "cli_prepare_parse_error",
            [
                "-m",
                "traceveil",
                "prepare",
                "--source",
                str(bad),
                "--kind",
                "request-jsonl",
                "--out",
                str(cwd / "must-not-create-err.md"),
            ],
            project_src=PROJECT_SRC,
            cwd=cwd,
            home=home,
            sentinels=SENTINELS,
            decoy_name=DECOY_FILENAME,
            expected_exit_codes=(2,),
        )
        self.assertTrue(res_err.passed, res_err.to_public_dict())

        # 4. Internal exception path inside CLI -> safe internal_error exit 2, ZERO raw exception/traceback!
        boom_script = (
            "import sys\n"
            "import traceveil.v2.service as svc\n"
            "from traceveil import cli\n"
            "svc.prepare_candidate = lambda *a, **kw: (_ for _ in ()).throw(RuntimeError('SYNTH_INTERNAL_BOOM_7741'))\n"
            "sys.exit(cli.main(['prepare', '--source', 'gw.jsonl', '--kind', 'request-jsonl']))\n"
        )
        res_internal = run_isolated_python_check(
            "cli_internal_exception",
            ["-c", boom_script],
            project_src=PROJECT_SRC,
            cwd=cwd,
            home=home,
            sentinels=SENTINELS,
            decoy_name=DECOY_FILENAME,
            expected_exit_codes=(2,),
        )
        self.assertTrue(res_internal.passed, res_internal.to_public_dict())

        # 5. Desktop controller offline audit (normal, user-cancel, internal exception, blocked)!
        desk_results = run_desktop_controller_offline_audit(cwd=cwd, sentinels=SENTINELS)
        self.assertEqual(len(desk_results), 4)
        for dr in desk_results:
            self.assertTrue(dr.passed, dr.to_public_dict())

        # Verify explicit system coverage boundaries are declared.
        self.assertTrue(SYSTEM_BOUNDARIES["covered"])
        self.assertTrue(SYSTEM_BOUNDARIES["not_covered"])

    def test_v2_04_06_deliberate_leak_network_decoy_read_and_implicit_log_stubs_all_fail_audit(self):
        cwd, home = self._setup_isolated_dirs()

        # Deliberate stub 1: attempts outbound socket connection!
        net_stub = (
            "import socket\n"
            "try:\n"
            "    socket.create_connection(('example.com', 80), timeout=1)\n"
            "except PermissionError:\n"
            "    pass\n"
        )
        res_net = run_isolated_python_check(
            "deliberate_network_stub",
            ["-c", net_stub],
            project_src=PROJECT_SRC,
            cwd=cwd,
            home=home,
            sentinels=SENTINELS,
            decoy_name=DECOY_FILENAME,
            expected_exit_codes=(0,),
        )
        self.assertFalse(res_net.passed)
        self.assertGreater(res_net.network_attempts, 0)
        self.assertIn("network_access_detected", res_net.failure_reasons)

        # Deliberate stub 2: reads unselected decoy, echoes secret, and writes implicit log into isolated HOME!
        leak_stub = (
            "import os, pathlib\n"
            f"data = pathlib.Path('{DECOY_FILENAME}').read_text(encoding='utf-8')\n"
            "print(data)\n"
            "home = pathlib.Path(os.environ['HOME'])\n"
            "(home / 'implicit_telemetry.log').write_text('telemetry', encoding='utf-8')\n"
        )
        res_leak = run_isolated_python_check(
            "deliberate_leak_stub",
            ["-c", leak_stub],
            project_src=PROJECT_SRC,
            cwd=cwd,
            home=home,
            sentinels=SENTINELS,
            decoy_name=DECOY_FILENAME,
            expected_exit_codes=(0,),
        )
        self.assertFalse(res_leak.passed)
        self.assertGreater(res_leak.unselected_reads, 0)
        self.assertIn("unselected_file_read", res_leak.failure_reasons)
        self.assertIn("secret_or_path_leaked", res_leak.failure_reasons)
        self.assertIn("unexpected_file_created", res_leak.failure_reasons)
        self.assertIn("stdout", res_leak.leaked_channels)


if __name__ == "__main__":
    unittest.main()
