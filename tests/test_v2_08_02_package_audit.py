"""Install-candidate inventory, reproducibility, and smoke tests for V2-08-02."""

import json
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch
import zipfile

from test_v2_04_08_ci import _passing_bench_report
from tools import package_audit
from tools.package_audit import (
    PackageAuditError,
    audit_wheel_archive,
    run_package_audit,
)


PROJECT = Path(__file__).resolve().parents[1]
FORBIDDEN_CONTENT = b"PRIVATE_USER_PATH_SHOULD_NEVER_ENTER_PACKAGE"


class PackageAuditTests(unittest.TestCase):
    def test_artificial_archive_with_disabled_member_fails_closed_without_path_echo(self):
        with tempfile.TemporaryDirectory() as temporary:
            archive = Path(temporary) / "tampered-candidate.whl"
            with zipfile.ZipFile(archive, "w") as wheel:
                wheel.writestr("traceveil/__init__.py", b"__version__ = '0.1.0'\n")
                wheel.writestr(".concord/private-session.txt", FORBIDDEN_CONTENT)

            with self.assertRaises(PackageAuditError) as raised:
                audit_wheel_archive(archive, source_root=PROJECT)

            self.assertEqual(raised.exception.code, "forbidden_archive_member")
            self.assertNotIn(str(archive), str(raised.exception))
            self.assertNotIn(FORBIDDEN_CONTENT.decode(), str(raised.exception))
            self.assertIsNone(raised.exception.__context__)

    def test_installed_bench_rejects_bad_metrics_despite_zero_exit(self):
        report = _passing_bench_report()
        console = Path("traceveil")
        command = [str(console), "bench", "--suite", "dev"]
        with tempfile.TemporaryDirectory() as temporary, patch.object(package_audit, "_run") as run:
            runtime = Path(temporary)
            result = subprocess.CompletedProcess(command, 0, json.dumps(report).encode(), b"")
            run.return_value = result
            package_audit._check_installed_bench(console, runtime, {}, PROJECT)
            run.assert_called_once_with(command, cwd=runtime, environment={})

            report["group_e"]["overall"]["any_residual_rate"] = 0.025
            result.stdout = json.dumps(report).encode()
            with self.assertRaises(PackageAuditError) as raised:
                package_audit._check_installed_bench(console, runtime, {}, PROJECT)
            self.assertEqual(raised.exception.code, "candidate_dev_bench_failed")

    def test_clean_build_rebuild_install_inventory_hash_and_smoke_evidence(self):
        result = run_package_audit(PROJECT)

        self.assertEqual(result.status, "pass")
        self.assertEqual(result.package_name, "traceveil")
        self.assertEqual(result.version, "0.1.0")
        self.assertRegex(result.candidate_sha256, r"^[0-9a-f]{64}$")
        self.assertRegex(result.source_manifest_sha256, r"^[0-9a-f]{64}$")
        self.assertEqual(result.rebuild_logical_differences, ())
        self.assertTrue(result.installed_from_isolated_environment)
        self.assertTrue(result.source_tree_build_artifacts_unchanged)
        self.assertEqual(result.runtime_dependencies, ())
        self.assertIn("traceveil/v2/data/case504/ground_truth.json", result.wheel_members)
        for development_module in (
            "bench_secrets",
            "manifest",
            "coldstart",
            "desktop_build",
            "package_audit",
            "wheel_check",
            "offline_audit",
            "final_acceptance",
            "adoption_kit",
            "contest_checklist",
            "contribution_ledger",
            "defense_rehearsal",
            "preflight_check",
            "repro_catalog",
        ):
            self.assertNotIn(f"traceveil/v2/{development_module}.py", result.wheel_members)
        self.assertTrue(result.existing_output_preserved)
        self.assertEqual(
            result.successful_smoke_steps,
            (
                "--version",
                "demo",
                "prepare",
                "audit",
                "unknown-candidate-review",
                "missing-source-error",
                "existing-output-preserved",
            ),
        )
        self.assertCountEqual(
            result.additional_successful_smoke_steps,
            ("console-script", "bench-dev", "scan", "headless-tkinter-blocked",
             "brief", "brief-audit", "brief-tamper-rejected", "reply", "reply-conflict-rejected",
             "reply-prose-reviewed", "explain", "replay", "replay-mismatch-rejected"),
        )
        public = result.to_public_dict()
        self.assertEqual(public["additional_successful_smoke_steps"], list(result.additional_successful_smoke_steps))
        self.assertNotIn(str(PROJECT), repr(public))
        self.assertNotIn(FORBIDDEN_CONTENT.decode(), repr(public))


if __name__ == "__main__":
    unittest.main()
