"""End-to-end isolated wheel build and installation tests for V2-04-07."""

import json
from pathlib import Path
import unittest

from tools.wheel_check import run_wheel_check


PROJECT = Path(__file__).resolve().parents[1]
EXPECTED_DATA_FILES = {
    "case504/app.jsonl",
    "case504/app_noid.jsonl",
    "case504/gateway.jsonl",
    "case504/gateway_noid.jsonl",
    "case504/ground_truth.json",
    "demo_share_v1.jsonl",
    "demo_share_v1.md",
    "report_examples/error.json",
    "report_examples/fail.json",
    "report_examples/pass.json",
    "report_examples/review.json",
}


class WheelCheckTests(unittest.TestCase):
    def test_wheel_contains_all_v2_data_and_runs_after_clean_install_outside_source(self):
        result = run_wheel_check(PROJECT)

        self.assertEqual(result.status, "pass")
        wheel_files = set(result.wheel_files)
        self.assertIn("traceveil/cli.py", wheel_files)
        self.assertIn("traceveil/v2/service.py", wheel_files)
        self.assertIn("traceveil/v2/data/demo_share_v1.md", wheel_files)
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
            self.assertNotIn(f"traceveil/v2/{development_module}.py", wheel_files)
        self.assertIn("traceveil-0.1.0.dist-info/METADATA", wheel_files)
        self.assertTrue(any(name.endswith("/share/traceveil/schemas/sysmon.json") for name in wheel_files))
        self.assertTrue(any(name.endswith("/share/traceveil/examples/sysmon.valid.jsonl") for name in wheel_files))
        self.assertTrue(EXPECTED_DATA_FILES.issubset(set(result.package_data_files)))
        self.assertTrue(result.imported_from_isolated_venv)
        self.assertTrue(result.cli_runs_without_gui_imports)
        self.assertTrue(result.source_build_artifacts_unchanged)
        self.assertEqual(
            result.successful_commands,
            ("--version", "demo", "prepare", "audit"),
        )
        self.assertEqual(result.runtime_dependencies, ())
        public_json = json.dumps(result.to_public_dict(), ensure_ascii=True)
        self.assertNotIn(str(PROJECT), public_json)


if __name__ == "__main__":
    unittest.main()
