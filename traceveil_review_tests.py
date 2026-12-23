"""Run the external review regressions through the repository unittest suite."""

from __future__ import annotations

import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent
sys.dont_write_bytecode = True
sys.path[:0] = [str(ROOT / "src"), str(ROOT / "tests")]

from test_v2_04_04_desktop import V20404DesktopAppTests
from test_v2_05_01_report_contract import V20501ReportContractTests


def main() -> int:
    tests = (
        (V20404DesktopAppTests, "test_review_valid_title_edit_revokes_approved_snapshot"),
        (V20501ReportContractTests, "test_v2_05_01_four_frozen_examples_pass_validator_and_contain_zero_raw_values"),
        (V20404DesktopAppTests, "test_review_invalid_title_edit_revokes_snapshot_and_blocks_reverification"),
        (V20404DesktopAppTests, "test_review_latest_same_revision_run_wins_and_completion_is_consumed"),
        (V20404DesktopAppTests, "test_review_clearing_session_resets_field_binding_before_demo_reload"),
        (V20501ReportContractTests, "test_v2_05_01_mutations_fail_and_extensions_round_trip"),
    )
    suite = unittest.TestSuite(test_case(test_name) for test_case, test_name in tests)
    verbosity = 2 if "-v" in sys.argv[1:] else 1
    result = unittest.TextTestRunner(verbosity=verbosity).run(suite)
    return 0 if result.wasSuccessful() else 1


if __name__ == "__main__":
    raise SystemExit(main())
