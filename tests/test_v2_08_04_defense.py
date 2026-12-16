"""Tests for V2-08-04: 3-minute offline defense rehearsal and honest unverified bounds."""

from __future__ import annotations

from pathlib import Path
import unittest

from traceveil.v2.defense_rehearsal import run_offline_defense_rehearsal

PROJECT = Path(__file__).resolve().parents[1]


class V20804DefenseRehearsalTests(unittest.TestCase):
    def test_v2_08_04_offline_rehearsal_passes_within_3min_without_external_cases(self):
        script_doc = (PROJECT / "docs/v2/defense-3min-script.zh-CN.md").read_text(encoding="utf-8")
        self.assertIn("0.1.0", script_doc)
        self.assertIn("暂未核验项", script_doc)
        self.assertIn("失败恢复", script_doc)

        res = run_offline_defense_rehearsal(PROJECT, external_cases=())
        self.assertTrue(res["offline_verified"])
        self.assertTrue(res["passed"], res)
        self.assertTrue(res["within_budget"])
        self.assertLess(res["total_elapsed_seconds"], 180.0)
        self.assertEqual(res["external_adoption_status"], "unverified")
        self.assertEqual(res["external_case_count"], 0)
        exits = [s["actual_exit"] for s in res["steps"]]
        self.assertEqual(exits, [0, 0, 0, 1, 1, 3])


if __name__ == "__main__":
    unittest.main()
