"""Tests for V2-05-03: contest material local checklist, thresholds, and score scenarios."""

from __future__ import annotations

import unittest

from traceveil.v2.contest_checklist import (
    ContestChecklistError,
    MilestoneSnapshot,
    PullRequestEvidence,
    compute_hypothetical_score,
    default_empty_checklist,
    evaluate_official_checklist,
)


class V20503ContestChecklistTests(unittest.TestCase):
    def test_v2_05_03_hypothetical_plan_scenarios_yield_350_and_820_and_exclude_watch(self):
        # Plan §8 hypothetical #1: 20 PRs, 60 commits, 150 stars, 20 forks -> 350.
        s1 = compute_hypothetical_score(
            merged_prs=20, commits=60, stars=150, forks=20, watches=0, contributors=3
        )
        self.assertEqual(s1["ranking_score"], 350)
        self.assertFalse(s1["official"])
        self.assertTrue(s1["watch_excluded_from_ranking"])
        self.assertTrue(s1["thresholds"]["all_thresholds_met"])

        # Plan §8 hypothetical #2: 40 PRs, 120 commits, 400 stars, 60 forks -> 820.
        s2 = compute_hypothetical_score(
            merged_prs=40, commits=120, stars=400, forks=60, watches=0, contributors=5
        )
        self.assertEqual(s2["ranking_score"], 820)

        # Watch-only increase raises platform_total threshold but NEVER changes ranking_score!
        s1_more_watch = compute_hypothetical_score(
            merged_prs=20, commits=60, stars=150, forks=20, watches=500, contributors=3
        )
        self.assertEqual(s1_more_watch["ranking_score"], 350)
        self.assertEqual(s1_more_watch["thresholds"]["platform_total"], 670)

        # Two contributors fails threshold even if ranking score and platform total are high!
        two_contrib = compute_hypothetical_score(
            merged_prs=40, commits=120, stars=400, forks=60, watches=50, contributors=2
        )
        self.assertEqual(two_contrib["ranking_score"], 820)
        self.assertFalse(two_contrib["thresholds"]["contributors_met"])
        self.assertFalse(two_contrib["thresholds"]["all_thresholds_met"])

    def test_v2_05_03_default_checklist_is_unknown_and_rejects_demo_values_in_official_stats(self):
        empty = default_empty_checklist()
        res = evaluate_official_checklist(empty)
        self.assertTrue(res["official"])
        self.assertIn("missing_initial_snapshot", res["issues"])
        self.assertIn("missing_final_snapshot", res["issues"])
        self.assertIsNone(res["thresholds"]["contributors_met"])
        self.assertIsNone(res["thresholds"]["platform_total_met"])

        # Demo/hypothetical snapshot MUST NOT be allowed into official statistics.
        with_demo = dict(empty)
        with_demo["final_cutoff_date"] = MilestoneSnapshot(
            stage="final_cutoff_date",
            captured_date="2027-05-31",
            contributors=3,
            stars=150,
            forks=20,
            watches=10,
            commits=60,
            merged_prs=20,
            is_hypothetical_demo=True,
        )
        with self.assertRaises(ContestChecklistError) as ctx:
            evaluate_official_checklist(with_demo)
        self.assertEqual(ctx.exception.code, "demo_value_forbidden_in_official_stats")

    def test_v2_05_03_excludes_unmerged_closed_prs_detects_duplicate_links_and_missing_initial(self):
        snaps = {
            "registration_date": MilestoneSnapshot(
                stage="registration_date",
                captured_date="2026-12-20",
                contributors=1,
                stars=0,
                forks=0,
                watches=0,
                commits=5,
                merged_prs=0,
            ),
            "registration_deadline": MilestoneSnapshot(
                stage="registration_deadline",
                captured_date="2027-03-15",
                contributors=2,
                stars=10,
                forks=2,
                watches=5,
                commits=15,
                merged_prs=2,
            ),
            # Deliberately missing captured_date on initial_submission_date!
            "initial_submission_date": MilestoneSnapshot(stage="initial_submission_date"),
            "final_cutoff_date": MilestoneSnapshot(
                stage="final_cutoff_date",
                captured_date="2027-05-31",
                contributors=2,  # Only 2 contributors -> threshold NOT met!
                stars=80,
                forks=10,
                watches=30,  # S+F+W = 120 >= 100, Watch excluded from ranking!
                commits=25,
                pr_evidence=(
                    PullRequestEvidence("https://example.invalid/pr/1", closed=True, merged=True),
                    PullRequestEvidence("https://example.invalid/pr/1", closed=True, merged=True),  # Duplicate!
                    PullRequestEvidence("https://example.invalid/pr/2", closed=True, merged=False),  # Closed NOT merged!
                    PullRequestEvidence("https://example.invalid/pr/3", closed=True, merged=True),
                ),
                commit_links=(
                    "https://example.invalid/commit/a1",
                    "https://example.invalid/commit/a1",  # Duplicate commit link!
                ),
            ),
        }
        report = evaluate_official_checklist(snaps)
        self.assertIn("missing_initial_snapshot", report["issues"])
        self.assertIn("duplicate_evidence_links", report["issues"])
        self.assertEqual(report["rejected_unmerged_prs"], 1)
        self.assertEqual(report["duplicate_link_count"], 2)
        self.assertFalse(report["thresholds"]["contributors_met"])
        self.assertTrue(report["thresholds"]["platform_total_met"])
        self.assertFalse(report["thresholds"]["all_thresholds_met"])
        # Only 2 unique merged PRs counted: 3*2 + 2*25 + 80 + 10 = 146 (Watch=30 excluded!).
        self.assertEqual(report["scenarios"]["registration_date"]["ranking_score"], 146)
        self.assertEqual(report["scenarios"]["registration_deadline"]["ranking_score"], 146)
        # Incremental scores differ across the two start-date scenarios!
        # From registration_date: 3*(2-0) + 2*(25-5) + (80-0) + (10-0) = 6+40+80+10 = 136.
        # From registration_deadline: 3*(2-2) + 2*(25-15) + (80-10) + (10-2) = 0+20+70+8 = 98.
        self.assertEqual(report["scenarios"]["registration_date"]["incremental_score"], 136)
        self.assertEqual(report["scenarios"]["registration_deadline"]["incremental_score"], 98)


if __name__ == "__main__":
    unittest.main()
