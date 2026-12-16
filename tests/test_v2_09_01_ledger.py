"""Tests for V2-09-01: anonymized contribution & 15-day review SLA ledger."""

from __future__ import annotations

import unittest

from traceveil.v2.contribution_ledger import (
    ActorEntry,
    IssueEntry,
    LedgerError,
    PullRequestEntry,
    summarize_contribution_ledger,
)


class V20901ContributionLedgerTests(unittest.TestCase):
    def test_v2_09_01_dev_cards_ai_agents_duplicates_closed_unmerged_cross_day_and_day_15_vs_16(self):
        actors = (
            ActorEntry("human_lead", "maintainer", is_ai_agent=False, synthetic_test=True),
            ActorEntry("ai_antigravity", "assistant", is_ai_agent=True, contribution_scope="coding_and_tests", synthetic_test=True),
            ActorEntry("ai_codex", "assistant", is_ai_agent=True, contribution_scope="cli_and_packaging", synthetic_test=True),
        )
        prs = (
            PullRequestEntry("PR-1", "human_lead", merged=True, commit_count=4, ai_assisted=True, synthetic_test=True),
            # Duplicate PR-1 -> MUST be ignored!
            PullRequestEntry("PR-1", "human_lead", merged=True, commit_count=4, ai_assisted=True, synthetic_test=True),
            # Closed without merge -> MUST NOT count as merged PR!
            PullRequestEntry("PR-2", "human_lead", merged=False, closed=True, commit_count=2, synthetic_test=True),
            # Dev task card -> MUST NOT count as PR!
            PullRequestEntry("V2-03-10", "human_lead", merged=True, is_dev_card=True, commit_count=1, synthetic_test=True),
            # AI-authored entry -> AI MUST NOT enter human_contributor_count!
            PullRequestEntry("PR-3", "ai_codex", merged=True, commit_count=3, ai_assisted=True, synthetic_test=True),
        )
        issues = (
            # Cross-day response (25h <= 48h), resolved day 15 exact (<= 15d -> COMPLIANT!)
            IssueEntry(
                "REV-DAY15",
                opened_at="2026-12-01T12:00:00Z",
                first_response_at="2026-12-02T13:00:00Z",
                resolved_at="2026-12-16T12:00:00Z",
                is_review_issue=True,
                synthetic_test=True,
            ),
            # Resolved on day 16 (> 15d -> EXCEEDED 15d SLA!)
            IssueEntry(
                "REV-DAY16",
                opened_at="2026-12-01T00:00:00Z",
                first_response_at="2026-12-04T00:00:00Z",  # 72h > 48h!
                resolved_at="2026-12-17T00:00:00Z",  # 16d > 15d!
                is_review_issue=True,
                synthetic_test=True,
            ),
            # Still unresolved as of 2026-12-18 (opened Dec 15 -> 3d <= 15d, > 48h!)
            IssueEntry(
                "REV-OPEN",
                opened_at="2026-12-15T00:00:00Z",
                first_response_at=None,
                resolved_at=None,
                is_review_issue=True,
                synthetic_test=True,
            ),
        )

        # Real-data mode MUST exclude all synthetic records and report no_real_data!
        real_empty = summarize_contribution_ledger(
            actors=actors, pull_requests=prs, issues=issues, as_of="2026-12-18T00:00:00Z", allow_synthetic=False
        )
        self.assertEqual(real_empty["status"], "no_real_data")
        self.assertEqual(real_empty["scoring_data"]["merged_pr_count"], 0)
        self.assertEqual(real_empty["excluded_synthetic_records"], len(actors) + len(prs) + len(issues))

        # Synthetic evaluation mode verifies exact boundary math!
        res = summarize_contribution_ledger(
            actors=actors, pull_requests=prs, issues=issues, as_of="2026-12-18T00:00:00Z", allow_synthetic=True
        )
        sc = res["scoring_data"]
        self.assertEqual(sc["human_contributor_count"], 1)  # AI agents NEVER counted as human contributors!
        self.assertEqual(sc["merged_pr_count"], 2)  # PR-1 (deduped) + PR-3; PR-2 closed unmerged & V2-03-10 dev card excluded!
        self.assertEqual(sc["closed_unmerged_pr_count"], 1)
        self.assertEqual(sc["dev_cards_excluded_from_pr"], 1)
        self.assertEqual(sc["duplicate_prs_ignored"], 1)
        self.assertEqual(res["ai_assistance"]["ai_agent_count"], 2)
        self.assertEqual(res["adoption_data"]["status"], "separated_not_in_ledger")

        # Internal reminders vs 15-day review SLA!
        self.assertEqual(res["internal_reminders"]["over_48h_response_count"], 2)  # REV-DAY16 (72h) + REV-OPEN (72h)
        self.assertEqual(res["internal_reminders"]["over_7d_resolution_count"], 2)  # REV-DAY15 (15d) + REV-DAY16 (16d)
        self.assertEqual(res["internal_reminders"]["unresolved_issue_count"], 1)

        sla = res["review_15d_sla"]
        self.assertEqual(sla["total_review_issues"], 3)
        self.assertEqual(sla["within_15d_count"], 1)  # Day 15 exact passes!
        self.assertEqual(sla["exceeded_15d_count"], 1)  # Day 16 fails!
        self.assertEqual(sla["unresolved_within_15d_count"], 1)
        self.assertEqual(sla["overdue_issue_ids"], ["REV-DAY16"])

        # Personal email IDs are rejected!
        with self.assertRaises(LedgerError):
            ActorEntry("alice@corp.example", "dev")


if __name__ == "__main__":
    unittest.main()
