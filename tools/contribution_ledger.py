"""Anonymized contribution & review-issue SLA ledger (V2-09-01).

Design invariants:
- Accepts only anonymized actor IDs (rejecting emails/personal strings).
- Dev task cards (``is_dev_card=True``) NEVER count as PRs; closed-unmerged
  PRs NEVER count as merged PRs; duplicate ``pr_id`` entries are deduplicated.
- AI instances (``is_ai_agent=True``) NEVER count as human contributors and are
  summarized strictly under ``ai_assistance_scope``.
- Separates scoring metrics from adoption metrics.
- Tracks internal reminders (48h first response, 7d resolution) separately from
  the formal 15-day review-issue resolution requirement (day 15 compliant,
  day 16 overdue).
- Never fabricates scores when real owner-supplied records are absent.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
import re
from typing import Any, Sequence

_ACTOR_ID_RE = re.compile(r"^[A-Za-z0-9_-]{2,32}$")
_ID_RE = re.compile(r"^[A-Za-z0-9_.:/-]{1,64}$")


class LedgerError(ValueError):
    """Fixed-code contribution ledger validation error."""

    def __init__(self, code: str) -> None:
        self.code = code
        super().__init__(code)


def _parse_ts(raw: str | None) -> datetime | None:
    if raw is None:
        return None
    if type(raw) is not str or not raw.strip():
        raise LedgerError("invalid_timestamp")
    txt = raw.strip()
    if len(txt) == 10:
        txt = txt + "T00:00:00+00:00"
    elif txt.endswith("Z"):
        txt = txt[:-1] + "+00:00"
    try:
        dt = datetime.fromisoformat(txt)
    except ValueError:
        raise LedgerError("invalid_timestamp") from None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


@dataclass(frozen=True, slots=True)
class ActorEntry:
    actor_id: str
    role: str
    is_ai_agent: bool = False
    contribution_scope: str = ""
    synthetic_test: bool = False

    def __post_init__(self) -> None:
        if type(self.actor_id) is not str or not _ACTOR_ID_RE.fullmatch(self.actor_id):
            raise LedgerError("invalid_actor_id")
        if "@" in self.actor_id or "@" in self.contribution_scope:
            raise LedgerError("personal_identifier_forbidden")
        if type(self.is_ai_agent) is not bool:
            raise LedgerError("invalid_ai_flag")


@dataclass(frozen=True, slots=True)
class PullRequestEntry:
    pr_id: str
    author_id: str
    merged: bool
    closed: bool = False
    is_dev_card: bool = False
    commit_count: int = 1
    ai_assisted: bool = False
    synthetic_test: bool = False

    def __post_init__(self) -> None:
        if type(self.pr_id) is not str or not _ID_RE.fullmatch(self.pr_id):
            raise LedgerError("invalid_pr_id")
        if type(self.author_id) is not str or not _ACTOR_ID_RE.fullmatch(self.author_id):
            raise LedgerError("invalid_actor_id")
        if type(self.commit_count) is not int or self.commit_count < 0:
            raise LedgerError("invalid_commit_count")


@dataclass(frozen=True, slots=True)
class IssueEntry:
    issue_id: str
    opened_at: str
    first_response_at: str | None = None
    resolved_at: str | None = None
    is_review_issue: bool = False
    synthetic_test: bool = False

    def __post_init__(self) -> None:
        if type(self.issue_id) is not str or not _ID_RE.fullmatch(self.issue_id):
            raise LedgerError("invalid_issue_id")
        opened = _parse_ts(self.opened_at)
        assert opened is not None
        resp = _parse_ts(self.first_response_at)
        res = _parse_ts(self.resolved_at)
        if resp is not None and resp < opened:
            raise LedgerError("response_before_open")
        if res is not None and res < opened:
            raise LedgerError("resolve_before_open")


def summarize_contribution_ledger(
    *,
    actors: Sequence[ActorEntry] = (),
    pull_requests: Sequence[PullRequestEntry] = (),
    issues: Sequence[IssueEntry] = (),
    as_of: str = "2026-12-16T23:59:59Z",
    allow_synthetic: bool = False,
) -> dict[str, Any]:
    """Summarize anonymized contributions, merged PRs, AI scope, and internal vs 15d review SLAs."""
    as_of_dt = _parse_ts(as_of)
    assert as_of_dt is not None

    real_actors = [a for a in actors if allow_synthetic or not a.synthetic_test]
    real_prs = [p for p in pull_requests if allow_synthetic or not p.synthetic_test]
    real_issues = [i for i in issues if allow_synthetic or not i.synthetic_test]

    excluded_synthetic = (
        (len(actors) - len(real_actors))
        + (len(pull_requests) - len(real_prs))
        + (len(issues) - len(real_issues))
    )

    if not real_actors and not real_prs and not real_issues:
        return {
            "format": "traceveil-v2-contribution-ledger-v1",
            "version": 1,
            "status": "no_real_data",
            "synthetic_mode": allow_synthetic,
            "excluded_synthetic_records": excluded_synthetic,
            "scoring_data": {
                "human_contributor_count": 0,
                "merged_pr_count": 0,
                "merged_commit_count": 0,
                "closed_unmerged_pr_count": 0,
                "dev_cards_excluded_from_pr": 0,
                "duplicate_prs_ignored": 0,
            },
            "ai_assistance": {"ai_agent_count": 0, "ai_assisted_pr_count": 0, "scopes": []},
            "adoption_data": {"status": "separated_not_in_ledger"},
            "internal_reminders": {
                "over_48h_response_count": 0,
                "over_7d_resolution_count": 0,
                "unresolved_issue_count": 0,
            },
            "review_15d_sla": {
                "total_review_issues": 0,
                "within_15d_count": 0,
                "exceeded_15d_count": 0,
                "unresolved_within_15d_count": 0,
                "overdue_issue_ids": [],
            },
        }

    # Actors: strictly separate humans vs AI instances!
    actor_map: dict[str, ActorEntry] = {a.actor_id: a for a in real_actors}
    ai_ids = {a.actor_id for a in actor_map.values() if a.is_ai_agent}
    human_ids = {a.actor_id for a in actor_map.values() if not a.is_ai_agent}

    # Pull requests: deduplicate by pr_id, exclude dev cards and closed-unmerged PRs.
    seen_pr_ids: set[str] = set()
    dup_prs = 0
    dev_cards_excluded = 0
    merged_prs = 0
    closed_unmerged = 0
    merged_commits = 0
    ai_assisted_prs = 0

    for pr in real_prs:
        if pr.is_dev_card:
            dev_cards_excluded += 1
            continue
        if pr.pr_id in seen_pr_ids:
            dup_prs += 1
            continue
        seen_pr_ids.add(pr.pr_id)
        if pr.merged:
            merged_prs += 1
            merged_commits += pr.commit_count
            if pr.ai_assisted:
                ai_assisted_prs += 1
            if pr.author_id not in ai_ids:
                human_ids.add(pr.author_id)
        elif pr.closed:
            closed_unmerged += 1

    # Issues: internal 48h/7d reminders vs formal 15-day review SLA (completely separate!).
    seen_issue_ids: set[str] = set()
    over_48h = 0
    over_7d = 0
    unresolved_count = 0

    review_total = 0
    review_within_15d = 0
    review_exceeded_15d = 0
    review_unresolved_within_15d = 0
    review_overdue_ids: list[str] = []

    for iss in real_issues:
        if iss.issue_id in seen_issue_ids:
            continue
        seen_issue_ids.add(iss.issue_id)

        opened_dt = _parse_ts(iss.opened_at)
        assert opened_dt is not None
        resp_dt = _parse_ts(iss.first_response_at)
        res_dt = _parse_ts(iss.resolved_at)

        resp_end = resp_dt if resp_dt is not None else as_of_dt
        resp_hours = (resp_end - opened_dt).total_seconds() / 3600.0
        if resp_hours > 48.0:
            over_48h += 1

        res_end = res_dt if res_dt is not None else as_of_dt
        res_days = (res_end - opened_dt).total_seconds() / 86400.0
        if res_dt is None:
            unresolved_count += 1
        if res_days > 7.0:
            over_7d += 1

        if iss.is_review_issue:
            review_total += 1
            if res_dt is not None:
                if res_days <= 15.0:
                    review_within_15d += 1
                else:
                    review_exceeded_15d += 1
                    review_overdue_ids.append(iss.issue_id)
            else:
                if res_days > 15.0:
                    review_exceeded_15d += 1
                    review_overdue_ids.append(iss.issue_id)
                else:
                    review_unresolved_within_15d += 1

    return {
        "format": "traceveil-v2-contribution-ledger-v1",
        "version": 1,
        "status": "synthetic_test_summary" if allow_synthetic else "owner_ledger_summary",
        "synthetic_mode": allow_synthetic,
        "excluded_synthetic_records": excluded_synthetic,
        "scoring_data": {
            "human_contributor_count": len(human_ids),
            "merged_pr_count": merged_prs,
            "merged_commit_count": merged_commits,
            "closed_unmerged_pr_count": closed_unmerged,
            "dev_cards_excluded_from_pr": dev_cards_excluded,
            "duplicate_prs_ignored": dup_prs,
        },
        "ai_assistance": {
            "ai_agent_count": len(ai_ids),
            "ai_assisted_pr_count": ai_assisted_prs,
            "scopes": sorted(
                {a.contribution_scope for a in actor_map.values() if a.is_ai_agent and a.contribution_scope}
            ),
        },
        "adoption_data": {"status": "separated_not_in_ledger"},
        "internal_reminders": {
            "over_48h_response_count": over_48h,
            "over_7d_resolution_count": over_7d,
            "unresolved_issue_count": unresolved_count,
        },
        "review_15d_sla": {
            "total_review_issues": review_total,
            "within_15d_count": review_within_15d,
            "exceeded_15d_count": review_exceeded_15d,
            "unresolved_within_15d_count": review_unresolved_within_15d,
            "overdue_issue_ids": sorted(review_overdue_ids),
        },
    }
