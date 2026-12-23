"""Local contest qualification threshold and score scenario verifier (V2-05-03).

Design invariants:
- Contains zero personal data and defaults all real snapshots to ``None`` / unknown.
- Separates qualification thresholds (``contributors >= 3``, ``stars + forks + watches >= 100``)
  from ranking score (``3 * merged_prs + 2 * commits + stars + forks``; Watch NEVER
  contributes to ranking score).
- Rejects unmerged closed PRs from merged counts, detects duplicate evidence links,
  flags missing initial snapshots, models ambiguous start-date rules as explicit
  scenarios, and refuses hypothetical/demo inputs inside official statistics.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Mapping, Sequence

MIN_CONTRIBUTORS = 3
MIN_PLATFORM_TOTAL = 100  # Star + Fork + Watch
REQUIRED_SNAPSHOT_STAGES: tuple[str, ...] = (
    "registration_date",
    "registration_deadline",
    "initial_submission_date",
    "final_cutoff_date",
)


class ContestChecklistError(ValueError):
    """Fixed-code contest checklist validation error."""

    def __init__(self, code: str) -> None:
        self.code = code
        super().__init__(code)


@dataclass(frozen=True, slots=True)
class PullRequestEvidence:
    url: str
    closed: bool
    merged: bool
    within_contest_window: bool = True


@dataclass(frozen=True, slots=True)
class MilestoneSnapshot:
    """Point-in-time repository count snapshot (all real counts default to None/unknown)."""

    stage: str
    captured_date: str | None = None
    contributors: int | None = None
    stars: int | None = None
    forks: int | None = None
    watches: int | None = None
    commits: int | None = None
    merged_prs: int | None = None
    pr_evidence: tuple[PullRequestEvidence, ...] = ()
    commit_links: tuple[str, ...] = ()
    is_hypothetical_demo: bool = False

    def __post_init__(self) -> None:
        if self.stage not in REQUIRED_SNAPSHOT_STAGES:
            raise ContestChecklistError("invalid_snapshot_stage")
        for attr in ("contributors", "stars", "forks", "watches", "commits", "merged_prs"):
            val = getattr(self, attr)
            if val is not None and (type(val) is not int or val < 0):
                raise ContestChecklistError("invalid_snapshot_count")
        if type(self.is_hypothetical_demo) is not bool:
            raise ContestChecklistError("invalid_demo_flag")


def default_empty_checklist() -> dict[str, MilestoneSnapshot]:
    """Return an empty checklist with all four stages unknown and zero personal data."""
    return {stage: MilestoneSnapshot(stage=stage) for stage in REQUIRED_SNAPSHOT_STAGES}


def compute_hypothetical_score(
    *,
    merged_prs: int,
    commits: int,
    stars: int,
    forks: int,
    watches: int = 0,
    contributors: int = 0,
) -> dict[str, Any]:
    """Compute a strictly hypothetical scenario score without writing to official stats.

    Formula: ranking_score = 3 * merged_prs + 2 * commits + stars + forks.
    Watches contribute ONLY to platform_total (Star + Fork + Watch >= 100),
    NEVER to ranking_score.
    """
    for val in (merged_prs, commits, stars, forks, watches, contributors):
        if type(val) is not int or val < 0:
            raise ContestChecklistError("invalid_snapshot_count")
    ranking_score = 3 * merged_prs + 2 * commits + stars + forks
    platform_total = stars + forks + watches
    return {
        "official": False,
        "hypothetical_only": True,
        "ranking_score": ranking_score,
        "watch_excluded_from_ranking": True,
        "thresholds": {
            "contributors": contributors,
            "contributors_met": contributors >= MIN_CONTRIBUTORS,
            "platform_total": platform_total,
            "platform_total_met": platform_total >= MIN_PLATFORM_TOTAL,
            "all_thresholds_met": (
                contributors >= MIN_CONTRIBUTORS and platform_total >= MIN_PLATFORM_TOTAL
            ),
        },
    }


def evaluate_official_checklist(
    snapshots: Mapping[str, MilestoneSnapshot],
    *,
    start_date_scenarios: Sequence[str] = ("registration_date", "registration_deadline"),
) -> dict[str, Any]:
    """Evaluate official snapshots, rejecting hypothetical demo entries and duplicate links."""
    issues: list[str] = []
    missing_stages = [s for s in REQUIRED_SNAPSHOT_STAGES if s not in snapshots]
    if missing_stages:
        issues.append("missing_snapshot_stages")

    for stage, snap in snapshots.items():
        if snap.stage != stage:
            raise ContestChecklistError("snapshot_stage_mismatch")
        if snap.is_hypothetical_demo:
            raise ContestChecklistError("demo_value_forbidden_in_official_stats")

    initial = snapshots.get("initial_submission_date")
    final = snapshots.get("final_cutoff_date")
    if initial is None or initial.captured_date is None:
        issues.append("missing_initial_snapshot")
    if final is None or final.captured_date is None:
        issues.append("missing_final_snapshot")

    # Validate PR evidence links and commit links on final snapshot if provided.
    valid_merged_prs: int | None = None
    rejected_unmerged_prs = 0
    duplicate_links: list[str] = []

    if final is not None:
        seen_urls: set[str] = set()
        if final.pr_evidence:
            counted = 0
            for pr in final.pr_evidence:
                if pr.url in seen_urls:
                    duplicate_links.append(pr.url)
                    continue
                seen_urls.add(pr.url)
                if pr.closed and pr.merged and pr.within_contest_window:
                    counted += 1
                else:
                    rejected_unmerged_prs += 1
            valid_merged_prs = counted
        else:
            valid_merged_prs = final.merged_prs

        seen_commits: set[str] = set()
        for link in final.commit_links:
            if link in seen_commits:
                duplicate_links.append(link)
            else:
                seen_commits.add(link)

    if duplicate_links:
        issues.append("duplicate_evidence_links")

    # Evaluate thresholds independently from ranking score.
    thresholds: dict[str, Any] = {
        "contributors": None if final is None else final.contributors,
        "contributors_met": (
            None
            if final is None or final.contributors is None
            else final.contributors >= MIN_CONTRIBUTORS
        ),
        "platform_total": (
            None
            if final is None
            or final.stars is None
            or final.forks is None
            or final.watches is None
            else final.stars + final.forks + final.watches
        ),
        "platform_total_met": None,
        "all_thresholds_met": None,
    }
    if thresholds["platform_total"] is not None:
        thresholds["platform_total_met"] = thresholds["platform_total"] >= MIN_PLATFORM_TOTAL
    if (
        thresholds["contributors_met"] is not None
        and thresholds["platform_total_met"] is not None
    ):
        thresholds["all_thresholds_met"] = (
            thresholds["contributors_met"] and thresholds["platform_total_met"]
        )

    # Compute start-date scenarios when start rule is pending school confirmation.
    scenarios: dict[str, dict[str, Any]] = {}
    for base_stage in start_date_scenarios:
        base_snap = snapshots.get(base_stage)
        if (
            base_snap is None
            or final is None
            or base_snap.captured_date is None
            or final.captured_date is None
            or valid_merged_prs is None
            or final.commits is None
            or final.stars is None
            or final.forks is None
        ):
            scenarios[base_stage] = {
                "status": "unknown_missing_snapshot",
                "ranking_score": None,
                "incremental_score": None,
            }
            continue

        cum_score = 3 * valid_merged_prs + 2 * final.commits + final.stars + final.forks
        if (
            base_snap.merged_prs is not None
            and base_snap.commits is not None
            and base_snap.stars is not None
            and base_snap.forks is not None
        ):
            delta_prs = max(0, valid_merged_prs - base_snap.merged_prs)
            delta_commits = max(0, final.commits - base_snap.commits)
            delta_stars = max(0, final.stars - base_snap.stars)
            delta_forks = max(0, final.forks - base_snap.forks)
            inc_score: int | None = (
                3 * delta_prs + 2 * delta_commits + delta_stars + delta_forks
            )
        else:
            inc_score = None

        scenarios[base_stage] = {
            "status": "computed_scenario_only",
            "ranking_score": cum_score,
            "incremental_score": inc_score,
        }

    return {
        "format": "traceveil-contest-checklist-v1",
        "official": True,
        "registration_and_outreach_owner": "human_author_only",
        "watch_excluded_from_ranking": True,
        "issues": sorted(set(issues)),
        "rejected_unmerged_prs": rejected_unmerged_prs,
        "duplicate_link_count": len(duplicate_links),
        "thresholds": thresholds,
        "scenarios": scenarios,
    }
