"""Local release gate & failure/gap checklist (V2-08-03).

Design invariants:
- Aggregates six evidence pillars: ``privacy_regression``,
  ``coverage_and_query``, ``official_frozen_bench``, ``performance``,
  ``package_check``, and ``platform_matrix``.
- Every evidence item carries ``version``, ``source``, and ``measured`` flag.
- Strictly separates ``technical_status`` from ``release_decision``; unknown,
  unmeasured, mock, or cross-version evidence NEVER auto-passes.
- Any confirmed privacy residual, false pass, or reject-all (0% completion)
  ALWAYS produces ``blocked``.
- Missing official frozen results, missing package checks, missing platforms,
  or empty manifests produce ``pending_verification`` with explicit ``gaps``.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Mapping, Sequence

REQUIRED_PILLARS: tuple[str, ...] = (
    "privacy_regression",
    "coverage_and_query",
    "official_frozen_bench",
    "performance",
    "package_check",
    "platform_matrix",
)


@dataclass(frozen=True, slots=True)
class GateEvidence:
    """One version-bound evidence record submitted to the local release gate."""

    pillar: str
    version: str
    source: str
    measured: bool
    passed: bool
    metrics: Mapping[str, Any] = field(default_factory=dict)

    def to_public_dict(self) -> dict[str, Any]:
        return {
            "pillar": self.pillar,
            "version": self.version,
            "source": self.source,
            "measured": self.measured,
            "passed": self.passed,
            "metrics": dict(self.metrics),
        }


def evaluate_release_gate(
    *,
    candidate_version: str,
    evidence_items: Sequence[GateEvidence],
    required_platforms: Sequence[str] = ("windows", "linux"),
) -> dict[str, Any]:
    """Evaluate technical readiness vs release decision with explicit blockers and gaps."""
    blockers: list[str] = []
    gaps: list[str] = []
    by_pillar: dict[str, GateEvidence] = {}

    for item in evidence_items:
        by_pillar[item.pillar] = item

    if not evidence_items:
        gaps.append("empty_evidence_manifest")

    for pillar in REQUIRED_PILLARS:
        ev = by_pillar.get(pillar)
        if ev is None:
            gaps.append(f"missing_evidence:{pillar}")
            continue

        # Version mismatch cannot auto-pass!
        if ev.version != candidate_version:
            gaps.append(f"version_mismatch:{pillar}")

        if not ev.measured:
            gaps.append(f"unmeasured_evidence:{pillar}")

        m = ev.metrics

        if pillar == "privacy_regression":
            if int(m.get("leaked_cases", 0)) > 0 or int(m.get("leaked_checkpoints", 0)) > 0:
                blockers.append("privacy_residual_leak")
            if int(m.get("completable_passed", 0)) <= 0 and ev.measured:
                blockers.append("reject_all_privacy_regression")
            elif not ev.passed:
                blockers.append("privacy_regression_failed")

        elif pillar == "coverage_and_query":
            if int(m.get("false_passes", 0)) > 0 or float(m.get("any_residual_rate", 0.0) or 0.0) > 0.0:
                blockers.append("coverage_or_residual_violation")
            comp = m.get("supported_completion_rate")
            if comp is not None and float(comp) <= 0.0 and ev.measured:
                blockers.append("reject_all_zero_completion")
            elif not ev.passed:
                blockers.append("coverage_and_query_failed")

        elif pillar == "official_frozen_bench":
            if bool(m.get("is_mock_suite", False)):
                gaps.append("official_frozen_bench_not_run_mock_only")
            elif int(m.get("leaked_cases", 0)) > 0 or int(m.get("false_passes", 0)) > 0:
                blockers.append("official_frozen_bench_violation")
            elif not ev.passed:
                blockers.append("official_frozen_bench_failed")

        elif pillar == "performance":
            if ev.measured and int(m.get("valid_runs", 0)) < 30:
                gaps.append("performance_insufficient_valid_runs")
            if ev.measured and m.get("meets_time_budget") is False:
                gaps.append("performance_time_budget_exceeded")
            if ev.measured and m.get("meets_memory_budget") is False:
                gaps.append("performance_memory_budget_exceeded")
            if not ev.passed and ev.measured and "performance_time_budget_exceeded" not in gaps:
                gaps.append("performance_check_not_met")

        elif pillar == "package_check":
            if not ev.passed:
                blockers.append("package_check_failed")

        elif pillar == "platform_matrix":
            verified = {str(p).lower() for p in m.get("verified_platforms", ())}
            missing_plats = [p for p in required_platforms if p.lower() not in verified]
            for mp in missing_plats:
                gaps.append(f"missing_platform:{mp}")
            if not ev.passed and not missing_plats:
                blockers.append("platform_matrix_failed")

    dedup_blockers = tuple(dict.fromkeys(blockers))
    dedup_gaps = tuple(dict.fromkeys(gaps))

    if dedup_blockers:
        technical_status = "blocked"
        release_decision = "blocked"
    elif dedup_gaps:
        technical_status = "pending_verification"
        release_decision = "pending_verification"
    else:
        technical_status = "pass"
        # Even when all technical pillars pass, release remains an explicit owner decision.
        release_decision = "ready_for_owner_approval"

    return {
        "format": "traceveil-v2-release-gate-v1",
        "version": 1,
        "candidate_version": candidate_version,
        "technical_status": technical_status,
        "release_decision": release_decision,
        "blockers": list(dedup_blockers),
        "gaps": list(dedup_gaps),
        "evidence": [ev.to_public_dict() for ev in evidence_items],
    }
