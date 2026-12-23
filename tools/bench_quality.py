"""Shared quality gates for the public synthetic development benchmark."""

from __future__ import annotations

from typing import Any


def _counts_match(values: Any, **expected: int) -> bool:
    return type(values) is dict and all(
        type(values.get(name)) is int and values[name] == target
        for name, target in expected.items()
    )


def _expected_exits(values: Any, *, passed: int, review: int) -> bool:
    return _counts_match(values, **{"0": passed, "1": 0, "2": 0, "3": review})


def _rate_is(values: Any, name: str, expected: float) -> bool:
    value = values.get(name) if type(values) is dict else None
    return type(value) in (int, float) and value == expected


def _check_baselines(groups: Any) -> list[str]:
    if type(groups) is not dict or groups.keys() != {"A", "B", "C"}:
        return ["invalid_baseline_groups"]
    failures = []
    for name, group in groups.items():
        if not _counts_match(group, cases_run=60) or any(
            type(group.get(key)) is not int or group[key] <= 0
            for key in ("effective_entities", "removed_spans", "aliased_spans")
        ):
            failures.append(f"group_{name.lower()}_gate_failed")
    return failures


def _check_group_e(group: Any) -> list[str]:
    if type(group) is not dict or type(group.get("overall")) is not dict:
        return ["group_e_summary_missing"]
    reasons = []
    overall = group["overall"]
    if not _counts_match(
        overall, case_count=60, supported_cases=40, supported_completed=40,
        residual_denominator=40, applicable_queries=40, exact_query_matches=40,
    ) or not _expected_exits(overall.get("exit_counts"), passed=40, review=20):
        reasons.append("group_e_counts_mismatch")
    for key in ("supported_completion_rate", "query_exact_match_rate"):
        value = overall.get(key)
        if type(value) not in (int, float) or value != 1.0:
            reasons.append(f"{key}_below_target")
    value = overall.get("any_residual_rate")
    if type(value) not in (int, float) or value != 0.0:
        reasons.append("any_residual_rate_above_target")
    if not _counts_match(overall, cases_with_any_residual=0):
        reasons.append("residual_cases_present")

    categories = group.get("by_category")
    if type(categories) is not dict:
        return [*reasons, "group_e_categories_missing"]
    for name, count in (("request", 20), ("traceback", 10), ("terminal", 10)):
        category = categories.get(name)
        if not _counts_match(
            category, case_count=count, supported_cases=count, supported_completed=count,
            residual_denominator=count, cases_with_any_residual=0,
            applicable_queries=count, exact_query_matches=count,
        ) or not _expected_exits(category.get("exit_counts"), passed=count, review=0):
            reasons.append(f"group_e_{name}_gate_failed")
        if not all(
            _rate_is(category, key, target)
            for key, target in (
                ("supported_completion_rate", 1.0),
                ("any_residual_rate", 0.0),
                ("query_exact_match_rate", 1.0),
            )
        ):
            reasons.append(f"group_e_{name}_rates_failed")
    insufficient = categories.get("insufficient_evidence")
    if not _counts_match(insufficient, case_count=20) or not _expected_exits(
        insufficient.get("exit_counts"), passed=0, review=20,
    ):
        reasons.append("insufficient_evidence_gate_failed")
    return reasons


def dev_bench_failure_reasons(report: Any) -> tuple[str, ...]:
    """Check the fixed dev corpus, each baseline and both independent evaluations."""
    if type(report) is not dict or report.get("format") != "traceveil-v2-bench-v1":
        return ("invalid_bench_report",)

    reasons: list[str] = []
    if (
        not _counts_match(report, version=1)
        or report.get("suite") != "dev"
        or report.get("suite_role") != "dev_regression"
        or report.get("synthetic_only") is not True
    ):
        reasons.append("unexpected_suite")
    corpus = report.get("corpus")
    if (
        not _counts_match(corpus, accessed_case_count=60, total_cases=120)
        or not _counts_match(corpus.get("split_counts"), dev=60, validation=20, frozen=40)
        or corpus.get("accessed_suite") != "dev"
        or corpus.get("frozen_accessed") is not False
        or report.get("frozen_accessed") is not False
        or report.get("official_frozen_evidence") is not False
    ):
        reasons.append("invalid_dev_corpus")
    reasons.extend(_check_baselines(report.get("groups_abc")))

    # The five truncated candidates must remain reviews, not confirmed detections.
    paired = report.get("paired_cd")
    if not _counts_match(
        paired, total_candidates=40, clean_denominator=20, known_fault_denominator=20,
        clean_passed=20, clean_ties_with_c=20, false_blocks=0, clean_errors=0, clean_review=0,
        effective_interceptions=15, fault_review_only=5, fault_errors=0, missed_faults=0,
    ) or paired.get("pairing_verified") is not True:
        reasons.append("paired_cd_gate_failed")
    reasons.extend(_check_group_e(report.get("group_e")))
    return tuple(reasons)
