"""Pure aggregation of privacy, utility and coverage results."""

from .contracts import (
    AuditReport, ContractError, CoverageMetrics, IssueRef, REPORT_FORMAT, REPORT_FORMAT_V2, SectionResult,
    SectionStatus,
)


def safe_error_payload(_error):
    """Return a fixed public error without inspecting exception text or fields."""
    return {"error": {"code": "internal_error"}}


def _issue_sort_key(issue):
    span = issue.span
    return (
        issue.section, issue.code, issue.severity,
        issue.source or 0, issue.record or 0, issue.line or 0,
        span.start if span else -1, span.end if span else -1,
        str(issue.category) if issue.category else "",
        issue.rule_id or "",
    )


def _visible_issues(ordered, limit):
    """Keep distinct diagnostics visible before filling the budget with repeated locations."""
    if not limit or len(ordered) <= limit:
        return ordered[:limit]
    first = {}
    for index, issue in enumerate(ordered):
        first.setdefault((issue.severity, issue.section, issue.code), index)
    priority = {"error": 0, "fail": 1, "review": 2, "info": 3}
    selected = set(sorted(first.values(), key=lambda i: priority[ordered[i].severity])[:limit])
    for index in range(limit):
        if len(selected) == limit:
            break
        selected.add(index)
    return tuple(ordered[i] for i in sorted(selected))


def _with_coverage_guards(coverage, metrics, existing_issues):
    required = []
    if metrics.uncovered_segments > 0:
        required.append(("uncovered_segments_present", "uncovered"))
    if metrics.source_count == 0 or metrics.parsed_records == 0:
        required.append(("no_evidence", "empty"))
    if not required:
        return coverage, ()

    reasons = set(coverage.reason_codes)
    status = coverage.status
    issue_count = coverage.issue_count
    generated_issues = []
    represented = (
        set(coverage.reason_codes)
        | {issue.code for issue in existing_issues if issue.section == "coverage"}
    )
    guard_codes = {code for code, _reason in required}
    issue_count = max(issue_count, len(guard_codes & represented))
    for code, _reason in required:
        reasons.add(code)
        has_issue = any(issue.section == "coverage" and issue.code == code for issue in existing_issues)
        if not has_issue:
            generated_issues.append(IssueRef(code=code, section="coverage", severity="review"))
        if code not in represented:
            issue_count += 1
    if status in (SectionStatus.PASS, SectionStatus.NA):
        status = SectionStatus.REVIEW
    return (
        SectionResult(
            "coverage", status, tuple(sorted(reasons)),
            checked_count=coverage.checked_count, issue_count=issue_count,
        ),
        tuple(generated_issues),
    )


def build_audit_report(
    privacy,
    utility,
    coverage,
    metrics,
    *,
    issues=(),
    max_issues=100,
    mode="prepare",
    profile="mixed",
    synthetic_demo=False,
    query_summary=None,
):
    """Combine the three independent sections under canonical exit precedence.

    The report's issue_count is the full sum of section issue counts (at least
    the supplied issue detail count). max_issues limits only the sorted public
    detail list. Coverage facts that invalidate a nominal pass add fixed,
    location-free review codes and cannot produce exit 0.
    """
    if type(max_issues) is not int or max_issues < 0:
        raise ContractError("invalid_max_issues")
    if not isinstance(privacy, SectionResult) or privacy.name != "privacy":
        raise ContractError("invalid_section_result")
    if not isinstance(utility, SectionResult) or utility.name != "utility":
        raise ContractError("invalid_section_result")
    if not isinstance(coverage, SectionResult) or coverage.name != "coverage":
        raise ContractError("invalid_section_result")
    if not isinstance(metrics, CoverageMetrics):
        raise ContractError("invalid_coverage_metrics")
    if type(issues) not in (list, tuple) or any(not isinstance(issue, IssueRef) for issue in issues):
        raise ContractError("invalid_issue")

    coverage, guard_issues = _with_coverage_guards(coverage, metrics, tuple(issues))
    all_issues = tuple(sorted(tuple(issues) + guard_issues, key=_issue_sort_key))
    section_count = privacy.issue_count + utility.issue_count + coverage.issue_count
    total = max(section_count, len(all_issues))
    visible = _visible_issues(all_issues, max_issues)
    return AuditReport(
        mode=mode,
        profile=profile,
        privacy=privacy,
        utility=utility,
        coverage=coverage,
        metrics=metrics,
        issues=visible,
        issue_count=total,
        limited=total > len(visible),
        synthetic_demo=synthetic_demo,
        query_summary=query_summary,
        format=REPORT_FORMAT_V2 if query_summary is not None else REPORT_FORMAT,
        version=2 if query_summary is not None else 1,
    )
