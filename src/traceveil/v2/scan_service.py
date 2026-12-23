"""Read-only scan service that composes existing adapters and detectors."""

from .adapter_jsonl import AdapterResult, adapt_jsonl_source
from .adapter_terminal import parse_terminal_source
from .adapter_traceback import parse_python_traceback
from .contracts import (
    AuditReport, CoverageMetrics, Finding, IssueRef, SectionResult, SectionStatus,
    Source,
)
from .detect_entities import detect_entities_in_record, detect_entities_in_source
from .detect_secrets import (
    detect_high_risk_in_record, detect_high_risk_in_source,
)
from .reporting import build_audit_report


_REQUEST_FIELDS = frozenset({"request_id", "req"})
_REQUEST_KNOWN_FIELDS = frozenset({"request_id", "req", "status", "event", "line", "id"})


def _finding_issue(finding: Finding) -> IssueRef:
    category = finding.category.value
    return IssueRef(
        code=f"risk_{category}",
        section="privacy",
        severity="fail" if finding.confidence.value == "confirmed" else "review",
        source=finding.location.source,
        record=finding.location.record,
        line=finding.location.line,
        span=finding.location.span,
        category=finding.category,
        rule_id=finding.rule_id,
    )


def _finding_section(findings: tuple[Finding, ...]) -> SectionResult:
    if not findings:
        return SectionResult("privacy", SectionStatus.PASS, ("no_risks_detected",), 0, 0)
    confirmed = any(f.confidence.value == "confirmed" for f in findings)
    status = SectionStatus.FAIL if confirmed else SectionStatus.REVIEW
    codes = tuple(sorted({f"risk_{f.category.value}" for f in findings}))
    return SectionResult("privacy", status, codes, len(findings), len(findings))


def _summary_issues(findings: tuple[Finding, ...]) -> tuple[IssueRef, ...]:
    return tuple(_finding_issue(finding) for finding in findings)


def unsupported_input_report() -> AuditReport:
    issue = IssueRef(
        code="unsupported_input_kind", section="utility", severity="review",
    )
    return build_audit_report(
        SectionResult("privacy", SectionStatus.NA),
        SectionResult("utility", SectionStatus.REVIEW, ("unsupported_input_kind",), 0, 1),
        SectionResult("coverage", SectionStatus.REVIEW, ("unsupported_input_kind",), 0, 1),
        CoverageMetrics(0, 0, 0, 0, 0, 0),
        issues=(issue,),
        mode="scan",
        profile="mixed",
    )


def _plain_text_findings(source: Source) -> tuple[Finding, ...]:
    return tuple(detect_entities_in_source(source)) + tuple(detect_high_risk_in_source(source))


def _request_findings(source: Source, parsed: AdapterResult) -> tuple[Finding, ...]:
    if not parsed.records:
        # Scan the selected bytes independently even when JSON parsing failed.
        return _plain_text_findings(source)
    findings = []
    for record in parsed.records:
        findings.extend(detect_entities_in_record(
            record.raw_fields, record.raw_text,
            source=record.location.source, record=record.location.record,
            line=record.location.line, request_fields=_REQUEST_FIELDS,
        ))
        findings.extend(detect_high_risk_in_record(
            record.raw_fields, record.raw_text,
            source=record.location.source, record=record.location.record,
            line=record.location.line,
        ))
    return tuple(findings)


def scan_source(source: Source) -> AuditReport:
    """Scan one explicitly ingested source; never writes or returns raw values."""
    if not isinstance(source, Source):
        raise ValueError("invalid_source")
    kind = source.declared_kind
    if kind.value == "request_jsonl":
        parsed = adapt_jsonl_source(source)
        findings = _request_findings(source, parsed)
        utility = parsed.result
        parser_issues = parsed.issues
        records = parsed.records
        parsed_count = len(records)
        unknown_count = sum(
            1 for record in records for key in record.raw_fields
            if key not in _REQUEST_KNOWN_FIELDS
        )
        uncovered_count = unknown_count
        coverage_issues = ()
        if unknown_count:
            coverage_issues = (
                IssueRef(
                    code="unmodeled_fields", section="coverage", severity="review",
                    source=source.source_id,
                ),
            )
        coverage_status = SectionStatus.REVIEW if unknown_count else (
            SectionStatus.PASS if parsed_count else SectionStatus.REVIEW
        )
        coverage = SectionResult(
            "coverage", coverage_status,
            ("unmodeled_fields",) if unknown_count else (
                ("records_parsed",) if parsed_count else ("no_records",)
            ),
            parsed_count, len(coverage_issues),
        )
        issues = tuple(parser_issues) + coverage_issues
        profile = "request"
    elif kind.value == "python_traceback":
        parsed = parse_python_traceback(source)
        findings = _plain_text_findings(source)
        records = parsed.records
        parsed_count = len(records)
        uncovered_count = len(parsed.pending_segments)
        utility_status = SectionStatus.PASS if records else SectionStatus.REVIEW
        utility_codes = ("traceback_parsed",) if records else ("no_traceback_records",)
        utility = SectionResult("utility", utility_status, utility_codes, parsed_count, 0)
        coverage_status = parsed.status
        if uncovered_count and coverage_status is SectionStatus.PASS:
            coverage_status = SectionStatus.REVIEW
        coverage_codes = parsed.reason_codes if parsed.issues else (
            ("pending_segments",) if uncovered_count else ("traceback_covered",)
        )
        coverage = SectionResult(
            "coverage", coverage_status, tuple(dict.fromkeys(coverage_codes)),
            parsed_count, len(parsed.issues),
        )
        issues = tuple(parsed.issues)
        profile = "traceback"
    elif kind.value == "terminal_text":
        parsed = parse_terminal_source(source)
        findings = _plain_text_findings(source)
        records = parsed.records
        parsed_count = len(records)
        uncovered_count = len(parsed.uncovered_segments)
        utility_status = SectionStatus.PASS if parsed.diagnostic_field_count else SectionStatus.REVIEW
        utility_codes = ("diagnostics_parsed",) if parsed.diagnostic_field_count else ("no_supported_diagnostics",)
        utility = SectionResult(
            "utility", utility_status, utility_codes,
            parsed.diagnostic_field_count, 0,
        )
        coverage_status = parsed.status
        coverage = SectionResult(
            "coverage", coverage_status, parsed.reason_codes,
            parsed_count, len(parsed.issues),
        )
        issues = tuple(parsed.issues)
        profile = "terminal"
    else:
        return unsupported_input_report()

    privacy = _finding_section(findings)
    issues = _summary_issues(findings) + tuple(issues)
    metrics = CoverageMetrics(
        source_count=1,
        parsed_records=parsed_count,
        effective_entities=len(findings),
        comparable_links=0,
        uncovered_segments=uncovered_count,
        applicable_queries=0,
    )
    return build_audit_report(
        privacy, utility, coverage, metrics, issues=issues, max_issues=100,
        mode="scan", profile=profile,
    )
