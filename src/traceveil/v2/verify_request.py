"""Independent cross-file request correlation verifier (V2-03-07).

Design invariants:
- Builds canonical views independently from original ``REQUEST_JSONL`` ``Source``
  inputs (via ``adapt_jsonl_source``) and final parsed candidate records
  (``ParsedExternalCandidate`` from V2-03-05) without ever reading any generator
  mapping table or renderer state.
- Verifies strict scoped bidirectional alias bijection (catching merges, splits,
  cross-scope collisions, and strict type collisions such as int vs str).
- Verifies exact preservation of diagnostic fields (``status``, ``event``,
  ``line``) on aligned records.
- Evaluates an independent 504 query multiset keyed by physical record positions
  ``((gateway_source, gateway_record), (app_source, app_record), event, line)``
  so equal-count mismatches and position shifts always fail.
- Returns ``SectionStatus.REVIEW`` when original sources contain no valid 504
  query results or when candidate records cannot be aligned cleanly without any
  confirmed failure; returns ``SectionStatus.FAIL`` when original sources have
  valid answers, records are aligned, and output answers are emptied or altered.
"""

from __future__ import annotations

from collections import Counter
from dataclasses import dataclass
from typing import Any, Mapping, Sequence

from .adapter_jsonl import (
    DEFAULT_REQUEST_CONFIG,
    RequestJSONLConfig,
    adapt_jsonl_source,
)
from .candidate_parser import ParsedCandidateRecord, ParsedExternalCandidate
from .contracts import (
    ExitCode,
    InputKind,
    IssueRef,
    RecordKind,
    SectionResult,
    SectionStatus,
    Source,
)

_REQUEST_RECORD_KINDS: frozenset[str] = frozenset(
    {
        str(RecordKind.REQUEST_GATEWAY),
        str(RecordKind.REQUEST_APP),
        str(RecordKind.REQUEST_RECORD),
    }
)


@dataclass(frozen=True, slots=True)
class _CanonicalRequestRow:
    source: int
    record: int
    line_no: int
    scope: str
    request_value: str | int | None
    has_invalid_request: bool
    status: int | None
    event: str | None
    diag_line: int | None

    @property
    def pos(self) -> tuple[int, int]:
        return (self.source, self.record)


@dataclass(frozen=True, slots=True)
class RequestVerificationResult:
    """Public-safe result of independent request-correlation verification."""

    section: SectionResult
    issues: tuple[IssueRef, ...]
    compared_records: int
    comparable_relations: int
    applicable_queries: int
    original_match_count: int
    candidate_match_count: int

    @property
    def status(self) -> SectionStatus:
        return self.section.status

    @property
    def exit_code(self) -> int:
        if self.section.status is SectionStatus.ERROR:
            return int(ExitCode.ERROR)
        if self.section.status is SectionStatus.FAIL:
            return int(ExitCode.FAIL)
        if self.section.status is SectionStatus.REVIEW:
            return int(ExitCode.REVIEW)
        return int(ExitCode.PASS)

    def to_public_dict(self) -> dict[str, Any]:
        return {
            "section": self.section.to_public_dict(),
            "compared_records": self.compared_records,
            "comparable_relations": self.comparable_relations,
            "applicable_queries": self.applicable_queries,
            "original_match_count": self.original_match_count,
            "candidate_match_count": self.candidate_match_count,
            "issues": [issue.to_public_dict() for issue in self.issues],
        }


def _is_valid_request_id(value: Any) -> bool:
    return type(value) in (str, int) and value != ""


def _extract_orig_row(
    rec: Any,
    *,
    scope: str,
    config: RequestJSONLConfig,
) -> _CanonicalRequestRow:
    raw_fields = rec.raw_fields
    req_val: str | int | None = None
    has_invalid_req = False
    for rkey in config.request_fields:
        if rkey in raw_fields:
            candidate_val = raw_fields[rkey]
            if _is_valid_request_id(candidate_val):
                req_val = candidate_val
            else:
                has_invalid_req = True
            break

    status_raw = raw_fields.get(config.status_field)
    status = status_raw if type(status_raw) is int else None
    event_raw = raw_fields.get(config.event_field)
    event = event_raw if type(event_raw) is str and event_raw != "" else None
    line_raw = raw_fields.get(config.line_field)
    diag_line = line_raw if type(line_raw) is int and line_raw >= 1 else None

    return _CanonicalRequestRow(
        source=rec.location.source,
        record=rec.location.record,
        line_no=rec.location.line or rec.location.record,
        scope=scope,
        request_value=req_val,
        has_invalid_request=has_invalid_req,
        status=status,
        event=event,
        diag_line=diag_line,
    )


def _extract_cand_row(rec: ParsedCandidateRecord) -> _CanonicalRequestRow:
    fields = rec.fields
    req_raw = fields.get("request")
    req_val: str | int | None = req_raw if _is_valid_request_id(req_raw) else None
    has_invalid_req = "request" in fields and req_val is None

    status_raw = fields.get("status")
    status = status_raw if type(status_raw) is int else None
    event_raw = fields.get("event")
    event = event_raw if type(event_raw) is str and event_raw != "" else None
    line_raw = fields.get("line")
    diag_line = line_raw if type(line_raw) is int and line_raw >= 1 else None

    return _CanonicalRequestRow(
        source=rec.source,
        record=rec.record,
        line_no=rec.line_number,
        scope="candidate",
        request_value=req_val,
        has_invalid_request=has_invalid_req,
        status=status,
        event=event,
        diag_line=diag_line,
    )


def _compute_504_multiset(
    rows: Sequence[_CanonicalRequestRow],
    *,
    scoped: bool,
) -> Counter[tuple[tuple[int, int], tuple[int, int], str, int]]:
    """Compute exact 504 join multiset keyed by physical (source, record) positions in O(G + A)."""
    matches: Counter[tuple[tuple[int, int], tuple[int, int], str, int]] = Counter()
    apps_by_key: dict[tuple[Any, ...], list[_CanonicalRequestRow]] = {}
    for row in rows:
        if (
            row.event is not None
            and row.diag_line is not None
            and _is_valid_request_id(row.request_value)
        ):
            key = (
                (row.scope, type(row.request_value), row.request_value)
                if scoped
                else (type(row.request_value), row.request_value)
            )
            apps_by_key.setdefault(key, []).append(row)

    for gw in rows:
        if gw.status != 504 or not _is_valid_request_id(gw.request_value):
            continue
        key = (
            (gw.scope, type(gw.request_value), gw.request_value)
            if scoped
            else (type(gw.request_value), gw.request_value)
        )
        for app in apps_by_key.get(key, ()):
            if gw.pos == app.pos:
                continue
            matches[(gw.pos, app.pos, app.event, app.diag_line)] += 1
    return matches


def _build_result(
    *,
    status: SectionStatus,
    issues: Sequence[IssueRef],
    reason_codes: Sequence[str],
    compared_records: int,
    comparable_relations: int,
    applicable_queries: int,
    original_match_count: int,
    candidate_match_count: int,
) -> RequestVerificationResult:
    dedup_reasons = tuple(dict.fromkeys(reason_codes))
    return RequestVerificationResult(
        section=SectionResult(
            name="utility",
            status=status,
            reason_codes=dedup_reasons,
            checked_count=compared_records,
            issue_count=len(issues),
        ),
        issues=tuple(issues),
        compared_records=compared_records,
        comparable_relations=comparable_relations,
        applicable_queries=applicable_queries,
        original_match_count=original_match_count,
        candidate_match_count=candidate_match_count,
    )


def verify_request_correlation(
    sources: Sequence[Source],
    parsed_candidate: ParsedExternalCandidate,
    *,
    config: RequestJSONLConfig = DEFAULT_REQUEST_CONFIG,
    source_scopes: Mapping[int, str] | None = None,
) -> RequestVerificationResult:
    """Independently verify request alias bijection, diagnostic fields, and 504 query multiset."""
    req_sources = [src for src in sources if src.declared_kind is InputKind.REQUEST_JSONL]
    if not req_sources:
        return _build_result(
            status=SectionStatus.NA,
            issues=(),
            reason_codes=("request_verification_not_applicable",),
            compared_records=0,
            comparable_relations=0,
            applicable_queries=0,
            original_match_count=0,
            candidate_match_count=0,
        )

    if parsed_candidate.status is SectionStatus.ERROR:
        issue = IssueRef(code="candidate_unreadable", section="utility", severity="error")
        return _build_result(
            status=SectionStatus.ERROR,
            issues=(issue,),
            reason_codes=("candidate_unreadable",),
            compared_records=0,
            comparable_relations=0,
            applicable_queries=0,
            original_match_count=0,
            candidate_match_count=0,
        )

    if parsed_candidate.envelope_format is None:
        issue = IssueRef(code="unsupported_candidate_format", section="utility", severity="review")
        return _build_result(
            status=SectionStatus.REVIEW,
            issues=(issue,),
            reason_codes=("unsupported_candidate_format",),
            compared_records=0,
            comparable_relations=0,
            applicable_queries=0,
            original_match_count=0,
            candidate_match_count=0,
        )

    scopes = source_scopes or {}
    orig_rows: list[_CanonicalRequestRow] = []
    source_review_issues: list[IssueRef] = []

    for src in req_sources:
        adapted = adapt_jsonl_source(src, config=config)
        if adapted.status is SectionStatus.ERROR:
            return _build_result(
                status=SectionStatus.ERROR,
                issues=adapted.issues,
                reason_codes=tuple(i.code for i in adapted.issues) or ("source_unreadable",),
                compared_records=0,
                comparable_relations=0,
                applicable_queries=0,
                original_match_count=0,
                candidate_match_count=0,
            )
        if adapted.status is SectionStatus.REVIEW:
            source_review_issues.extend(adapted.issues)
        scope = scopes.get(src.source_id, "shared")
        for rec in adapted.records:
            orig_rows.append(_extract_orig_row(rec, scope=scope, config=config))

    req_source_ids = {src.source_id for src in req_sources}
    cand_rows: list[_CanonicalRequestRow] = [
        _extract_cand_row(rec)
        for rec in parsed_candidate.records
        if rec.kind in _REQUEST_RECORD_KINDS and rec.source in req_source_ids
    ]

    orig_by_pos: dict[tuple[int, int], _CanonicalRequestRow] = {row.pos: row for row in orig_rows}
    cand_by_pos: dict[tuple[int, int], _CanonicalRequestRow] = {}
    duplicate_cand_pos = False
    for row in cand_rows:
        if row.pos in cand_by_pos:
            duplicate_cand_pos = True
        else:
            cand_by_pos[row.pos] = row

    orig_positions = set(orig_by_pos)
    cand_positions = set(cand_by_pos)
    common_positions = sorted(orig_positions & cand_positions)

    alignment_review_codes = {"duplicate_position", "unsorted_records", "missing_expected_record", "unexpected_record_position"}
    candidate_alignment_clean = (
        not duplicate_cand_pos
        and orig_positions == cand_positions
        and not parsed_candidate.missing_positions
        and not parsed_candidate.unexpected_positions
        and not (set(parsed_candidate.reason_codes) & alignment_review_codes)
    )

    fail_issues: list[IssueRef] = []
    review_issues: list[IssueRef] = list(source_review_issues)

    if not candidate_alignment_clean:
        review_issues.append(
            IssueRef(
                code="record_alignment_incomplete",
                section="utility",
                severity="review",
            )
        )

    # 1. Verify diagnostic fields and strict scoped bidirectional alias bijection on aligned records.
    fwd_map: dict[tuple[str, type, Any], tuple[type, Any]] = {}
    rev_map: dict[tuple[type, Any], tuple[str, type, Any]] = {}
    comparable_relations = 0

    for pos in common_positions:
        orig = orig_by_pos[pos]
        cand = cand_by_pos[pos]

        # Diagnostic fields must match in strict type and value.
        if (
            type(orig.status) is not type(cand.status)
            or orig.status != cand.status
            or type(orig.event) is not type(cand.event)
            or orig.event != cand.event
            or type(orig.diag_line) is not type(cand.diag_line)
            or orig.diag_line != cand.diag_line
        ):
            fail_issues.append(
                IssueRef(
                    code="diagnostic_field_mismatch",
                    section="utility",
                    severity="fail",
                    source=orig.source,
                    record=orig.record,
                    line=orig.line_no,
                )
            )

        # Request identifier bijection check.
        if orig.request_value is not None and cand.request_value is None:
            fail_issues.append(
                IssueRef(
                    code="missing_candidate_request_id",
                    section="utility",
                    severity="fail",
                    source=orig.source,
                    record=orig.record,
                    line=orig.line_no,
                )
            )
        elif orig.request_value is None and cand.request_value is not None:
            fail_issues.append(
                IssueRef(
                    code="unexpected_candidate_request_id",
                    section="utility",
                    severity="fail",
                    source=orig.source,
                    record=orig.record,
                    line=orig.line_no,
                )
            )
        elif orig.request_value is not None and cand.request_value is not None:
            comparable_relations += 1
            orig_key = (orig.scope, type(orig.request_value), orig.request_value)
            cand_key = (type(cand.request_value), cand.request_value)

            prev_cand = fwd_map.get(orig_key)
            if prev_cand is None:
                fwd_map[orig_key] = cand_key
            elif prev_cand != cand_key:
                fail_issues.append(
                    IssueRef(
                        code="alias_split",
                        section="utility",
                        severity="fail",
                        source=orig.source,
                        record=orig.record,
                        line=orig.line_no,
                    )
                )

            prev_orig = rev_map.get(cand_key)
            if prev_orig is None:
                rev_map[cand_key] = orig_key
            elif prev_orig != orig_key:
                fail_issues.append(
                    IssueRef(
                        code="alias_merge",
                        section="utility",
                        severity="fail",
                        source=orig.source,
                        record=orig.record,
                        line=orig.line_no,
                    )
                )

    # 2. Evaluate independent 504 query multisets (original uses explicit scopes; candidate uses aliases only).
    orig_matches = _compute_504_multiset(orig_rows, scoped=True)
    cand_matches = _compute_504_multiset(cand_rows, scoped=False)
    orig_count = sum(orig_matches.values())
    cand_count = sum(cand_matches.values())

    if orig_count == 0:
        if cand_count > 0:
            fail_issues.append(
                IssueRef(
                    code="spurious_candidate_504_match",
                    section="utility",
                    severity="fail",
                )
            )
        else:
            review_issues.append(
                IssueRef(
                    code="no_valid_original_query_results",
                    section="utility",
                    severity="review",
                )
            )
        applicable_queries = 0
    else:
        applicable_queries = 1
        if candidate_alignment_clean:
            if cand_count == 0:
                fail_issues.append(
                    IssueRef(
                        code="query_504_emptied",
                        section="utility",
                        severity="fail",
                    )
                )
            elif orig_matches != cand_matches:
                fail_issues.append(
                    IssueRef(
                        code="query_504_mismatch",
                        section="utility",
                        severity="fail",
                    )
                )

    all_issues = fail_issues + review_issues
    if fail_issues:
        status = SectionStatus.FAIL
        reasons = tuple(i.code for i in fail_issues) + tuple(i.code for i in review_issues)
    elif review_issues:
        status = SectionStatus.REVIEW
        reasons = tuple(i.code for i in review_issues)
    else:
        status = SectionStatus.PASS
        reasons = ("request_correlation_verified",)

    return _build_result(
        status=status,
        issues=all_issues,
        reason_codes=reasons,
        compared_records=len(common_positions),
        comparable_relations=comparable_relations,
        applicable_queries=applicable_queries,
        original_match_count=orig_count,
        candidate_match_count=cand_count,
    )
