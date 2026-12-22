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
    target_status: int = 504
    missing_match_count: int = 0
    extra_match_count: int = 0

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
            "target_status": self.target_status,
            "missing_match_count": self.missing_match_count,
            "extra_match_count": self.extra_match_count,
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
    resolved_fields = getattr(rec, "resolved_fields", {})
    req_val: str | int | None = None
    has_invalid_req = False
    resolved_value = resolved_fields.get("request") if isinstance(resolved_fields, Mapping) else None
    if resolved_value is not None:
        if _is_valid_request_id(resolved_value):
            req_val = resolved_value
        else:
            has_invalid_req = True
    else:
        for rkey in config.request_fields:
            if rkey in raw_fields:
                candidate_val = raw_fields[rkey]
                if _is_valid_request_id(candidate_val):
                    req_val = candidate_val
                else:
                    has_invalid_req = True
                break

    status_raw = resolved_fields.get("status", raw_fields.get(config.status_field)) if isinstance(resolved_fields, Mapping) else raw_fields.get(config.status_field)
    status = status_raw if type(status_raw) is int else None
    event_raw = resolved_fields.get("event", raw_fields.get(config.event_field)) if isinstance(resolved_fields, Mapping) else raw_fields.get(config.event_field)
    event = event_raw if type(event_raw) is str and event_raw != "" else None
    line_raw = resolved_fields.get("line", raw_fields.get(config.line_field)) if isinstance(resolved_fields, Mapping) else raw_fields.get(config.line_field)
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
    target_status: int = 504,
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
        if gw.status != target_status or not _is_valid_request_id(gw.request_value):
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


def _group_504_matches(
    rows: Sequence[_CanonicalRequestRow],
    *,
    scoped: bool,
    target_status: int,
) -> tuple[
    dict[tuple[Any, ...], int],
    dict[tuple[Any, ...], tuple[tuple[tuple[int, int], ...], tuple[tuple[int, int], ...]]],
]:
    """Count query matches by request/event group without materializing pairs."""
    gateway_by_key: dict[tuple[Any, ...], list[tuple[int, int]]] = {}
    app_by_group: dict[tuple[Any, ...], list[tuple[int, int]]] = {}
    for row in rows:
        if not _is_valid_request_id(row.request_value):
            continue
        key = (
            (row.scope, type(row.request_value), row.request_value)
            if scoped
            else (type(row.request_value), row.request_value)
        )
        if row.status == target_status:
            gateway_by_key.setdefault(key, []).append(row.pos)
        if row.event is not None and row.diag_line is not None:
            app_by_group.setdefault((key, row.event, row.diag_line), []).append(row.pos)

    counts: dict[tuple[Any, ...], int] = {}
    witnesses: dict[tuple[Any, ...], tuple[tuple[tuple[int, int], ...], tuple[tuple[int, int], ...]]] = {}
    for group, app_positions in app_by_group.items():
        key = group[:1][0]
        gateway_positions = gateway_by_key.get(key, ())
        if not gateway_positions:
            continue
        self_positions = len(set(gateway_positions).intersection(app_positions))
        counts[group] = len(gateway_positions) * len(app_positions) - self_positions
        witnesses[group] = (tuple(gateway_positions), tuple(app_positions))
    return counts, witnesses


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
    target_status: int = 504,
    missing_match_count: int = 0,
    extra_match_count: int = 0,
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
        target_status=target_status,
        missing_match_count=missing_match_count,
        extra_match_count=extra_match_count,
    )


def verify_request_correlation(
    sources: Sequence[Source],
    parsed_candidate: ParsedExternalCandidate,
    *,
    config: RequestJSONLConfig = DEFAULT_REQUEST_CONFIG,
    source_scopes: Mapping[int, str] | None = None,
    target_status: int = 504,
    max_correlation_pairs: int = 50000,
    source_adapted: Mapping[int, Any] | None = None,
) -> RequestVerificationResult:
    """Independently verify request alias bijection, diagnostic fields, and 504 query multiset."""
    if type(target_status) is not int or not 100 <= target_status <= 599:
        raise ValueError("invalid target status")
    if type(max_correlation_pairs) is not int or max_correlation_pairs < 0:
        raise ValueError("invalid correlation pair limit")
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
            target_status=target_status,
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
            target_status=target_status,
        )

    if parsed_candidate.envelope_format is None and not parsed_candidate.external_mapped:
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
            target_status=target_status,
        )

    scopes = source_scopes or {}
    orig_rows: list[_CanonicalRequestRow] = []
    source_review_issues: list[IssueRef] = []

    for src in req_sources:
        adapted = source_adapted.get(src.source_id) if source_adapted is not None else None
        if adapted is None:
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
                target_status=target_status,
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
    # Count eligible join pairs without expanding the Cartesian product first.
    def pair_total(rows, scoped):
        apps = Counter()
        app_positions = set()
        gateways = []
        for row in rows:
            if row.event is not None and row.diag_line is not None and _is_valid_request_id(row.request_value):
                key = ((row.scope, type(row.request_value), row.request_value) if scoped else (type(row.request_value), row.request_value))
                apps[key] += 1
                app_positions.add((key, row.pos))
            if row.status == target_status and _is_valid_request_id(row.request_value):
                key = ((row.scope, type(row.request_value), row.request_value) if scoped else (type(row.request_value), row.request_value))
                gateways.append((key, row.pos))
        return sum(apps.get(key, 0) - int((key, pos) in app_positions) for key, pos in gateways)

    total_pairs = pair_total(orig_rows, True) + pair_total(cand_rows, False)
    if total_pairs > max_correlation_pairs:
        issue = IssueRef(code="correlation_pair_limit_exceeded", section="utility", severity="review")
        if fail_issues:
            issues = tuple(fail_issues + [issue])
            return _build_result(status=SectionStatus.FAIL, issues=issues, reason_codes=tuple(i.code for i in issues), compared_records=len(common_positions), comparable_relations=comparable_relations, applicable_queries=0, original_match_count=0, candidate_match_count=0, target_status=target_status)
        return _build_result(status=SectionStatus.REVIEW, issues=(issue,), reason_codes=(issue.code,), compared_records=len(common_positions), comparable_relations=comparable_relations, applicable_queries=0, original_match_count=0, candidate_match_count=0, target_status=target_status)
    # Count the common case by grouped request/event keys. Duplicate candidate
    # positions are intentionally handled by the bounded legacy oracle below,
    # since alignment is already non-clean and exact multiplicity is required.
    if duplicate_cand_pos:
        orig_matches = _compute_504_multiset(orig_rows, scoped=True, target_status=target_status)
        cand_matches = _compute_504_multiset(cand_rows, scoped=False, target_status=target_status)
        orig_count = sum(orig_matches.values())
        cand_count = sum(cand_matches.values())
        grouped_shared_count = None
        orig_group_counts = cand_group_counts = None
        orig_group_witnesses = cand_group_witnesses = None
    else:
        orig_group_counts, orig_group_witnesses = _group_504_matches(
            orig_rows, scoped=True, target_status=target_status,
        )
        cand_group_counts, cand_group_witnesses = _group_504_matches(
            cand_rows, scoped=False, target_status=target_status,
        )
        orig_count = sum(orig_group_counts.values())
        cand_count = sum(cand_group_counts.values())
        shared_groups: dict[tuple[Any, ...], int] = {}
        gw_combo: dict[tuple[Any, ...], list[tuple[int, int]]] = {}
        app_combo: dict[tuple[Any, ...], list[tuple[int, int]]] = {}
        for pos in common_positions:
            orig = orig_by_pos[pos]
            cand = cand_by_pos[pos]
            if (
                _is_valid_request_id(orig.request_value)
                and orig.status == target_status
                and _is_valid_request_id(cand.request_value)
                and cand.status == target_status
            ):
                orig_key = (orig.scope, type(orig.request_value), orig.request_value)
                cand_key = (type(cand.request_value), cand.request_value)
                gw_combo.setdefault((orig_key, cand_key), []).append(pos)
            if (
                _is_valid_request_id(orig.request_value)
                and orig.event is not None
                and orig.diag_line is not None
                and _is_valid_request_id(cand.request_value)
                and cand.event == orig.event
                and cand.diag_line == orig.diag_line
            ):
                orig_key = (orig.scope, type(orig.request_value), orig.request_value)
                cand_key = (type(cand.request_value), cand.request_value)
                app_combo.setdefault((orig_key, cand_key, orig.event, orig.diag_line), []).append(pos)
        for group, app_positions in app_combo.items():
            orig_key, cand_key, event, diag_line = group
            gateway_positions = gw_combo.get((orig_key, cand_key), ())
            if not gateway_positions:
                continue
            combo_group = (orig_key, cand_key, event, diag_line)
            shared_groups[combo_group] = shared_groups.get(combo_group, 0) + (
                len(gateway_positions) * len(app_positions)
                - len(set(gateway_positions).intersection(app_positions))
            )
        grouped_shared_count = sum(shared_groups.values())

    if orig_count == 0:
        if cand_count > 0:
            fail_issues.append(
                IssueRef(
                    code="spurious_candidate_status_match" if target_status != 504 else "spurious_candidate_504_match",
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
                    code="query_status_emptied" if target_status != 504 else "query_504_emptied",
                        section="utility",
                        severity="fail",
                    )
                )
            elif grouped_shared_count != orig_count or grouped_shared_count != cand_count:
                code = "query_status_mismatch" if target_status != 504 else "query_504_mismatch"
                # Emit precise but bounded physical coordinates. A diagnostic line
                # is a source line number, not user-provided text or an identifier.
                issue_limit = 100
                issue_keys = {(i.code, i.source, i.record, i.line) for i in fail_issues}

                def append_mismatch_issue(pos):
                    line = orig_by_pos[pos].line_no if pos in orig_by_pos else None
                    issue = IssueRef(
                        code=code, section="utility", severity="fail",
                        source=pos[0], record=pos[1], line=line,
                    )
                    key = (issue.code, issue.source, issue.record, issue.line)
                    if key not in issue_keys and len(fail_issues) < issue_limit:
                        issue_keys.add(key)
                        fail_issues.append(issue)

                if orig_group_counts is None or cand_group_counts is None:
                    missing_pairs = orig_matches - cand_matches
                    extra_pairs = cand_matches - orig_matches
                    for (gateway_pos, app_pos, _event, _diag_line), count in (*missing_pairs.items(), *extra_pairs.items()):
                        for _ in range(min(count, issue_limit - len(fail_issues))):
                            if len(fail_issues) >= issue_limit:
                                break
                            append_mismatch_issue(gateway_pos)
                            if len(fail_issues) >= issue_limit:
                                break
                            append_mismatch_issue(app_pos)
                else:
                    shared_by_orig = {}
                    shared_by_cand = {}
                    for (orig_key, cand_key, event, diag_line), count in shared_groups.items():
                        shared_by_orig[(orig_key, event, diag_line)] = shared_by_orig.get((orig_key, event, diag_line), 0) + count
                        shared_by_cand[(cand_key, event, diag_line)] = shared_by_cand.get((cand_key, event, diag_line), 0) + count
                    for group, count in orig_group_counts.items():
                        if len(fail_issues) >= issue_limit:
                            break
                        missing = count - shared_by_orig.get(group, 0)
                        if missing > 0 and orig_group_witnesses is not None:
                            gateway_positions, app_positions = orig_group_witnesses[group]
                            _orig_key, event, diag_line = group
                            gateway_buckets = {}
                            app_buckets = {}
                            gateway_bucket_by_pos = {}
                            app_bucket_by_pos = {}
                            gateway_positions_set = set(gateway_positions)
                            app_positions_set = set(app_positions)
                            for pos in gateway_positions:
                                cand = cand_by_pos.get(pos)
                                bucket = (
                                    (type(cand.request_value), cand.request_value)
                                    if cand is not None
                                    and cand.status == target_status
                                    and _is_valid_request_id(cand.request_value)
                                    else None
                                )
                                gateway_bucket_by_pos[pos] = bucket
                                if bucket is not None:
                                    gateway_buckets.setdefault(bucket, set()).add(pos)
                            for pos in app_positions:
                                cand = cand_by_pos.get(pos)
                                bucket = (
                                    (type(cand.request_value), cand.request_value)
                                    if cand is not None
                                    and cand.event == event
                                    and cand.diag_line == diag_line
                                    and _is_valid_request_id(cand.request_value)
                                    else None
                                )
                                app_bucket_by_pos[pos] = bucket
                                if bucket is not None:
                                    app_buckets.setdefault(bucket, set()).add(pos)
                            for gateway_pos in gateway_positions:
                                if len(fail_issues) >= issue_limit:
                                    break
                                bucket = gateway_bucket_by_pos.get(gateway_pos)
                                actual_positions = app_buckets.get(bucket, ()) if bucket is not None else ()
                                expected = len(app_positions) - int(gateway_pos in app_positions_set)
                                actual = len(actual_positions) - int(gateway_pos in actual_positions)
                                if actual < expected:
                                    append_mismatch_issue(gateway_pos)
                            for app_pos in app_positions:
                                if len(fail_issues) >= issue_limit:
                                    break
                                bucket = app_bucket_by_pos.get(app_pos)
                                actual_positions = gateway_buckets.get(bucket, ()) if bucket is not None else ()
                                expected = len(gateway_positions) - int(app_pos in gateway_positions_set)
                                actual = len(actual_positions) - int(app_pos in actual_positions)
                                if actual < expected:
                                    append_mismatch_issue(app_pos)
                    for group, count in cand_group_counts.items():
                        if len(fail_issues) >= issue_limit:
                            break
                        extra = count - shared_by_cand.get(group, 0)
                        if extra > 0 and cand_group_witnesses is not None:
                            gateway_positions, app_positions = cand_group_witnesses[group]
                            _cand_key, event, diag_line = group
                            gateway_buckets = {}
                            app_buckets = {}
                            gateway_bucket_by_pos = {}
                            app_bucket_by_pos = {}
                            gateway_positions_set = set(gateway_positions)
                            app_positions_set = set(app_positions)
                            for pos in gateway_positions:
                                orig = orig_by_pos.get(pos)
                                bucket = (
                                    (orig.scope, type(orig.request_value), orig.request_value)
                                    if orig is not None
                                    and orig.status == target_status
                                    and _is_valid_request_id(orig.request_value)
                                    else None
                                )
                                gateway_bucket_by_pos[pos] = bucket
                                if bucket is not None:
                                    gateway_buckets.setdefault(bucket, set()).add(pos)
                            for pos in app_positions:
                                orig = orig_by_pos.get(pos)
                                bucket = (
                                    (orig.scope, type(orig.request_value), orig.request_value)
                                    if orig is not None
                                    and orig.event == event
                                    and orig.diag_line == diag_line
                                    and _is_valid_request_id(orig.request_value)
                                    else None
                                )
                                app_bucket_by_pos[pos] = bucket
                                if bucket is not None:
                                    app_buckets.setdefault(bucket, set()).add(pos)
                            for gateway_pos in gateway_positions:
                                if len(fail_issues) >= issue_limit:
                                    break
                                bucket = gateway_bucket_by_pos.get(gateway_pos)
                                actual_positions = app_buckets.get(bucket, ()) if bucket is not None else ()
                                expected = len(app_positions) - int(gateway_pos in app_positions_set)
                                actual = len(actual_positions) - int(gateway_pos in actual_positions)
                                if actual < expected:
                                    append_mismatch_issue(gateway_pos)
                            for app_pos in app_positions:
                                if len(fail_issues) >= issue_limit:
                                    break
                                bucket = app_bucket_by_pos.get(app_pos)
                                actual_positions = gateway_buckets.get(bucket, ()) if bucket is not None else ()
                                expected = len(gateway_positions) - int(app_pos in gateway_positions_set)
                                actual = len(actual_positions) - int(app_pos in actual_positions)
                                if actual < expected:
                                    append_mismatch_issue(app_pos)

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
        target_status=target_status,
        missing_match_count=(
            (orig_count - grouped_shared_count) if grouped_shared_count is not None
            else sum((orig_matches - cand_matches).values())
        ),
        extra_match_count=(
            (cand_count - grouped_shared_count) if grouped_shared_count is not None
            else sum((cand_matches - orig_matches).values())
        ),
    )
