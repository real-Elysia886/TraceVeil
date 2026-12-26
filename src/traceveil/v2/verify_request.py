"""Verify scoped request aliases and status-query answers from source and candidate records."""

from __future__ import annotations

from collections import Counter, defaultdict
from collections.abc import Iterable, Iterator, Mapping, Sequence
from dataclasses import dataclass, replace
from itertools import chain
from typing import Any, NamedTuple

from .adapter_jsonl import (
    DEFAULT_REQUEST_CONFIG,
    AdapterResult,
    RequestJSONLConfig,
    adapt_jsonl_source,
)
from .candidate_parser import ParsedCandidateRecord, ParsedExternalCandidate
from .contracts import (
    ExitCode,
    InputKind,
    IssueRef,
    Record,
    RecordKind,
    SectionResult,
    SectionStatus,
    Source,
)
from .detect_entities import is_request_identifier
from .query_guidance import HTTP_ID_GAPS

_REQUEST_RECORD_KINDS = frozenset({
    RecordKind.REQUEST_GATEWAY, RecordKind.REQUEST_APP, RecordKind.REQUEST_RECORD,
})
_ALIGNMENT_ISSUES = frozenset({
    "duplicate_position", "unsorted_records", "missing_expected_record", "unexpected_record_position",
})
_MISMATCH_ISSUE_LIMIT = 100

_Position = tuple[int, int]
_RequestKey = tuple[str | None, str | int]


@dataclass(frozen=True, slots=True)
class _CanonicalRequestRow:
    pos: _Position
    line_no: int
    key: _RequestKey | None
    status: int | None
    event: str | None
    diag_line: int | None
    placeholder: bool = False

    @property
    def is_app(self) -> bool:
        return self.event is not None and self.diag_line is not None

    def failure(self, code: str) -> IssueRef:
        return IssueRef(code, "utility", "fail", *self.pos, self.line_no)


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


def _canonical_row(
    pos: _Position,
    line_no: int,
    scope: str | None,
    request: Any,
    status: Any,
    event: Any,
    line: Any,
) -> _CanonicalRequestRow:
    key = (scope, request) if is_request_identifier(request) else None
    return _CanonicalRequestRow(
        pos,
        line_no,
        key,
        status if type(status) is int else None,
        event if type(event) is str and event else None,
        line if type(line) is int and line >= 1 else None,
        placeholder=key is None and type(request) is str and request != "",
    )


def _extract_orig_row(
    rec: Record, *, scope: str, config: RequestJSONLConfig,
) -> _CanonicalRequestRow:
    # The adapter already applied config. A missing binding includes ambiguous
    # literal/dotted paths. Never pick one of the raw fields by iteration order.
    resolved = rec.resolved_fields
    request = resolved.get("request")
    loc = rec.location
    return _canonical_row(
        (loc.source, loc.record), loc.line or loc.record, scope, request,
        resolved.get("status"), resolved.get("event"), resolved.get("line"),
    )


def _extract_cand_row(rec: ParsedCandidateRecord) -> _CanonicalRequestRow:
    fields = rec.fields
    # Candidate aliases must stand on their own across all source scopes.
    return _canonical_row(
        rec.position_key, rec.line_number, None, fields.get("request"),
        fields.get("status"), fields.get("event"), fields.get("line"),
    )


_AlignedPair = tuple[_CanonicalRequestRow, _CanonicalRequestRow]


def _comparable_candidates(
    originals: Sequence[_CanonicalRequestRow], candidates: Sequence[_CanonicalRequestRow], target_status: int,
) -> Sequence[_CanonicalRequestRow]:
    """Do not invent joins from facts missing in the current source snapshot.

    Only ignore values that require REVIEW independently. Preserve every
    available field, including the other half of an incomplete diagnosis.
    """
    missing = {row.pos: row for row in originals if row.key is None or
               (row.event is None) != (row.diag_line is None)}
    if not missing:
        return candidates
    targets = {r.key for r in originals if r.status == target_status}
    compared = []
    for candidate in candidates:
        row = missing.get(candidate.pos)
        if row is not None:
            if row.key is None:
                candidate = replace(candidate, key=None)
            if row.key is None or row.key in targets:
                if row.event is None and row.diag_line is not None:
                    candidate = replace(candidate, event=None)
                if row.diag_line is None and row.event is not None:
                    candidate = replace(candidate, diag_line=None)
        compared.append(candidate)
    return compared


def _compare_records(aligned: Sequence[_AlignedPair], failures: list[IssueRef]) -> int:
    forward: dict[_RequestKey, _RequestKey] = {}
    reverse: dict[_RequestKey, _RequestKey] = {}
    comparable = 0
    for original, candidate in aligned:
        if (
            original.status != candidate.status
            or original.event != candidate.event
            or original.diag_line != candidate.diag_line
        ):
            failures.append(original.failure("diagnostic_field_mismatch"))

        if original.key is None:
            continue
        if candidate.key is None:
            failures.append(original.failure("missing_candidate_request_id"))
            continue

        comparable += 1
        if forward.setdefault(original.key, candidate.key) != candidate.key:
            failures.append(original.failure("alias_split"))
        if reverse.setdefault(candidate.key, original.key) != original.key:
            failures.append(original.failure("alias_merge"))
    return comparable


def _pair_count(rows: Sequence[_CanonicalRequestRow], target_status: int) -> int:
    """Count distinct-position joins, including the multiplicity of duplicate records."""
    gateways = Counter()
    at_position = Counter()
    for row in rows:
        if row.key is not None and row.status == target_status:
            gateways[row.key] += 1
            at_position[row.key, row.pos] += 1
    return sum(
        gateways[row.key] - at_position[row.key, row.pos]
        for row in rows if row.key is not None and row.is_app
    )


def _source_gap(rows: Sequence[_CanonicalRequestRow], target_status: int) -> IssueRef | None:
    """Each targeted original needs a complete match at another physical position."""
    complete = Counter()
    incomplete = {}
    for row in rows:
        if row.placeholder:
            return IssueRef("query_placeholder_request_id", "utility", "review", *row.pos, row.line_no)
        if row.key is None:
            continue
        if row.is_app:
            complete[row.key] += 1
        elif row.event is not None or row.diag_line is not None:
            incomplete.setdefault(row.key, row)
    for row in rows:
        if row.key is None or row.status != target_status:
            continue
        if row.key in incomplete:
            app = incomplete[row.key]
            return IssueRef("query_incomplete_event", "utility", "review", *app.pos, app.line_no)
        if complete[row.key] <= int(row.is_app):
            return IssueRef("query_unmatched_request", "utility", "review", *row.pos, row.line_no)
    return None


def _compute_504_multiset(
    rows: Sequence[_CanonicalRequestRow], *, scoped: bool, target_status: int = 504,
) -> Counter[tuple[_Position, _Position, str, int]]:
    """Exact answer multiset for bounded joins with duplicate candidate positions."""
    gateways = Counter()
    apps = defaultdict(Counter)
    for row in rows:
        if row.key is None:
            continue
        key = row.key if scoped else row.key[1]
        if row.status == target_status:
            gateways[key, row.pos] += 1
        if row.is_app:
            apps[key][row.pos, row.event, row.diag_line] += 1

    answers = Counter()
    for (key, gateway), count in gateways.items():
        for (app, event, line), multiplicity in apps[key].items():
            if gateway != app:
                answers[gateway, app, event, line] += count * multiplicity
    return answers


def _shared_pair_count(aligned: Sequence[_AlignedPair], target_status: int) -> int:
    """A pair survives only if both physical endpoints join on both sides."""
    gateways = Counter()
    apps = Counter()
    self_pairs = 0
    for original, candidate in aligned:
        if original.key is None or candidate.key is None:
            continue
        key = original.key, candidate.key
        is_gateway = original.status == candidate.status == target_status
        if is_gateway:
            gateways[key] += 1
        if (
            original.is_app
            and original.event == candidate.event
            and original.diag_line == candidate.diag_line
        ):
            apps[key] += 1
            if is_gateway:
                self_pairs += 1
    return sum(count * gateways[key] for key, count in apps.items()) - self_pairs


class _MatchCounts(NamedTuple):
    original: int = 0
    candidate: int = 0
    shared: int = 0


def _query_counts(
    originals: Sequence[_CanonicalRequestRow],
    candidates: Sequence[_CanonicalRequestRow],
    aligned: Sequence[_AlignedPair],
    duplicate_positions: bool,
    target_status: int,
    pair_limit: int,
) -> _MatchCounts | None:
    original = _pair_count(originals, target_status)
    candidate = _pair_count(candidates, target_status)
    if original + candidate > pair_limit:
        return None
    if duplicate_positions:
        expected = _compute_504_multiset(originals, scoped=True, target_status=target_status)
        actual = _compute_504_multiset(candidates, scoped=False, target_status=target_status)
        shared = (expected & actual).total()
    else:
        shared = _shared_pair_count(aligned, target_status)
    return _MatchCounts(original, candidate, shared)


def _unmatched_endpoints(
    rows: Mapping[_Position, _RequestKey | None],
    peers: Mapping[_Position, _RequestKey | None],
) -> Iterator[_Position]:
    """Locate affected records without expanding all pairs in a request group."""
    by_key = Counter(key for key in peers.values() if key is not None)
    for pos, key in rows.items():
        expected = len(peers) - (pos in peers)
        actual = by_key[key] - (key is not None and peers.get(pos) == key)
        if actual < expected:
            yield pos


def _difference_positions(aligned: Iterable[_AlignedPair], target_status: int) -> Iterator[_Position]:
    # Group by one side, then count which endpoints still agree on the other.
    # A changed status or diagnostic cannot participate in a surviving pair.
    gateways = defaultdict(dict)
    apps = defaultdict(dict)
    for row, other in aligned:
        if row.key is None:
            continue
        if row.status == target_status:
            gateways[row.key][row.pos] = other.key if other.status == target_status else None
        if row.is_app:
            same_event = row.event == other.event and row.diag_line == other.diag_line
            apps[row.key, row.event, row.diag_line][row.pos] = other.key if same_event else None

    for (key, _, _), event_rows in apps.items():
        if key in gateways:
            yield from _unmatched_endpoints(gateways[key], event_rows)
            yield from _unmatched_endpoints(event_rows, gateways[key])


def _query_failures(
    counts: _MatchCounts,
    target_status: int,
    aligned: Sequence[_AlignedPair],
    originals: Mapping[_Position, _CanonicalRequestRow],
    failures: list[IssueRef],
) -> None:
    if not counts.candidate:
        code = "query_504_emptied" if target_status == 504 else "query_status_emptied"
        failures.append(IssueRef(code, "utility", "fail"))
        return
    if counts.shared == counts.original == counts.candidate or len(failures) >= _MISMATCH_ISSUE_LIMIT:
        return

    code = "query_504_mismatch" if target_status == 504 else "query_status_mismatch"
    missing = _difference_positions(aligned, target_status)
    extra = _difference_positions(((right, left) for left, right in aligned), target_status)
    reported = set()
    for pos in chain(missing, extra):
        if pos in reported:
            continue
        reported.add(pos)
        failures.append(originals[pos].failure(code))
        if len(failures) >= _MISMATCH_ISSUE_LIMIT:
            return


def _build_result(
    status: SectionStatus,
    target_status: int,
    issues: Sequence[IssueRef] = (),
    *,
    reason: str = "request_correlation_verified",
    compared: int = 0,
    comparable: int = 0,
    counts: _MatchCounts = _MatchCounts(),
) -> RequestVerificationResult:
    reasons = tuple(dict.fromkeys(issue.code for issue in issues)) or (reason,)
    return RequestVerificationResult(
        section=SectionResult("utility", status, reasons, compared, len(issues)),
        issues=tuple(issues),
        compared_records=compared,
        comparable_relations=comparable,
        applicable_queries=int(counts.original > 0),
        original_match_count=counts.original,
        candidate_match_count=counts.candidate,
        target_status=target_status,
        missing_match_count=counts.original - counts.shared,
        extra_match_count=counts.candidate - counts.shared,
    )


def _compare_requests(
    originals: Sequence[_CanonicalRequestRow],
    candidates: Sequence[_CanonicalRequestRow],
    parsed: ParsedExternalCandidate,
    reviews: list[IssueRef],
    target_status: int,
    pair_limit: int,
) -> RequestVerificationResult:
    by_source = {row.pos: row for row in originals}
    candidates = _comparable_candidates(originals, candidates, target_status)
    by_candidate = {}
    for row in candidates:
        by_candidate.setdefault(row.pos, row)
    duplicates = len(by_candidate) != len(candidates)
    aligned = [
        (by_source[pos], by_candidate[pos]) for pos in sorted(by_source) if pos in by_candidate
    ]
    clean = (
        not duplicates
        and by_source.keys() == by_candidate.keys()
        and not parsed.missing_positions
        and not parsed.unexpected_positions
        and _ALIGNMENT_ISSUES.isdisjoint(parsed.reason_codes)
    )
    if not clean:
        reviews.append(IssueRef("record_alignment_incomplete", "utility", "review"))

    failures: list[IssueRef] = []
    comparable = _compare_records(aligned, failures)
    counts = _query_counts(originals, candidates, aligned, duplicates, target_status, pair_limit)
    # Missing input keys take precedence over the consequent missing partner.
    if counts is not None and not any(i.code in HTTP_ID_GAPS or i.code == "ambiguous_field_path" for i in reviews):
        gap = _source_gap(originals, target_status)
        if gap is not None:
            reviews.append(gap)
    if counts is None:
        reviews = [IssueRef("correlation_pair_limit_exceeded", "utility", "review")]
        counts = _MatchCounts()
    elif counts.original == 0:
        if counts.candidate:
            code = "spurious_candidate_504_match" if target_status == 504 else "spurious_candidate_status_match"
            failures.append(IssueRef(code, "utility", "fail"))
        else:
            reviews.append(IssueRef("no_valid_original_query_results", "utility", "review"))
    elif clean:
        _query_failures(counts, target_status, aligned, by_source, failures)

    status = SectionStatus.PASS
    if failures:
        status = SectionStatus.FAIL
    elif reviews:
        status = SectionStatus.REVIEW
    return _build_result(
        status, target_status, failures + reviews,
        compared=len(aligned), comparable=comparable, counts=counts,
    )


def verify_request_correlation(
    sources: Sequence[Source],
    parsed_candidate: ParsedExternalCandidate,
    *,
    config: RequestJSONLConfig = DEFAULT_REQUEST_CONFIG,
    source_scopes: Mapping[int, str] | None = None,
    target_status: int = 504,
    max_correlation_pairs: int = 50000,
    source_adapted: Mapping[int, AdapterResult] | None = None,
) -> RequestVerificationResult:
    """Verify request alias bijection, diagnostic fields and exact query answers."""
    if type(target_status) is not int or not 100 <= target_status <= 599:
        raise ValueError("invalid target status")
    if type(max_correlation_pairs) is not int or max_correlation_pairs < 0:
        raise ValueError("invalid correlation pair limit")

    request_sources = [src for src in sources if src.declared_kind is InputKind.REQUEST_JSONL]
    if not request_sources:
        return _build_result(SectionStatus.NA, target_status, reason="request_verification_not_applicable")
    if parsed_candidate.status is SectionStatus.ERROR:
        issue = IssueRef("candidate_unreadable", "utility", "error")
        return _build_result(SectionStatus.ERROR, target_status, (issue,))
    if parsed_candidate.envelope_format is None and not parsed_candidate.external_mapped:
        issue = IssueRef("unsupported_candidate_format", "utility", "review")
        return _build_result(SectionStatus.REVIEW, target_status, (issue,))

    scopes = source_scopes or {}
    cache = source_adapted or {}
    originals = []
    reviews = []
    for src in request_sources:
        adapted = cache.get(src.source_id)
        if adapted is None:
            adapted = adapt_jsonl_source(src, config=config)
        if adapted.status is SectionStatus.ERROR:
            return _build_result(
                SectionStatus.ERROR, target_status, adapted.issues, reason="source_unreadable",
            )
        if adapted.status is SectionStatus.REVIEW:
            reviews.extend(adapted.issues)
        scope = scopes.get(src.source_id, "shared")
        originals.extend(_extract_orig_row(rec, scope=scope, config=config) for rec in adapted.records)

    source_ids = {src.source_id for src in request_sources}
    candidates = [
        _extract_cand_row(rec) for rec in parsed_candidate.records
        if rec.kind in _REQUEST_RECORD_KINDS and rec.source in source_ids
    ]
    return _compare_requests(
        originals, candidates, parsed_candidate, reviews, target_status, max_correlation_pairs,
    )
