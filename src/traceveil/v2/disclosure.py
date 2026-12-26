"""Select only the records and fields needed for HTTP status answers.

Generation starts with a normal privacy projection. Audit derives a fresh plan
from the complete originals and checks the visible aliases in the final bytes.
"""

from __future__ import annotations

from collections import Counter
from collections.abc import Collection, Iterator, Mapping, Sequence
from dataclasses import dataclass, field
import re
from typing import TYPE_CHECKING, Any

from .adapter_jsonl import DEFAULT_REQUEST_CONFIG, AdapterResult, RequestJSONLConfig, adapt_jsonl_source
from .candidate_parser import ParsedExternalCandidate, parse_external_candidate
from .contracts import (
    ContractError,
    EnvelopeFormat,
    InputKind,
    IssueRef,
    RecordKind,
    SectionStatus,
    SHARE_FORMAT,
    SHARE_FORMAT_V2,
    ShareHeader,
    ShareRecord,
    Source,
    validate_source_batch,
)
from .detect_entities import is_request_identifier
from .verify_privacy import PrivacyVerificationResult, verify_privacy_residuals

if TYPE_CHECKING:
    from .project import ProjectionResult
    from .render import RenderedCandidate


Position = tuple[int, int]
Answer = tuple[Position, Position, str, int]
_RequestKey = tuple[str | None, str | int]
_App = tuple[Position, str, int]


@dataclass(frozen=True, slots=True)
class DisclosurePlan:
    """Independent witness plan derived from complete request JSONL sources."""

    status: SectionStatus
    target_status: int
    positions: tuple[Position, ...]
    fields_by_position: tuple[tuple[Position, tuple[str, ...]], ...]
    answers: tuple[Answer, ...] = field(repr=False)
    issues: tuple[IssueRef, ...] = ()
    reason_codes: tuple[str, ...] = ()

    @property
    def answer_count(self) -> int:
        return len(self.answers)

    @property
    def exit_code(self) -> int:
        return {
            SectionStatus.PASS: 0,
            SectionStatus.FAIL: 1,
            SectionStatus.ERROR: 2,
            SectionStatus.REVIEW: 3,
            SectionStatus.NA: 3,
        }.get(self.status, 3)

    @property
    def field_map(self) -> Mapping[Position, frozenset[str]]:
        return {position: frozenset(fields) for position, fields in self.fields_by_position}

    def to_public_dict(self) -> dict[str, Any]:
        return {
            "status": str(self.status),
            "target_status": self.target_status,
            "positions": [list(position) for position in self.positions],
            "fields_by_position": {
                f"{source}:{record}": list(fields)
                for (source, record), fields in self.fields_by_position
            },
            "answer_count": self.answer_count,
            "reason_codes": list(self.reason_codes),
            "issues": [issue.to_public_dict() for issue in self.issues],
        }


@dataclass(frozen=True, slots=True)
class DisclosureAuditResult:
    """Public-safe result of an original-backed minimum-disclosure audit."""

    status: SectionStatus
    expected_answer_count: int
    candidate_answer_count: int
    expected_position_count: int
    candidate_position_count: int
    byte_length: int
    privacy: PrivacyVerificationResult | None
    issues: tuple[IssueRef, ...] = ()
    reason_codes: tuple[str, ...] = ()

    @property
    def exit_code(self) -> int:
        return {
            SectionStatus.PASS: 0,
            SectionStatus.FAIL: 1,
            SectionStatus.ERROR: 2,
            SectionStatus.REVIEW: 3,
        }.get(self.status, 3)

    def to_public_dict(self) -> dict[str, Any]:
        return {
            "status": str(self.status),
            "exit_code": self.exit_code,
            "expected_answer_count": self.expected_answer_count,
            "candidate_answer_count": self.candidate_answer_count,
            "expected_position_count": self.expected_position_count,
            "candidate_position_count": self.candidate_position_count,
            "byte_length": self.byte_length,
            "privacy_status": None if self.privacy is None else str(self.privacy.status),
            "reason_codes": list(self.reason_codes),
            "issues": [issue.to_public_dict() for issue in self.issues],
        }


@dataclass(slots=True, repr=False)
class _RequestJoin:
    """Group request rows and exclude only a record joining to itself."""

    target_status: int
    gateways: list[tuple[Position, _RequestKey]] = field(default_factory=list)
    apps: dict[_RequestKey, dict[int, list[_App]]] = field(default_factory=dict)
    app_positions: dict[_RequestKey, set[Position]] = field(default_factory=dict)
    incomplete: dict[_RequestKey, Position] = field(default_factory=dict)
    placeholder: Position | None = None

    def add(self, position: Position, fields: Mapping[str, Any], scope: str | None) -> None:
        request = fields.get("request")
        if not is_request_identifier(request):
            if type(request) is str and request and self.placeholder is None:
                self.placeholder = position
            return
        # Exact str and int keys remain distinct.
        key = (scope, request)
        status = fields.get("status")
        if type(status) is int and status == self.target_status:
            self.gateways.append((position, key))
        event, line = fields.get("event"), fields.get("line")
        if type(event) is str and event and type(line) is int and line >= 1:
            by_source = self.apps.setdefault(key, {})
            by_source.setdefault(position[0], []).append((position, event, line))
            self.app_positions.setdefault(key, set()).add(position)
        elif event is not None or line is not None:
            self.incomplete.setdefault(key, position)

    def first_gap(self) -> IssueRef | None:
        if self.placeholder is not None:
            return IssueRef("query_placeholder_request_id", "coverage", "review",
                            *self.placeholder, self.placeholder[1])
        for gateway, key in self.gateways:
            if key in self.incomplete:
                position = self.incomplete[key]
                return IssueRef("query_incomplete_event", "coverage", "review", *position, position[1])
            positions = self.app_positions.get(key, ())
            if not positions or len(positions) == 1 and gateway in positions:
                return IssueRef("query_unmatched_request", "coverage", "review", *gateway, gateway[1])
        return None

    def _groups(self) -> Iterator[tuple[Position, list[_App]]]:
        for gateway, key in self.gateways:
            for apps in self.apps.get(key, {}).values():
                yield gateway, apps

    def count(self) -> int:
        total = sum(len(apps) for _, apps in self._groups())
        return total - sum(
            position in self.app_positions.get(key, ()) for position, key in self.gateways
        )

    def answers(self) -> Iterator[Answer]:
        for gateway, apps in self._groups():
            for position, event, line in apps:
                if position != gateway:
                    yield gateway, position, event, line


def _request_disclosure_header(
    question: str,
    adapters: Mapping[int, AdapterResult],
    *,
    version: int = 1,
    synthetic_demo: bool = False,
) -> ShareHeader:
    """Derive a safe local title without copying source request IDs into it."""
    from .render import sanitize_question_text

    if type(version) is not int or version not in (1, 2):
        raise ContractError("invalid_share_header")
    safe_question = sanitize_question_text(question)
    string_ids: set[str] = set()
    integer_ids: set[str] = set()
    for adapted in adapters.values():
        for record in adapted.records:
            request = record.resolved_fields.get("request")
            if type(request) is str and len(request) >= 2:
                string_ids.add(request)
            elif type(request) is int:
                integer_ids.add(str(request))
    for value in sorted(string_ids, key=len, reverse=True):
        safe_question = safe_question.replace(value, "[REMOVED]")
    for value in sorted(integer_ids, key=len, reverse=True):
        safe_question = re.sub(rf"(?<![0-9]){re.escape(value)}(?![0-9])", "[REMOVED]", safe_question)
    safe_question = sanitize_question_text(safe_question)
    return ShareHeader(
        format=SHARE_FORMAT_V2 if version == 2 else SHARE_FORMAT,
        version=version,
        profile="request",
        question=safe_question,
        synthetic_demo=synthetic_demo,
    )


def _issue(code: str, *, severity: str = "review") -> IssueRef:
    return IssueRef(code=code, section="coverage", severity=severity)


def _plan(
    status: SectionStatus,
    target_status: int,
    issues: Sequence[IssueRef],
    answers: tuple[Answer, ...] = (),
) -> DisclosurePlan:
    roles: dict[Position, set[str]] = {}
    for gateway, app, _, _ in answers:
        roles.setdefault(gateway, set()).update(("request", "status"))
        roles.setdefault(app, set()).update(("request", "event", "line"))
    positions = tuple(sorted(roles))
    return DisclosurePlan(
        status=status,
        target_status=target_status,
        positions=positions,
        fields_by_position=tuple((pos, tuple(sorted(roles[pos]))) for pos in positions),
        answers=answers,
        issues=tuple(issues),
        reason_codes=tuple(dict.fromkeys(issue.code for issue in issues)) or ("disclosure_witness_complete",),
    )


def _original_evidence(
    sources: Sequence[Source],
    config: RequestJSONLConfig,
    target_status: int,
    source_scopes: Mapping[int, str] | None,
    max_correlation_pairs: int,
) -> tuple[DisclosurePlan, dict[int, AdapterResult]]:
    """Recompute the plan and retain the same fresh bindings for privacy verification."""
    sources = validate_source_batch(sources)
    if type(target_status) is not int or not 100 <= target_status <= 599:
        raise ContractError("invalid_status_filter")
    if type(max_correlation_pairs) is not int or max_correlation_pairs < 0:
        raise ContractError("invalid_correlation_pair_limit")
    scopes = source_scopes or {}
    adapters: dict[int, AdapterResult] = {}
    issues: list[IssueRef] = []
    join = _RequestJoin(target_status)
    for source in sources:
        if source.declared_kind is not InputKind.REQUEST_JSONL:
            continue
        scope = scopes.get(source.source_id, "shared")
        if type(scope) is not str or not scope:
            raise ContractError("invalid_alias_scope")
        try:
            scope.encode("utf-8")
        except UnicodeError:
            raise ContractError("invalid_alias_scope") from None
        adapted = adapt_jsonl_source(source, config=config, include_field_spans=False)
        if adapted.status is SectionStatus.ERROR:
            return _plan(SectionStatus.ERROR, target_status, adapted.issues), {}
        adapters[source.source_id] = adapted
        issues.extend(adapted.issues)
        for record in adapted.records:
            position = (source.source_id, record.location.record)
            join.add(position, record.resolved_fields, scope)

    if not adapters:
        return _plan(SectionStatus.NA, target_status, [_issue("request_disclosure_not_applicable")]), {}
    count = join.count()
    if count * 2 > max_correlation_pairs:
        issues.append(_issue("correlation_pair_limit_exceeded"))
        return _plan(SectionStatus.REVIEW, target_status, issues), {}
    gap = join.first_gap()
    if gap is not None:
        issues.append(gap)
    if not count:
        issues.append(_issue("query_evidence_missing"))
    if issues:
        # No positions or answers are authorized. A recheck may still compare
        # declared diagnostic values at known coordinates in an older file.
        return _plan(SectionStatus.REVIEW, target_status, issues), adapters
    return _plan(SectionStatus.PASS, target_status, (), tuple(join.answers())), adapters


def plan_request_disclosure(
    sources: Sequence[Source],
    *,
    config: RequestJSONLConfig = DEFAULT_REQUEST_CONFIG,
    target_status: int = 504,
    source_scopes: Mapping[int, str] | None = None,
    max_correlation_pairs: int = 50_000,
) -> DisclosurePlan:
    """Compute answer endpoints and required fields from complete originals.

    Source coordinates are one-based original JSONL record numbers. Repeated
    records remain separate answers. The query joins distinct records, including
    records from the same source, and preserves strict scalar types for request
    IDs. The pair limit reserves the same count for original and candidate
    answers, matching the complete-source query verifier.
    """
    plan, _ = _original_evidence(sources, config, target_status, source_scopes, max_correlation_pairs)
    return plan


def _plan_request_disclosure_with_adapters(
    sources: Sequence[Source],
    *,
    config: RequestJSONLConfig = DEFAULT_REQUEST_CONFIG,
    target_status: int = 504,
    source_scopes: Mapping[int, str] | None = None,
    max_correlation_pairs: int = 50_000,
) -> tuple[DisclosurePlan, Mapping[int, AdapterResult]]:
    """Return the disclosure plan and its private, invocation-local adapters.

    The adapters are suitable for the generation projection in the same call.
    ``audit_request_disclosure`` still reparses the originals independently.
    """
    return _original_evidence(
        sources, config, target_status, source_scopes, max_correlation_pairs
    )


def _record_kind(fields: Mapping[str, Any]) -> RecordKind:
    if "event" in fields or "line" in fields:
        return RecordKind.REQUEST_APP
    if "status" in fields:
        return RecordKind.REQUEST_GATEWAY
    return RecordKind.REQUEST_RECORD


def select_disclosure_records(
    projection: ProjectionResult,
    plan: DisclosurePlan,
) -> tuple[ShareRecord, ...]:
    """Select witness records and exact query fields from a normal projection."""
    if plan.status is not SectionStatus.PASS or not plan.positions:
        raise ContractError("disclosure_evidence_missing")
    records = {record.position_key: record for record in projection.records}
    field_map = plan.field_map
    selected: list[ShareRecord] = []
    for position in plan.positions:
        source_record = records.get(position)
        if source_record is None:
            raise ContractError("disclosure_projection_missing")
        allowed = field_map[position]
        fields = {key: value for key, value in source_record.fields.items() if key in allowed}
        if fields.keys() != allowed:
            raise ContractError("disclosure_required_field_missing", source=position[0], record_index=position[1])
        selected.append(
            ShareRecord(
                source=source_record.source,
                record=source_record.record,
                kind=_record_kind(fields),
                fields=fields,
            )
        )
    return tuple(selected)


def render_request_disclosure(
    projection: ProjectionResult,
    plan: DisclosurePlan,
    *,
    envelope_format: EnvelopeFormat | str = EnvelopeFormat.JSONL,
    revision: int | None = None,
    question: str | None = None,
) -> RenderedCandidate:
    """Render a planned witness selection after ordinary privacy projection."""
    from .render import render_candidate

    if projection.header is None or not projection.records:
        raise ContractError("projection_not_renderable")
    records = select_disclosure_records(projection, plan)
    header = projection.header
    if question is not None:
        header = ShareHeader(
            format=header.format,
            version=header.version,
            profile=header.profile,
            question=question,
            synthetic_demo=header.synthetic_demo,
        )
    return render_candidate(
        header,
        records,
        envelope_format=envelope_format,
        revision=revision,
    )


def _check_witness_records(
    plan: DisclosurePlan,
    parsed: ParsedExternalCandidate,
    pair_limit: int,
    issues: list[IssueRef],
) -> int:
    """Rebuild joins from actual visible aliases. Candidate bytes carry no private source scopes."""
    allowed_fields = plan.field_map
    seen: set[Position] = set()
    candidate = _RequestJoin(plan.target_status)
    for record in parsed.records:
        position = record.position_key
        seen.add(position)
        candidate.add(position, record.fields, scope=None)
        allowed = allowed_fields.get(position)
        if allowed is None:
            continue
        if record.fields.keys() != allowed:
            issues.append(IssueRef("witness_field_mismatch", "coverage", "fail", *position))
        if record.kind != _record_kind(record.fields):
            issues.append(IssueRef("witness_kind_mismatch", "coverage", "fail", *position))
        if not is_request_identifier(record.fields.get("request")):
            issues.append(IssueRef("witness_request_id_missing", "utility", "fail", *position))

    if len(seen) != len(parsed.records) or seen != allowed_fields.keys():
        issues.append(_issue("witness_position_mismatch", severity="fail"))
    count = candidate.count()
    # A different cardinality already proves a mismatch. Only equal-sized,
    # bounded results need a comparison of every endpoint and diagnostic.
    if count + plan.answer_count > pair_limit:
        issues.append(_issue("correlation_pair_limit_exceeded"))
    if count != plan.answer_count or Counter(candidate.answers()) != Counter(plan.answers):
        issues.append(_issue("witness_answer_mismatch", severity="fail"))
    return count


def _audit_result(
    status: SectionStatus,
    plan: DisclosurePlan,
    issues: Sequence[IssueRef],
    byte_length: int,
    *,
    positions: int = 0,
    answers: int = 0,
    privacy: PrivacyVerificationResult | None = None,
) -> DisclosureAuditResult:
    return DisclosureAuditResult(
        status=status,
        expected_answer_count=plan.answer_count,
        candidate_answer_count=answers,
        expected_position_count=len(plan.positions),
        candidate_position_count=positions,
        byte_length=byte_length,
        privacy=privacy,
        issues=tuple(issues),
        reason_codes=tuple(dict.fromkeys(issue.code for issue in issues)) or ("disclosure_verified",),
    )


def _partial_witness_conflict(
    adapters: Mapping[int, AdapterResult], candidate_bytes: bytes,
) -> IssueRef | None:
    """Only compare fields present on both sides at explicit native positions."""
    parsed = parse_external_candidate(candidate_bytes, external_mapping="none")
    if parsed.status is not SectionStatus.PASS or parsed.profile != "request":
        return None
    for row in parsed.records:
        adapter = adapters.get(row.source)
        if adapter is None or not 1 <= row.record <= len(adapter.records):
            continue
        original = adapter.records[row.record - 1]
        if original.location.record != row.record:
            continue
        fields = original.resolved_fields
        for key in ("status", "event", "line"):
            if key in fields and key in row.fields and (
                type(fields[key]) is not type(row.fields[key]) or fields[key] != row.fields[key]
            ):
                return IssueRef("diagnostic_field_mismatch", "utility", "fail", row.source, row.record, row.record)
    return None


def audit_request_disclosure(
    sources: Sequence[Source],
    candidate_bytes: bytes,
    *,
    config: RequestJSONLConfig = DEFAULT_REQUEST_CONFIG,
    target_status: int = 504,
    source_scopes: Mapping[int, str] | None = None,
    question: str = "",
    synthetic_demo: bool = False,
    max_correlation_pairs: int = 50_000,
    allowed_basenames: Collection[str] = (),
    expected_header: Mapping[str, Any] | None = None,
    header_version: int = 1,
) -> DisclosureAuditResult:
    """Independently audit a witness candidate against freshly computed truth."""
    plan, adapters = _original_evidence(sources, config, target_status, source_scopes, max_correlation_pairs)
    issues = list(plan.issues)
    if not plan.answers:
        length = len(candidate_bytes) if type(candidate_bytes) is bytes else 0
        status = SectionStatus.ERROR if plan.status is SectionStatus.ERROR else SectionStatus.REVIEW
        if adapters and (conflict := _partial_witness_conflict(adapters, candidate_bytes)):
            issues.insert(0, conflict)
            status = SectionStatus.FAIL
        return _audit_result(status, plan, issues, length)
    if type(candidate_bytes) is not bytes:
        issues.append(_issue("candidate_unreadable", severity="error"))
        return _audit_result(SectionStatus.ERROR, plan, issues, 0)

    parsed = parse_external_candidate(candidate_bytes, expected_positions=plan.positions)
    issues.extend(parsed.issues)
    positions = len(parsed.records)
    if parsed.status is SectionStatus.ERROR:
        return _audit_result(SectionStatus.ERROR, plan, issues, parsed.byte_length, positions=positions)
    try:
        expected = (
            dict(expected_header)
            if expected_header is not None
            else _request_disclosure_header(
                question, adapters, version=header_version, synthetic_demo=synthetic_demo
            ).to_dict()
        )
    except ContractError as error:
        issues.append(_issue(error.code, severity="error"))
        return _audit_result(SectionStatus.ERROR, plan, issues, parsed.byte_length, positions=positions)
    if parsed.header != expected:
        issues.append(_issue("witness_header_mismatch", severity="fail"))
    if parsed.extra_prose_lines:
        issues.append(_issue("witness_extra_content", severity="fail"))

    count = _check_witness_records(plan, parsed, max_correlation_pairs, issues)
    privacy = verify_privacy_residuals(
        sources,
        parsed,
        request_fields=config.request_fields,
        allowed_basenames=allowed_basenames,
        question=question,
        request_adapted=adapters,
    )
    issues.extend(privacy.issues)
    if privacy.status is SectionStatus.FAIL or any(issue.severity == "fail" for issue in issues):
        status = SectionStatus.FAIL
    elif privacy.status is SectionStatus.ERROR:
        status = SectionStatus.ERROR
    elif SectionStatus.REVIEW in (plan.status, parsed.status, privacy.status):
        status = SectionStatus.REVIEW
    else:
        status = SectionStatus.PASS
    return _audit_result(
        status, plan, issues, parsed.byte_length, positions=positions, answers=count, privacy=privacy
    )

