"""Generate share bytes and independently audit them before approving export.

Audit reads only originals, policy and final bytes. It never uses the generator's
alias mapping. Session edits and completions are serialized by the UI thread.
"""

from __future__ import annotations

from collections.abc import Callable, Iterator
from dataclasses import dataclass, field, replace
import re
from types import MappingProxyType
from typing import Any, Collection, Mapping, Sequence

from .adapter_jsonl import (
    AdapterResult,
    DEFAULT_REQUEST_CONFIG,
    RequestJSONLConfig,
    adapt_jsonl_source,
    normalize_request_key,
    request_entity_field,
    uncovered_field_issue,
)
from .adapter_terminal import parse_terminal_source
from .adapter_traceback import parse_python_traceback
from .candidate_parser import ParsedExternalCandidate, parse_external_candidate
from .contracts import (
    AuditReport,
    ContractError,
    CoverageMetrics,
    EnvelopeFormat,
    ExitCode,
    FindingCategory,
    InputKind,
    IssueRef,
    LocalDiagnosticQuery,
    PolicyAction,
    QueryKind,
    RecordKind,
    SectionResult,
    SectionStatus,
    Source,
    SUPPORTED_PROFILES,
    infer_source_profile,
    validate_source_batch,
)
from .detect_entities import detect_entities_in_text
from .detect_secrets import ALL_HIGH_RISK_KEYS, detect_high_risk_in_text
from .policy import ManualAnnotation
from .reporting import build_audit_report
from .verify_privacy import verify_privacy_residuals
from .verify_request import RequestVerificationResult, verify_request_correlation
from .verify_traceback import TracebackVerificationResult, verify_traceback_chain

_STATUS_PRIORITY: Mapping[SectionStatus, int] = {
    SectionStatus.ERROR: 4,
    SectionStatus.FAIL: 3,
    SectionStatus.REVIEW: 2,
    SectionStatus.PASS: 1,
    SectionStatus.NA: 0,
}

# Kept local to the independent audit path. These expressions intentionally do
# not call or import the terminal adapter's token parser.
_AUDIT_TERMINAL_CONTROL_RE = re.compile(
    r"\x1b\[[0-9;?]*[ -/]*[@-~]"
    r"|\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)"
    r"|\x1b[@-Z\\-_]"
    r"|[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]"
)
_AUDIT_TERMINAL_STATUS_RE = re.compile(r"status=(\d{3})\Z")
_AUDIT_TERMINAL_ERROR_RE = re.compile(r"error=([A-Za-z_][A-Za-z0-9_.]*)\Z")
_AUDIT_TERMINAL_LINE_RE = re.compile(r"line=([1-9]\d*)\Z")


def _combine_statuses(statuses: Sequence[SectionStatus]) -> SectionStatus:
    if not statuses:
        return SectionStatus.NA
    return max(statuses, key=lambda s: _STATUS_PRIORITY[s])


def _scan_terminal_diagnostics_independently(
    source: Source,
    *,
    manual_annotations: Sequence[ManualAnnotation] = (),
) -> tuple[list[tuple[tuple[int, int], dict[str, Any]]], list[tuple[str, Any]], bool]:
    """Extract terminal diagnostic groups directly from source text for audit.

    This deliberately duplicates the small allowlisted token grammar and group
    checks instead of reusing the projection adapter. The result is bound to
    logical record positions, including multiple complete groups on one line.
    """
    expected: list[tuple[tuple[int, int], dict[str, Any]]] = []
    raw_tokens: list[tuple[str, Any]] = []
    ambiguous = False
    record_index = 0
    manual_spans = [
        (ann.location.span.start, ann.location.span.end)
        for ann in manual_annotations
        if ann.location.source == source.source_id
        and ann.action is PolicyAction.REMOVE
        and ann.location.span is not None
    ]
    source_offset = 0

    for physical_line in source.raw_text.splitlines(keepends=True):
        line_text = physical_line.rstrip("\r\n")
        line_start = source_offset
        source_offset += len(physical_line)
        if not line_text.strip():
            continue
        record_index += 1
        masked_chars = list(line_text)
        line_end = line_start + len(line_text)
        for span_start, span_end in manual_spans:
            mask_start = max(line_start, span_start)
            mask_end = min(line_end, span_end)
            for position in range(mask_start, mask_end):
                masked_chars[position - line_start] = " "
        # Replacing controls with whitespace preserves adjacent token
        # boundaries. The original physical line still determines record IDs,
        # including a line containing only ANSI control sequences.
        cleaned = _AUDIT_TERMINAL_CONTROL_RE.sub(" ", "".join(masked_chars))
        diagnostics: list[tuple[str, Any]] = []
        for token in cleaned.split():
            status_match = _AUDIT_TERMINAL_STATUS_RE.fullmatch(token)
            error_match = _AUDIT_TERMINAL_ERROR_RE.fullmatch(token)
            line_match = _AUDIT_TERMINAL_LINE_RE.fullmatch(token)
            if status_match:
                value = int(status_match.group(1))
                if 100 <= value <= 599:
                    diagnostics.append(("status", value))
            elif error_match:
                diagnostics.append(("error", error_match.group(1)))
            elif line_match:
                diagnostics.append(("line", int(line_match.group(1))))

        if not diagnostics:
            continue
        raw_tokens.extend(diagnostics)
        keys = [key for key, _value in diagnostics]
        groups: list[list[tuple[str, Any]]] = []
        if len(set(keys)) == len(keys):
            groups = [diagnostics]
        else:
            first_key = keys[0]
            current: list[tuple[str, Any]] = []
            for diagnostic in diagnostics:
                if diagnostic[0] == first_key and current:
                    groups.append(current)
                    current = []
                current.append(diagnostic)
            if current:
                groups.append(current)
            key_set = set(groups[0][i][0] for i in range(len(groups[0]))) if groups else set()
            if (
                len(groups) < 2
                or any(
                    not group
                    or group[0][0] != first_key
                    or len({key for key, _value in group}) != len(group)
                    or {key for key, _value in group} != key_set
                    for group in groups
                )
            ):
                ambiguous = True
                record_index += len(diagnostics) - 1
                continue

        for group_index, group in enumerate(groups):
            fields = {key: value for key, value in group}
            expected.append(((source.source_id, record_index + group_index), fields))
        record_index += len(groups) - 1

    return expected, raw_tokens, ambiguous


@dataclass(frozen=True, slots=True)
class VerifiedSnapshot:
    """Immutable exportable share candidate guaranteed to have passed exit-0 audit."""

    envelope_format: EnvelopeFormat
    payload_bytes: bytes = field(repr=False)
    profile: str
    input_revision: int
    policy_revision: int
    report: AuditReport
    record_count: int
    byte_length: int

    def __post_init__(self) -> None:
        if not isinstance(self.envelope_format, EnvelopeFormat):
            raise ContractError("invalid_envelope_format")
        if type(self.payload_bytes) is not bytes or not self.payload_bytes:
            raise ContractError("invalid_candidate_bytes")
        if not isinstance(self.report, AuditReport):
            raise ContractError("invalid_audit_report")
        if self.report.exit_code is not ExitCode.PASS:
            raise ContractError("unapproved_snapshot")
        if type(self.input_revision) is not int or self.input_revision < 1:
            raise ContractError("invalid_revision")
        if type(self.policy_revision) is not int or self.policy_revision < 1:
            raise ContractError("invalid_revision")
        if self.byte_length != len(self.payload_bytes):
            raise ContractError("invalid_candidate_bytes")

    def to_text(self) -> str:
        """Return exact UTF-8 text of the verified bytes without re-rendering."""
        return self.payload_bytes.decode("utf-8")

    def to_public_dict(self) -> dict[str, Any]:
        return {
            "envelope_format": str(self.envelope_format),
            "profile": self.profile,
            "input_revision": self.input_revision,
            "policy_revision": self.policy_revision,
            "record_count": self.record_count,
            "byte_length": self.byte_length,
            "exit_code": int(self.report.exit_code),
        }


@dataclass(frozen=True, slots=True)
class ExternalAuditCredential:
    """Safe local provenance for an independent external-candidate audit."""

    raw_candidate_sha256: str
    raw_candidate_bytes: int
    mapping_version: str
    mapped_candidate_sha256: str | None
    external_mapped: bool
    aligned_record_count: int
    exit_code: int
    report_format: str
    evidence_source: str = "unverified_local_input"

    FORMAT = "traceveil-external-audit-credential-v1"
    VERSION = 1
    ALLOWED_MAPPING_VERSIONS = frozenset({
        "traceveil-share-v1", "traceveil-share-v2", "external-jsonl-v1",
        "external-bundle-v1", "unmapped",
    })
    ALLOWED_EVIDENCE_SOURCES = frozenset({
        "unverified_local_input", "handwritten_synthetic", "stub_fixture",
        "user_supplied_candidate", "measured_local_tool",
    })

    def __post_init__(self) -> None:
        if type(self.raw_candidate_sha256) is not str or not re.fullmatch(r"[0-9a-f]{64}", self.raw_candidate_sha256):
            raise ContractError("invalid_candidate_digest")
        if type(self.raw_candidate_bytes) is not int or self.raw_candidate_bytes < 0:
            raise ContractError("invalid_candidate_size")
        if type(self.mapping_version) is not str or self.mapping_version not in self.ALLOWED_MAPPING_VERSIONS:
            raise ContractError("invalid_mapping_version")
        if self.mapped_candidate_sha256 is not None and (
            type(self.mapped_candidate_sha256) is not str
            or not re.fullmatch(r"[0-9a-f]{64}", self.mapped_candidate_sha256)
        ):
            raise ContractError("invalid_candidate_digest")
        if type(self.external_mapped) is not bool:
            raise ContractError("invalid_external_mapping_flag")
        if type(self.aligned_record_count) is not int or self.aligned_record_count < 0:
            raise ContractError("invalid_record_count")
        if type(self.exit_code) is not int or self.exit_code not in (0, 1, 2, 3):
            raise ContractError("invalid_exit_code")
        if type(self.report_format) is not str or not self.report_format:
            raise ContractError("invalid_report_format")
        if type(self.evidence_source) is not str or self.evidence_source not in self.ALLOWED_EVIDENCE_SOURCES:
            raise ContractError("invalid_evidence_source")

    @property
    def format(self) -> str:
        return self.FORMAT

    @property
    def version(self) -> int:
        return self.VERSION

    @property
    def is_real_third_party_tool_run(self) -> bool:
        return self.evidence_source == "measured_local_tool"

    def to_local_credential(self) -> dict[str, Any]:
        return {
            "format": self.FORMAT,
            "version": self.VERSION,
            "raw_candidate_sha256": self.raw_candidate_sha256,
            "raw_candidate_bytes": self.raw_candidate_bytes,
            "mapping_version": self.mapping_version,
            "mapped_candidate_sha256": self.mapped_candidate_sha256,
            "external_mapped": self.external_mapped,
            "aligned_record_count": self.aligned_record_count,
            "exit_code": self.exit_code,
            "report_format": self.report_format,
            "evidence_source": self.evidence_source,
            "is_real_third_party_tool_run": self.is_real_third_party_tool_run,
        }


@dataclass(frozen=True, slots=True)
class AuditOutcome:
    """Result of independent external candidate verification."""

    report: AuditReport
    parsed_candidate: ParsedExternalCandidate
    credential: ExternalAuditCredential | None = None

    @property
    def exit_code(self) -> int:
        return int(self.report.exit_code)

    @property
    def approved(self) -> bool:
        return self.report.exit_code is ExitCode.PASS

    def to_local_credential(self) -> dict[str, Any]:
        if self.credential is None:
            raise ContractError("missing_audit_credential")
        return self.credential.to_local_credential()


@dataclass(frozen=True, slots=True)
class PrepareOutcome:
    """Result of end-to-end prepare (generate once + independent audit)."""

    report: AuditReport
    snapshot: VerifiedSnapshot | None
    input_revision: int
    policy_revision: int
    # Bind a result to one invocation without retaining the original sources.
    _run: object | None = field(default=None, repr=False, compare=False)

    @property
    def exit_code(self) -> int:
        return int(self.report.exit_code)

    @property
    def approved(self) -> bool:
        return self.snapshot is not None and self.report.exit_code is ExitCode.PASS


@dataclass(frozen=True, slots=True)
class _PrepareInputs:
    """Immutable session state. Edits replace it, so queued work keeps its own inputs."""

    sources: tuple[Source, ...] = ()
    envelope_format: EnvelopeFormat = EnvelopeFormat.MARKDOWN
    profile: str | None = None
    question: str = field(default="", repr=False)
    config: RequestJSONLConfig = DEFAULT_REQUEST_CONFIG
    source_scopes: Mapping[int, str] = field(default_factory=lambda: MappingProxyType({}))
    allowed_basenames: frozenset[str] = frozenset()
    manual_annotations: tuple[ManualAnnotation, ...] = ()
    question_removals: tuple[tuple[int, int], ...] = ()
    synthetic_demo: bool = False
    query: LocalDiagnosticQuery = LocalDiagnosticQuery()
    question_error: str | None = None
    query_error: str | None = None


@dataclass(frozen=True, slots=True)
class PrepareToken:
    """Immutable input and revision stamp captured before a prepare run."""

    run_id: int
    input_revision: int
    policy_revision: int
    _inputs: _PrepareInputs = field(repr=False, compare=False)
    _run: object = field(default_factory=object, init=False, repr=False, compare=False)


@dataclass(slots=True)
class _SourceInspection:
    """Original evidence shared only by checks within one independent audit."""

    expected_positions: list[tuple[int, int]] = field(default_factory=list)
    uncovered_segments: int = 0
    has_source_error: bool = False
    issues: list[IssueRef] = field(default_factory=list)
    terminal_expected_diag: dict[tuple[int, int], dict[str, Any]] = field(default_factory=dict)
    terminal_expected_positions: set[tuple[int, int]] = field(default_factory=set)
    terminal_ambiguous: dict[int, list[tuple[str, Any]]] = field(default_factory=dict)
    terminal_expected_removed: set[tuple[int, int]] = field(default_factory=set)
    terminal_source_ids: set[int] = field(default_factory=set)
    traceback_sources: list[Source] = field(default_factory=list)
    request_sources: list[Source] = field(default_factory=list)
    request_adapted: dict[int, AdapterResult] = field(default_factory=dict)

    @property
    def parsed_records(self) -> int:
        return len(self.expected_positions)


def _uncovered_request_fields(adapted: AdapterResult, config: RequestJSONLConfig) -> Iterator[IssueRef]:
    reserved = config.reserved_keys()
    for record in adapted.records:
        for key, value in record.raw_fields.items():
            if key in reserved:
                continue
            name = normalize_request_key(key)
            if name in ALL_HIGH_RISK_KEYS or request_entity_field(name, value) is not None:
                continue
            yield uncovered_field_issue(record.location, value)


def _inspect_sources_independently(
    sources: Sequence[Source], *, config: RequestJSONLConfig, allowed_basenames: Collection[str],
    manual_annotations: Sequence[ManualAnnotation],
) -> _SourceInspection:
    inspection = _SourceInspection()
    for source in sources:
        sid = source.source_id
        kind = source.declared_kind
        if kind is InputKind.REQUEST_JSONL:
            inspection.request_sources.append(source)
            parsed = adapt_jsonl_source(source, config=config, include_field_spans=False)
            inspection.request_adapted[sid] = parsed
        elif kind is InputKind.PYTHON_TRACEBACK:
            inspection.traceback_sources.append(source)
            parsed = parse_python_traceback(source, allowed_basenames=allowed_basenames)
        else:
            inspection.terminal_source_ids.add(sid)
            expected, tokens, ambiguous = _scan_terminal_diagnostics_independently(
                source, manual_annotations=manual_annotations,
            )
            inspection.terminal_expected_diag.update(expected)
            if ambiguous:
                inspection.terminal_ambiguous[sid] = tokens
            parsed = parse_terminal_source(
                source, question="", allowed_basenames=allowed_basenames, manual_annotations=manual_annotations,
            )
        if parsed.status is SectionStatus.ERROR:
            inspection.has_source_error = True
            inspection.issues.extend(parsed.issues)
            continue
        if parsed.status is SectionStatus.REVIEW:
            inspection.issues.extend(parsed.issues)
        elif sid in inspection.terminal_source_ids:
            inspection.issues.extend(i for i in parsed.issues if i.severity == "info")
        if kind is InputKind.REQUEST_JSONL:
            for issue in _uncovered_request_fields(parsed, config):
                inspection.uncovered_segments += 1
                inspection.issues.append(issue)
        if sid in inspection.terminal_source_ids:
            inspection.uncovered_segments += len(parsed.uncovered_segments)
        for record in parsed.records:
            pos = (sid, record.location.record)
            inspection.expected_positions.append(pos)
            if sid in inspection.terminal_source_ids:
                inspection.terminal_expected_positions.add(pos)
                if record.kind is RecordKind.UNCOVERED_SEGMENT:
                    inspection.terminal_expected_removed.add(pos)
    return inspection


def _extract_question_targets(
    question: str,
    *,
    allowed_basenames: Collection[str],
) -> list[tuple[str, FindingCategory]]:
    if not question:
        return []
    targets: list[tuple[str, FindingCategory]] = []
    for hit in detect_high_risk_in_text(question, source=1, record=1):
        if hit.location.span is not None:
            val = question[hit.location.span.start : hit.location.span.end]
            if val.strip():
                targets.append((val, hit.category))
    for hit in detect_entities_in_text(
        question, source=1, record=1, allowed_basenames=allowed_basenames
    ):
        if hit.location.span is not None:
            val = question[hit.location.span.start : hit.location.span.end]
            if val.strip():
                targets.append((val, hit.category))
    return targets


def _verify_terminal_utility(
    insp: _SourceInspection,
    parsed_candidate: ParsedExternalCandidate,
) -> tuple[SectionStatus, list[IssueRef], list[str], int, int]:
    """Independently verify terminal diagnostic lines (status/error/line) in final candidate bytes."""
    if parsed_candidate.status is SectionStatus.ERROR:
        issue = IssueRef(code="candidate_unreadable", section="utility", severity="error")
        return SectionStatus.ERROR, [issue], ["candidate_unreadable"], 0, 0

    if parsed_candidate.envelope_format is None and not parsed_candidate.external_mapped:
        issue = IssueRef(code="unsupported_candidate_format", section="utility", severity="review")
        return SectionStatus.REVIEW, [issue], ["unsupported_candidate_format"], 0, 0

    cand_by_pos = {}
    actual_tokens: dict[int, list[tuple[str, Any]]] = {sid: [] for sid in insp.terminal_ambiguous}
    fail_issues: list[IssueRef] = []
    review_issues: list[IssueRef] = []
    checked = 0
    for record in parsed_candidate.records:
        if record.source not in insp.terminal_source_ids:
            continue
        cand_by_pos[record.position_key] = record
        if record.kind != RecordKind.TERMINAL_LINE:
            continue
        if record.position_key not in insp.terminal_expected_positions:
            fail_issues.append(IssueRef("terminal_unexpected_record", "utility", "fail", record.source, record.record))
        if record.source in actual_tokens:
            actual_tokens[record.source].extend(
                (k, v) for k, v in record.fields.items() if k in {"status", "error", "line"}
            )

    if not insp.terminal_expected_diag and not insp.terminal_ambiguous:
        review_issues.append(
            IssueRef(code="no_terminal_diagnostic_evidence", section="utility", severity="review")
        )

    for source_id, expected_tokens in sorted(insp.terminal_ambiguous.items()):
        checked += len(expected_tokens)
        if expected_tokens != actual_tokens[source_id]:
            fail_issues.append(IssueRef("terminal_ambiguous_diagnostics_dropped_or_changed", "utility", "fail", source_id))
        else:
            review_issues.append(IssueRef("ambiguous_same_line_diagnostics", "utility", "review", source_id))

    for pos, expected in sorted(insp.terminal_expected_diag.items()):
        candidate = cand_by_pos.get(pos)
        if candidate is None:
            fail_issues.append(IssueRef("terminal_record_missing", "utility", "fail", *pos))
            continue
        checked += 1
        if candidate.kind != RecordKind.TERMINAL_LINE:
            fail_issues.append(IssueRef("terminal_record_kind_mismatch", "utility", "fail", *pos))
            continue
        for key in ("status", "error", "line"):
            original, received = expected.get(key), candidate.fields.get(key)
            if type(original) is not type(received) or original != received:
                fail_issues.append(IssueRef("terminal_diagnostic_mismatch", "utility", "fail", *pos))
                break

    for pos in sorted(insp.terminal_expected_removed):
        candidate = cand_by_pos.get(pos)
        if candidate is None:
            review_issues.append(IssueRef("terminal_removed_marker_missing", "utility", "review", *pos))
            continue
        checked += 1
        if candidate.kind != RecordKind.UNCOVERED_SEGMENT or candidate.fields.get("status") != "[REMOVED]":
            fail_issues.append(IssueRef("terminal_removed_marker_corrupted", "utility", "fail", *pos))

    issues = fail_issues + review_issues
    if not issues:
        return SectionStatus.PASS, [], ["terminal_diagnostics_verified"], checked, 1
    status = SectionStatus.FAIL if fail_issues else SectionStatus.REVIEW
    return status, issues, [issue.code for issue in issues], checked, int(bool(insp.terminal_expected_diag))


def _query_summary(
    query: LocalDiagnosticQuery | None, request: RequestVerificationResult | None,
    tracebacks: Sequence[TracebackVerificationResult],
) -> dict[str, Any] | None:
    if query is None:
        return None
    summary = query.to_public_summary()
    if query.kind is QueryKind.HTTP_STATUS and request:
        summary.update(
            matched_count=max(0, request.original_match_count - request.missing_match_count),
            missing_match_count=request.missing_match_count, extra_match_count=request.extra_match_count,
        )
    elif query.kind is QueryKind.MISSING_MODULE and tracebacks:
        summary.update(
            matched_count=sum(result.matched_count for result in tracebacks),
            missing_match_count=sum(result.missing_match_count for result in tracebacks),
            extra_match_count=sum(result.extra_match_count for result in tracebacks),
        )
    return summary


@dataclass(slots=True)
class _UtilityEvidence:
    section: SectionResult
    issues: list[IssueRef]
    comparable_links: int
    applicable_queries: int
    query_summary: dict[str, Any] | None


def _verify_utility(
    inspection: _SourceInspection, parsed: ParsedExternalCandidate, *, config: RequestJSONLConfig,
    source_scopes: Mapping[int, str] | None, query: LocalDiagnosticQuery | None, max_correlation_pairs: int,
) -> _UtilityEvidence:
    request = None
    if inspection.request_sources:
        request = verify_request_correlation(
            inspection.request_sources, parsed, config=config, source_scopes=source_scopes,
            target_status=query.status_filter if query and query.kind is QueryKind.HTTP_STATUS else 504,
            max_correlation_pairs=max_correlation_pairs, source_adapted=inspection.request_adapted,
        )
    tracebacks = [verify_traceback_chain(src, parsed, query=query) for src in inspection.traceback_sources]
    results = [request, *tracebacks] if request else tracebacks
    statuses = [result.status for result in results]
    issues = [issue for result in results for issue in result.issues]
    reasons = [code for result in results for code in result.section.reason_codes]
    checked = request.compared_records if request else 0
    links = request.comparable_relations if request else 0
    queries = request.applicable_queries if request else 0
    for result in tracebacks:
        checked += result.compared_frames + result.compared_exceptions
        links += result.compared_frames
        queries += int(result.status is not SectionStatus.NA)
    if inspection.terminal_source_ids:
        status, details, codes, count, applicable = _verify_terminal_utility(inspection, parsed)
        statuses.append(status)
        reasons.extend(codes)
        issues.extend(details)
        checked += count
        links += count
        queries += applicable

    summary = _query_summary(query, request, tracebacks)
    if query and query.kind is not QueryKind.DEFAULT and "matched_count" not in summary:
        if "query_evidence_missing" not in reasons:
            issues.append(IssueRef("query_evidence_missing", "utility", "review"))
            statuses.append(SectionStatus.REVIEW)
            reasons.append("query_evidence_missing")
    section = SectionResult(
        "utility", _combine_statuses(statuses), tuple(dict.fromkeys(reasons)) or ("utility_not_applicable",),
        checked, len(issues),
    )
    return _UtilityEvidence(section, issues, links, queries, summary)


def _coverage(inspection: _SourceInspection, parsed: ParsedExternalCandidate) -> SectionResult:
    if inspection.has_source_error:
        source_status = SectionStatus.ERROR
    elif (inspection.uncovered_segments or not inspection.parsed_records
          or any(issue.severity != "info" for issue in inspection.issues)):
        source_status = SectionStatus.REVIEW
    else:
        source_status = SectionStatus.PASS
    reasons = dict.fromkeys(parsed.reason_codes)
    reasons.update(dict.fromkeys(issue.code for issue in inspection.issues))
    return SectionResult(
        "coverage", _combine_statuses((parsed.status, source_status)), tuple(reasons) or ("coverage_complete",),
        max(inspection.parsed_records, len(parsed.records)), len(parsed.issues) + len(inspection.issues),
    )


def audit_candidate(
    sources: Sequence[Source],
    candidate_bytes: bytes,
    *,
    profile: str | None = None,
    question: str = "",
    config: RequestJSONLConfig = DEFAULT_REQUEST_CONFIG,
    source_scopes: Mapping[int, str] | None = None,
    allowed_basenames: Collection[str] = (),
    manual_annotations: Sequence[ManualAnnotation] = (),
    max_issues: int = 100,
    mode: str = "audit",
    synthetic_demo: bool = False,
    effective_entities_override: int | None = None,
    query: LocalDiagnosticQuery | None = None,
    external_mapping: str = "auto",
    evidence_source: str = "unverified_local_input",
    max_correlation_pairs: int = 50000,
) -> AuditOutcome:
    """Independently verify final candidate bytes against original sources and policy.

    Never invokes projection or rendering generators and never accepts any alias
    mapping table.
    """
    sources = validate_source_batch(sources, question=question)
    if type(candidate_bytes) is not bytes:
        raise ContractError("invalid_candidate_bytes")
    if profile is not None and (type(profile) is not str or profile not in SUPPORTED_PROFILES):
        raise ContractError("unsupported_profile")
    if query is not None and not isinstance(query, LocalDiagnosticQuery):
        raise ContractError("invalid_query")
    chosen_profile = infer_source_profile(sources) if profile is None else profile
    insp = _inspect_sources_independently(
        sources,
        config=config,
        allowed_basenames=allowed_basenames,
        manual_annotations=manual_annotations,
    )

    parsed_cand = parse_external_candidate(
        candidate_bytes,
        expected_positions=insp.expected_positions if insp.expected_positions else None,
        external_mapping=external_mapping,
    )

    q_targets = _extract_question_targets(question, allowed_basenames=allowed_basenames)
    priv_res = verify_privacy_residuals(
        sources,
        parsed_cand,
        manual_annotations=manual_annotations,
        request_fields=config.request_fields,
        allowed_basenames=allowed_basenames,
        extra_targets=q_targets,
        allowed_missing_modules=(query.allowed_modules if query is not None and query.kind is QueryKind.MISSING_MODULE else ()),
        request_adapted=insp.request_adapted,
    )

    utility = _verify_utility(
        insp, parsed_cand, config=config, source_scopes=source_scopes, query=query,
        max_correlation_pairs=max_correlation_pairs,
    )
    # The optional generator metric is descriptive only and never influences
    # source inspection, privacy, query matching or the coverage verdict.
    effective_entities = (
        effective_entities_override
        if effective_entities_override is not None
        else priv_res.checked_targets
    )
    metrics = CoverageMetrics(
        source_count=len(sources),
        parsed_records=insp.parsed_records,
        effective_entities=effective_entities,
        comparable_links=utility.comparable_links,
        uncovered_segments=insp.uncovered_segments,
        applicable_queries=utility.applicable_queries,
    )

    report = build_audit_report(
        priv_res.section, utility.section, _coverage(insp, parsed_cand), metrics,
        issues=(*priv_res.issues, *utility.issues, *parsed_cand.issues, *insp.issues),
        max_issues=max_issues,
        mode=mode,
        profile=chosen_profile,
        synthetic_demo=synthetic_demo or parsed_cand.synthetic_demo,
        query_summary=utility.query_summary,
    )
    mapping_version = parsed_cand.mapping_version or "unmapped"
    credential = ExternalAuditCredential(
        raw_candidate_sha256=parsed_cand.raw_sha256,
        raw_candidate_bytes=parsed_cand.byte_length,
        mapping_version=mapping_version,
        mapped_candidate_sha256=parsed_cand.mapped_sha256,
        external_mapped=parsed_cand.external_mapped,
        aligned_record_count=len(parsed_cand.aligned_positions),
        exit_code=int(report.exit_code),
        report_format=report.format,
        evidence_source=evidence_source,
    )
    return AuditOutcome(report=report, parsed_candidate=parsed_cand, credential=credential)


def _diagnostic_only_report(
    *,
    sources: Sequence[Source],
    profile: str,
    status: SectionStatus,
    issues: Sequence[IssueRef],
    parsed_records: int,
    effective_entities: int,
    uncovered_segments: int,
    max_issues: int,
    synthetic_demo: bool,
    query_summary: Mapping[str, Any] | None = None,
) -> AuditReport:
    cov_issues = [i for i in issues if i.section == "coverage"]
    priv_issues = [i for i in issues if i.section == "privacy"]
    util_issues = [i for i in issues if i.section == "utility"]

    if status is SectionStatus.ERROR:
        cov_status = SectionStatus.ERROR
        priv_status = SectionStatus.NA
        util_status = SectionStatus.NA
    else:
        cov_status = SectionStatus.REVIEW
        priv_status = SectionStatus.REVIEW if priv_issues else SectionStatus.NA
        util_status = SectionStatus.REVIEW if util_issues else SectionStatus.NA

    privacy_sec = SectionResult(
        name="privacy",
        status=priv_status,
        reason_codes=tuple(dict.fromkeys(i.code for i in priv_issues)) or ("not_verified",),
        checked_count=0,
        issue_count=len(priv_issues),
    )
    utility_sec = SectionResult(
        name="utility",
        status=util_status,
        reason_codes=tuple(dict.fromkeys(i.code for i in util_issues)) or ("not_verified",),
        checked_count=0,
        issue_count=len(util_issues),
    )
    coverage_sec = SectionResult(
        name="coverage",
        status=cov_status,
        reason_codes=tuple(dict.fromkeys(i.code for i in cov_issues or issues)) or ("no_evidence",),
        checked_count=parsed_records,
        issue_count=len(cov_issues or issues),
    )
    metrics = CoverageMetrics(
        source_count=len(sources),
        parsed_records=parsed_records,
        effective_entities=effective_entities,
        comparable_links=0,
        uncovered_segments=uncovered_segments,
        applicable_queries=0,
    )
    return build_audit_report(
        privacy_sec,
        utility_sec,
        coverage_sec,
        metrics,
        issues=tuple(issues),
        max_issues=max_issues,
        mode="prepare",
        profile=profile,
        synthetic_demo=synthetic_demo,
        query_summary=query_summary,
    )


def prepare_candidate(
    sources: Sequence[Source],
    *,
    envelope_format: EnvelopeFormat | str = EnvelopeFormat.MARKDOWN,
    profile: str | None = None,
    question: str = "",
    config: RequestJSONLConfig = DEFAULT_REQUEST_CONFIG,
    source_scopes: Mapping[int, str] | None = None,
    allowed_basenames: Collection[str] = (),
    manual_annotations: Sequence[ManualAnnotation] = (),
    question_removals: Sequence[tuple[int, int]] = (),
    rng: Callable[[int], bytes] | None = None,
    max_issues: int = 100,
    input_revision: int = 1,
    policy_revision: int = 1,
    synthetic_demo: bool = False,
    query: LocalDiagnosticQuery | None = None,
    max_correlation_pairs: int = 50000,
) -> PrepareOutcome:
    """Project sources, serialize final bytes ONCE, and independently audit them.

    Returns an immutable ``VerifiedSnapshot`` ONLY when exit_code == 0.
    On exit 1, 2, or 3 returns local diagnostics only (``snapshot=None``).
    """
    # Audit remains usable without importing either generator module.
    from .project import project_validated_sources
    from .render import render_projection

    sources = validate_source_batch(sources, question=question)
    if query is not None and not isinstance(query, LocalDiagnosticQuery):
        raise ContractError("invalid_query")

    profile_invalid = profile is not None and (
        type(profile) is not str or profile not in SUPPORTED_PROFILES
    )
    chosen_profile = infer_source_profile(sources) if profile_invalid or profile is None else profile

    def diagnostic(status: SectionStatus, issues: Sequence[IssueRef], projection=None) -> PrepareOutcome:
        report = _diagnostic_only_report(
            sources=sources, profile=chosen_profile, status=status, issues=issues,
            parsed_records=len(projection.records) if projection else 0,
            effective_entities=projection.effective_entities if projection else 0,
            uncovered_segments=projection.uncovered_segments if projection else 0,
            max_issues=max_issues, synthetic_demo=synthetic_demo,
            query_summary=query.to_public_summary() if query else None,
        )
        return PrepareOutcome(report, None, input_revision, policy_revision)

    if profile_invalid:
        return diagnostic(
            SectionStatus.ERROR, (IssueRef("unsupported_profile", "coverage", "error"),),
        )

    if not sources:
        empty_issues = [IssueRef("no_evidence", "coverage", "review")]
        if query is not None:
            empty_issues.append(IssueRef("query_evidence_missing", "utility", "review"))
        return diagnostic(SectionStatus.REVIEW, empty_issues)

    projection = project_validated_sources(
        sources,
        profile=chosen_profile,
        question=question,
        config=config,
        source_scopes=source_scopes,
        allowed_basenames=allowed_basenames,
        manual_annotations=manual_annotations,
        question_removals=question_removals,
        rng=rng,
        synthetic_demo=synthetic_demo,
        query=query,
    )

    if projection.status is SectionStatus.ERROR:
        return diagnostic(SectionStatus.ERROR, projection.issues, projection)
    blocking = {"dangling_exception_connector", "repeat_count_exceeds_expansion_limit"}
    if projection.header is None or not projection.records or any(issue.code in blocking for issue in projection.issues):
        return diagnostic(SectionStatus.REVIEW, projection.issues, projection)

    try:
        rendered = render_projection(
            projection,
            envelope_format=envelope_format,
            revision=input_revision,
            allowed_basenames=allowed_basenames,
        )
    except ContractError as exc:
        return diagnostic(SectionStatus.ERROR, (IssueRef(exc.code, "coverage", "error"),), projection)

    audit_outcome = audit_candidate(
        sources,
        rendered.payload_bytes,
        profile=chosen_profile,
        question=question,
        config=config,
        source_scopes=source_scopes,
        allowed_basenames=allowed_basenames,
        manual_annotations=manual_annotations,
        max_issues=max_issues,
        mode="prepare",
        synthetic_demo=synthetic_demo,
        effective_entities_override=projection.effective_entities,
        query=query,
        max_correlation_pairs=max_correlation_pairs,
    )

    if audit_outcome.report.exit_code is ExitCode.PASS:
        snapshot = VerifiedSnapshot(
            envelope_format=rendered.envelope_format,
            payload_bytes=rendered.payload_bytes,
            profile=audit_outcome.report.profile,
            input_revision=input_revision,
            policy_revision=policy_revision,
            report=audit_outcome.report,
            record_count=len(rendered.records),
            byte_length=rendered.byte_length,
        )
    else:
        snapshot = None

    return PrepareOutcome(
        report=audit_outcome.report,
        snapshot=snapshot,
        input_revision=input_revision,
        policy_revision=policy_revision,
    )


class PrepareSession:
    """Revision-tracked session controller gating exportable VerifiedSnapshots.

    Any change to sources, question, envelope format, or policy immediately
    increments the matching revision and clears ``active_snapshot``. Stale or
    out-of-order background completions are rejected by ``commit_prepare``.
    """

    def __init__(self, *, on_clear: Callable[[], None] | None = None) -> None:
        self._on_clear = on_clear
        self._input_revision = 1
        self._policy_revision = 1
        self._next_run_id = 1
        self._inputs = _PrepareInputs()
        self._pending: PrepareToken | None = None
        self._active_snapshot: VerifiedSnapshot | None = None
        self._last_report: AuditReport | None = None

    @property
    def busy(self) -> bool:
        return self._pending is not None

    @property
    def question_error(self) -> str | None:
        return self._inputs.question_error

    @property
    def query_error(self) -> str | None:
        return self._inputs.query_error

    @property
    def input_revision(self) -> int:
        return self._input_revision

    @property
    def policy_revision(self) -> int:
        return self._policy_revision

    @property
    def active_snapshot(self) -> VerifiedSnapshot | None:
        return self._active_snapshot

    @property
    def last_report(self) -> AuditReport | None:
        return self._last_report

    @property
    def sources(self) -> tuple[Source, ...]:
        return self._inputs.sources

    @property
    def question(self) -> str:
        return self._inputs.question

    @property
    def query(self) -> LocalDiagnosticQuery:
        return self._inputs.query

    @property
    def envelope_format(self) -> EnvelopeFormat:
        return self._inputs.envelope_format

    @property
    def profile(self) -> str | None:
        return self._inputs.profile

    @property
    def config(self) -> RequestJSONLConfig:
        return self._inputs.config

    @property
    def source_scopes(self) -> Mapping[int, str]:
        return self._inputs.source_scopes

    @property
    def allowed_basenames(self) -> frozenset[str]:
        return self._inputs.allowed_basenames

    @property
    def manual_annotations(self) -> tuple[ManualAnnotation, ...]:
        return self._inputs.manual_annotations

    @property
    def question_removals(self) -> tuple[tuple[int, int], ...]:
        return self._inputs.question_removals

    @property
    def synthetic_demo(self) -> bool:
        return self._inputs.synthetic_demo

    def _revoke(self) -> None:
        self._pending = None
        self._active_snapshot = None
        self._last_report = None

    def _change_policy(self, **changes: Any) -> None:
        self._policy_revision += 1
        self._revoke()
        self._inputs = replace(self._inputs, **changes)

    def set_query(self, query: LocalDiagnosticQuery, *, error: str | None = None) -> None:
        if not isinstance(query, LocalDiagnosticQuery):
            self._change_policy(query_error="invalid_query")
            raise ContractError("invalid_query")
        self._change_policy(query=query, query_error=error)

    def set_sources(self, sources: Sequence[Source], *, synthetic_demo: bool = False) -> None:
        self._input_revision += 1
        self._revoke()
        # A rejected draft remains editable and blocks verification until corrected.
        try:
            checked = validate_source_batch(sources, question="" if self.question_error else self.question)
        except ContractError:
            self._inputs = replace(self._inputs, sources=(), synthetic_demo=False, manual_annotations=(), source_scopes=MappingProxyType({}))
            raise
        # Coordinates survive only while the identical source occupies that slot.
        retained = {new.source_id for old, new in zip(self.sources, checked) if old is new}
        annotations = tuple(a for a in self.manual_annotations if a.location.source in retained)
        scopes = self.source_scopes
        if self.sources:
            scopes = MappingProxyType({key: value for key, value in scopes.items() if key in retained})
        self._inputs = replace(
            self._inputs, sources=checked, synthetic_demo=synthetic_demo,
            manual_annotations=annotations, source_scopes=scopes,
        )

    def set_question(self, question: str) -> None:
        self._input_revision += 1
        self._revoke()
        try:
            validate_source_batch(self.sources, question=question)
        except ContractError as exc:
            draft = question if type(question) is str else ""
            self._inputs = replace(self._inputs, question=draft, question_error=exc.code, question_removals=())
            raise
        self._inputs = replace(self._inputs, question=question, question_error=None, question_removals=())

    def set_envelope_format(self, envelope_format: EnvelopeFormat | str) -> None:
        self._change_policy(envelope_format=EnvelopeFormat(envelope_format))

    def set_profile(self, profile: str | None) -> None:
        self._change_policy(profile=profile)

    def set_policy(
        self,
        *,
        source_scopes: Mapping[int, str] | None = None,
        allowed_basenames: Collection[str] | None = None,
        manual_annotations: Sequence[ManualAnnotation] | None = None,
        question_removals: Sequence[tuple[int, int]] | None = None,
        config: RequestJSONLConfig | None = None,
    ) -> None:
        self._change_policy(
            source_scopes=self.source_scopes if source_scopes is None else MappingProxyType(dict(source_scopes)),
            allowed_basenames=self.allowed_basenames if allowed_basenames is None else frozenset(allowed_basenames),
            manual_annotations=self.manual_annotations if manual_annotations is None else tuple(manual_annotations),
            question_removals=self.question_removals if question_removals is None else tuple((start, end) for start, end in question_removals),
            config=self.config if config is None else config,
        )

    def add_manual_annotation(self, annotation: ManualAnnotation) -> None:
        self._change_policy(manual_annotations=(*self.manual_annotations, annotation))

    def clear(self) -> None:
        self._input_revision += 1
        self._policy_revision += 1
        self._inputs = _PrepareInputs()
        self._revoke()
        if self._on_clear is not None:
            self._on_clear()

    def begin_prepare(self) -> PrepareToken:
        """Only one completion may be pending, including for unchanged inputs."""
        self._revoke()
        self._pending = PrepareToken(self._next_run_id, self.input_revision, self.policy_revision, self._inputs)
        self._next_run_id += 1
        return self._pending

    @staticmethod
    def run_for_token(
        token: PrepareToken,
        *,
        rng: Callable[[int], bytes] | None = None,
        max_issues: int = 100,
    ) -> PrepareOutcome:
        inputs = token._inputs
        error = inputs.question_error or inputs.query_error
        if error:
            return PrepareSession.failed_prepare(token, error, max_issues=max_issues)
        outcome = prepare_candidate(
            inputs.sources,
            envelope_format=inputs.envelope_format,
            profile=inputs.profile,
            question=inputs.question,
            config=inputs.config,
            source_scopes=inputs.source_scopes,
            allowed_basenames=inputs.allowed_basenames,
            manual_annotations=inputs.manual_annotations,
            question_removals=inputs.question_removals,
            rng=rng,
            max_issues=max_issues,
            input_revision=token.input_revision,
            policy_revision=token.policy_revision,
            synthetic_demo=inputs.synthetic_demo,
            query=inputs.query if inputs.query.kind is not QueryKind.DEFAULT else None,
        )
        return replace(outcome, _run=token._run)

    @staticmethod
    def failed_prepare(token: PrepareToken, code: str, *, max_issues: int = 100) -> PrepareOutcome:
        """Invalid drafts and worker failures cannot manufacture a passing report."""
        inputs = token._inputs
        # A rejected profile cannot itself be serialized into the error report.
        profile = inputs.profile
        if profile is not None and (type(profile) is not str or profile not in SUPPORTED_PROFILES):
            profile = None
            code = "unsupported_profile"
        report = _diagnostic_only_report(
            sources=inputs.sources,
            profile=infer_source_profile(inputs.sources) if profile is None else profile,
            status=SectionStatus.ERROR,
            issues=(IssueRef(code=code, section="coverage", severity="error"),),
            parsed_records=0,
            effective_entities=0,
            uncovered_segments=0,
            max_issues=max_issues,
            synthetic_demo=inputs.synthetic_demo,
            query_summary=inputs.query.to_public_summary() if inputs.query.kind is not QueryKind.DEFAULT else None,
        )
        return PrepareOutcome(report, None, token.input_revision, token.policy_revision, token._run)

    def commit_prepare(self, token: PrepareToken, outcome: PrepareOutcome) -> bool:
        """Identity also rejects tokens issued by other sessions at the same revisions."""
        if (
            token is not self._pending or outcome._run is not token._run
            or outcome.input_revision != self.input_revision
            or outcome.policy_revision != self.policy_revision
        ):
            return False
        self._pending = None
        self._last_report = outcome.report
        self._active_snapshot = outcome.snapshot if outcome.approved else None
        return True

    def audit_external(self, candidate: bytes) -> AuditOutcome:
        """An external verdict supersedes pending tasks and never installs external bytes."""
        previous = self.active_snapshot
        self._revoke()
        error = self.question_error or self.query_error
        if error:
            raise ContractError(error)
        outcome = audit_candidate(
            self.sources, candidate, profile=self.profile, question=self.question,
            config=self.config, source_scopes=self.source_scopes, allowed_basenames=self.allowed_basenames,
            manual_annotations=self.manual_annotations, synthetic_demo=self.synthetic_demo,
            query=self.query if self.query.kind is not QueryKind.DEFAULT else None,
        )
        if outcome.approved:
            self._active_snapshot = previous
        self._last_report = outcome.report
        return outcome

    def prepare_now(
        self,
        *,
        rng: Callable[[int], bytes] | None = None,
        max_issues: int = 100,
    ) -> PrepareOutcome:
        """Synchronous convenience wrapper: begin -> run -> commit."""
        token = self.begin_prepare()
        try:
            outcome = self.run_for_token(token, rng=rng, max_issues=max_issues)
            self.commit_prepare(token, outcome)
            return outcome
        finally:
            # A reentrant callback may have begun a newer verification.
            if self._pending is token:
                self._pending = None

    def is_snapshot_valid(self, snapshot: VerifiedSnapshot | None) -> bool:
        if snapshot is None or self._active_snapshot is None:
            return False
        return (
            snapshot is self._active_snapshot
            and snapshot.input_revision == self._input_revision
            and snapshot.policy_revision == self._policy_revision
        )
