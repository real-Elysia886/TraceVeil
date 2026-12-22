"""End-to-end prepare/audit shared service with immutable verified snapshots (V2-03-10).

Design invariants:
- ``audit_candidate`` runs purely on ``(sources, candidate_bytes, policy)`` via
  independent parsers and verifiers (V2-03-05, V2-03-06, V2-03-07, V2-03-08,
  V2-03-09) and NEVER imports or invokes the projection/render generators.
- ``prepare_candidate`` projects sources (V2-03-03), renders final bytes ONCE
  (V2-03-04), and feeds those exact bytes plus the exact original inputs/policy
  into ``audit_candidate`` without passing any alias mapping table.
- ``VerifiedSnapshot`` is an immutable frozen artifact bound to
  ``(input_revision, policy_revision)`` and can ONLY be constructed when
  ``report.exit_code is ExitCode.PASS`` (exit 0). Any failure (1), error (2),
  or review (3) returns local public diagnostics only with ``snapshot=None``.
- ``PrepareSession`` tracks monotonic input & policy revisions so any mutation
  immediately invalidates prior snapshots and late/stale background task
  completions can never restore approval.
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass, field
import json
import re
from typing import Any, Collection, Mapping, Sequence

from .adapter_jsonl import (
    AdapterResult,
    DEFAULT_REQUEST_CONFIG,
    RequestJSONLConfig,
    adapt_jsonl_source,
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
    validate_source_batch,
)
from .detect_entities import detect_entities_in_text
from .detect_secrets import ALL_HIGH_RISK_KEYS, detect_high_risk_in_text
from .policy import ManualAnnotation
from .reporting import build_audit_report
from .verify_privacy import verify_privacy_residuals
from .verify_request import verify_request_correlation
from .verify_traceback import verify_traceback_chain

_KNOWN_JSONL_ENTITY_KEYS: frozenset[str] = frozenset(
    {
        "host",
        "hostname",
        "fqdn",
        "server",
        "user",
        "username",
        "email",
        "user_email",
        "ip",
        "client_ip",
        "source_ip",
        "dest_ip",
        "file",
        "id",
    }
)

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


def _norm_key(key: str) -> str:
    return key.strip().lower().replace("-", "_")


_ORACLE_MISSING = object()
_ORACLE_AMBIGUOUS = object()


def _oracle_pairs(items):
    result = {}
    for key, value in items:
        if key in result:
            raise ValueError("duplicate_json_key")
        result[key] = value
    return result


def _oracle_nonfinite(_token):
    raise ValueError("nonfinite_json_number")


def _oracle_resolve(document: Mapping[str, Any], path: str) -> Any:
    if "." not in path:
        return document[path] if path in document else _ORACLE_MISSING
    literal = path in document
    current: Any = document
    for part in path.split("."):
        if type(current) is not dict or part not in current:
            current = _ORACLE_MISSING
            break
        current = current[part]
    if literal and current is not _ORACLE_MISSING:
        return _ORACLE_AMBIGUOUS
    if literal:
        return document[path]
    return current


def _oracle_row_bindings(document: Mapping[str, Any], config: RequestJSONLConfig) -> tuple[Any, ...]:
    resolved_requests = [_oracle_resolve(document, path) for path in config.request_fields]
    request_matches = [value for value in resolved_requests if value is not _ORACLE_MISSING]
    request = (
        request_matches[0]
        if len(request_matches) == 1
        and _ORACLE_AMBIGUOUS not in request_matches
        and type(request_matches[0]) in (str, int)
        and request_matches[0] != ""
        else _ORACLE_MISSING
    )
    status_raw = _oracle_resolve(document, config.status_field)
    status = status_raw if type(status_raw) is int and status_raw >= 1 else _ORACLE_MISSING
    event_raw = _oracle_resolve(document, config.event_field)
    event = event_raw if type(event_raw) is str and event_raw else _ORACLE_MISSING
    line_raw = _oracle_resolve(document, config.line_field)
    line = line_raw if type(line_raw) is int and line_raw >= 1 else _ORACLE_MISSING
    return request, status, event, line


def _independent_request_binding_oracle(source: Source, config: RequestJSONLConfig) -> tuple[Any, ...]:
    """Read only request bindings for validating an optional adapter cache.

    This deliberately uses a tiny stdlib JSON/dotted-path reader instead of the
    adapter implementation.  It catches a cache object that has lost a nested
    request alias before the cached result reaches request/privacy verification.
    """
    bindings: list[Any] = []
    for physical_line in source.raw_text.splitlines(keepends=True):
        line = physical_line.rstrip("\r\n")
        try:
            document = json.loads(
                line,
                object_pairs_hook=_oracle_pairs,
                parse_constant=_oracle_nonfinite,
            )
        except (TypeError, ValueError, RecursionError):
            bindings.append(("invalid",))
            continue
        if type(document) is not dict:
            bindings.append(("invalid",))
            continue
        bindings.append(_oracle_row_bindings(document, config))
    return tuple(bindings)


def _cached_request_bindings(adapted: AdapterResult) -> tuple[Any, ...]:
    return tuple(
        (
            rec.resolved_fields.get("request", _ORACLE_MISSING),
            rec.resolved_fields.get("status", _ORACLE_MISSING),
            rec.resolved_fields.get("event", _ORACLE_MISSING),
            rec.resolved_fields.get("line", _ORACLE_MISSING),
        )
        for rec in adapted.records
    )


def _combine_statuses(statuses: Sequence[SectionStatus]) -> SectionStatus:
    if not statuses:
        return SectionStatus.NA
    return max(statuses, key=lambda s: _STATUS_PRIORITY[s])


def _infer_profile(sources: Sequence[Source]) -> str:
    if not sources:
        return "mixed"
    kinds = {src.declared_kind for src in sources}
    if kinds == {InputKind.REQUEST_JSONL}:
        return "request"
    if kinds == {InputKind.PYTHON_TRACEBACK}:
        return "traceback"
    if kinds <= {InputKind.TERMINAL_TEXT, InputKind.UNKNOWN}:
        return "terminal"
    return "mixed"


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

    @property
    def exit_code(self) -> int:
        return int(self.report.exit_code)

    @property
    def approved(self) -> bool:
        return self.snapshot is not None and self.report.exit_code is ExitCode.PASS


@dataclass(frozen=True, slots=True)
class PrepareToken:
    """Revision stamp captured before launching a prepare run (sync or worker thread)."""

    run_id: int
    input_revision: int
    policy_revision: int


@dataclass(slots=True)
class _SourceInspection:
    expected_positions: set[tuple[int, int]]
    parsed_records: int
    uncovered_segments: int
    has_source_error: bool
    issues: list[IssueRef]
    terminal_expected_diag: dict[tuple[int, int], dict[str, Any]]
    terminal_expected_positions: set[tuple[int, int]]
    terminal_raw_diagnostics: dict[int, list[tuple[str, Any]]]
    terminal_ambiguous_sources: set[int]
    terminal_expected_removed: set[tuple[int, int]]
    terminal_source_ids: set[int]
    traceback_sources: list[Source]
    request_sources: list[Source]
    request_adapted: dict[int, Any]


def _inspect_sources_independently(
    sources: Sequence[Source],
    *,
    config: RequestJSONLConfig,
    allowed_basenames: Collection[str],
    manual_annotations: Sequence[ManualAnnotation],
    _adapted_request_sources: Mapping[int, Any] | None = None,
    _validate_adapter_cache: bool = True,
) -> _SourceInspection:
    expected_positions: set[tuple[int, int]] = set()
    parsed_records = 0
    uncovered_segments = 0
    has_source_error = False
    issues: list[IssueRef] = []
    terminal_expected_diag: dict[tuple[int, int], dict[str, Any]] = {}
    terminal_expected_positions: set[tuple[int, int]] = set()
    terminal_raw_diagnostics: dict[int, list[tuple[str, Any]]] = {}
    terminal_ambiguous_sources: set[int] = set()
    terminal_expected_removed: set[tuple[int, int]] = set()
    terminal_source_ids: set[int] = set()
    traceback_sources: list[Source] = []
    request_sources: list[Source] = []
    request_adapted: dict[int, Any] = {}

    req_field_set = set(config.request_fields)
    diag_field_set = {config.status_field, config.event_field, config.line_field}
    configured_roots = {
        field_name.split(".", 1)[0]
        for field_name in (*config.request_fields, *diag_field_set)
    }

    for src in sources:
        if src.declared_kind is InputKind.REQUEST_JSONL:
            request_sources.append(src)
            cached = (
                _adapted_request_sources.get(src.source_id)
                if isinstance(_adapted_request_sources, Mapping)
                else None
            )
            cached_valid = (
                type(cached) is tuple
                and len(cached) == 3
                and cached[0] is src
                and cached[2] == config
                and isinstance(cached[1], AdapterResult)
                and cached[1].source_id == src.source_id
            )
            if cached_valid and not _validate_adapter_cache:
                adapted = cached[1]
            elif cached_valid:
                cached_adapter = cached[1]
                oracle = _independent_request_binding_oracle(src, config)
                adapted = (
                    cached_adapter
                    if _cached_request_bindings(cached_adapter) == oracle
                    else adapt_jsonl_source(src, config=config)
                )
            else:
                adapted = adapt_jsonl_source(src, config=config)
            request_adapted[src.source_id] = adapted
            if adapted.status is SectionStatus.ERROR:
                has_source_error = True
                issues.extend(adapted.issues)
                continue
            if adapted.status is SectionStatus.REVIEW:
                issues.extend(adapted.issues)
            for rec in adapted.records:
                loc = rec.location
                expected_positions.add((loc.source, loc.record))
                parsed_records += 1
                for key, val in rec.raw_fields.items():
                    if key in req_field_set or key in diag_field_set or key in configured_roots:
                        continue
                    nk = _norm_key(key)
                    if nk in ALL_HIGH_RISK_KEYS or nk in _KNOWN_JSONL_ENTITY_KEYS:
                        continue
                    uncovered_segments += 1
                    issues.append(
                        IssueRef(
                            code="uncovered_free_text" if (type(val) is str and val.strip()) else "dropped_unapproved_field",
                            section="coverage",
                            severity="review",
                            source=loc.source,
                            record=loc.record,
                            line=loc.line,
                            category=FindingCategory.UNCOVERED_TEXT if (type(val) is str and val.strip()) else None,
                        )
                    )
        elif src.declared_kind is InputKind.PYTHON_TRACEBACK:
            traceback_sources.append(src)
            parsed_tb = parse_python_traceback(src, allowed_basenames=allowed_basenames)
            if parsed_tb.status is SectionStatus.ERROR:
                has_source_error = True
                issues.extend(parsed_tb.issues)
                continue
            if parsed_tb.status is SectionStatus.REVIEW:
                issues.extend(parsed_tb.issues)
            for rec in parsed_tb.records:
                loc = rec.location
                expected_positions.add((loc.source, loc.record))
                parsed_records += 1
        else:
            terminal_source_ids.add(src.source_id)
            raw_expected, raw_tokens, raw_ambiguous = _scan_terminal_diagnostics_independently(
                src,
                manual_annotations=manual_annotations,
            )
            terminal_expected_diag.update(dict(raw_expected))
            terminal_raw_diagnostics[src.source_id] = raw_tokens
            if raw_ambiguous:
                terminal_ambiguous_sources.add(src.source_id)
            parsed_term = parse_terminal_source(
                src,
                question="",
                allowed_basenames=allowed_basenames,
                manual_annotations=manual_annotations,
            )
            if parsed_term.status is SectionStatus.ERROR:
                has_source_error = True
                issues.extend(parsed_term.issues)
                continue
            issues.extend(issue for issue in parsed_term.issues if issue.severity == "info")
            if parsed_term.status is SectionStatus.REVIEW:
                issues.extend(issue for issue in parsed_term.issues if issue.severity != "info")
            uncovered_segments += len(parsed_term.uncovered_segments)
            for rec in parsed_term.records:
                loc = rec.location
                pos = (loc.source, loc.record)
                expected_positions.add(pos)
                terminal_expected_positions.add(pos)
                parsed_records += 1
                if rec.kind is RecordKind.UNCOVERED_SEGMENT:
                    terminal_expected_removed.add(pos)

    return _SourceInspection(
        expected_positions=expected_positions,
        parsed_records=parsed_records,
        uncovered_segments=uncovered_segments,
        has_source_error=has_source_error,
        issues=issues,
        terminal_expected_diag=terminal_expected_diag,
        terminal_expected_positions=terminal_expected_positions,
        terminal_raw_diagnostics=terminal_raw_diagnostics,
        terminal_ambiguous_sources=terminal_ambiguous_sources,
        terminal_expected_removed=terminal_expected_removed,
        terminal_source_ids=terminal_source_ids,
        traceback_sources=traceback_sources,
        request_sources=request_sources,
        request_adapted=request_adapted,
    )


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
    if not insp.terminal_source_ids:
        return SectionStatus.NA, [], [], 0, 0

    if parsed_candidate.status is SectionStatus.ERROR:
        issue = IssueRef(code="candidate_unreadable", section="utility", severity="error")
        return SectionStatus.ERROR, [issue], ["candidate_unreadable"], 0, 0

    if parsed_candidate.envelope_format is None and not parsed_candidate.external_mapped:
        issue = IssueRef(code="unsupported_candidate_format", section="utility", severity="review")
        return SectionStatus.REVIEW, [issue], ["unsupported_candidate_format"], 0, 0

    cand_by_pos = {
        rec.position_key: rec
        for rec in parsed_candidate.records
        if rec.source in insp.terminal_source_ids
    }

    fail_issues: list[IssueRef] = []
    review_issues: list[IssueRef] = []
    checked = 0

    for candidate_record in parsed_candidate.records:
        position = candidate_record.position_key
        if (
            candidate_record.source in insp.terminal_source_ids
            and candidate_record.kind == str(RecordKind.TERMINAL_LINE)
            and position not in insp.terminal_expected_positions
        ):
            fail_issues.append(
                IssueRef(
                    code="terminal_unexpected_record",
                    section="utility",
                    severity="fail",
                    source=position[0],
                    record=position[1],
                )
            )

    if not insp.terminal_expected_diag and not insp.terminal_ambiguous_sources:
        review_issues.append(
            IssueRef(code="no_terminal_diagnostic_evidence", section="utility", severity="review")
        )

    for source_id in sorted(insp.terminal_ambiguous_sources):
        expected_tokens = insp.terminal_raw_diagnostics.get(source_id, [])
        actual_tokens: list[tuple[str, Any]] = []
        for candidate_record in parsed_candidate.records:
            if (
                candidate_record.source == source_id
                and candidate_record.kind == str(RecordKind.TERMINAL_LINE)
            ):
                actual_tokens.extend(
                    (key, value)
                    for key, value in candidate_record.fields.items()
                    if key in {"status", "error", "line"}
                )
        checked += len(expected_tokens)
        if expected_tokens != actual_tokens:
            fail_issues.append(
                IssueRef(
                    code="terminal_ambiguous_diagnostics_dropped_or_changed",
                    section="utility",
                    severity="fail",
                    source=source_id,
                )
            )
        else:
            review_issues.append(
                IssueRef(
                    code="ambiguous_same_line_diagnostics",
                    section="utility",
                    severity="review",
                    source=source_id,
                )
            )

    for pos, expected_fields in sorted(insp.terminal_expected_diag.items()):
        cand_rec = cand_by_pos.get(pos)
        if cand_rec is None:
            fail_issues.append(
                IssueRef(
                    code="terminal_record_missing",
                    section="utility",
                    severity="fail",
                    source=pos[0],
                    record=pos[1],
                )
            )
            continue
        checked += 1
        if cand_rec.kind != str(RecordKind.TERMINAL_LINE):
            fail_issues.append(
                IssueRef(
                    code="terminal_record_kind_mismatch",
                    section="utility",
                    severity="fail",
                    source=pos[0],
                    record=pos[1],
                )
            )
            continue
        for key in ("status", "error", "line"):
            exp_val = expected_fields.get(key)
            got_val = cand_rec.fields.get(key)
            if type(exp_val) is not type(got_val) or exp_val != got_val:
                fail_issues.append(
                    IssueRef(
                        code="terminal_diagnostic_mismatch",
                        section="utility",
                        severity="fail",
                        source=pos[0],
                        record=pos[1],
                    )
                )
                break

    for pos in sorted(insp.terminal_expected_removed):
        cand_rec = cand_by_pos.get(pos)
        if cand_rec is None:
            review_issues.append(
                IssueRef(
                    code="terminal_removed_marker_missing",
                    section="utility",
                    severity="review",
                    source=pos[0],
                    record=pos[1],
                )
            )
            continue
        checked += 1
        if (
            cand_rec.kind != str(RecordKind.UNCOVERED_SEGMENT)
            or cand_rec.fields.get("status") != "[REMOVED]"
        ):
            fail_issues.append(
                IssueRef(
                    code="terminal_removed_marker_corrupted",
                    section="utility",
                    severity="fail",
                    source=pos[0],
                    record=pos[1],
                )
            )

    all_issues = fail_issues + review_issues
    if fail_issues:
        return (
            SectionStatus.FAIL,
            all_issues,
            [i.code for i in all_issues],
            checked,
            1 if insp.terminal_expected_diag else 0,
        )
    if review_issues:
        return (
            SectionStatus.REVIEW,
            all_issues,
            [i.code for i in all_issues],
            checked,
            1 if insp.terminal_expected_diag else 0,
        )
    return (
        SectionStatus.PASS,
        [],
        ["terminal_diagnostics_verified"],
        checked,
        1,
    )


def _audit_candidate_with_cache(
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
    _adapted_request_sources: Mapping[int, Any] | None = None,
    _validate_adapter_cache: bool = True,
) -> AuditOutcome:
    """Independently verify final candidate bytes against original sources and policy.

    Never invokes projection or rendering generators and never accepts any alias
    mapping table.
    """
    if type(candidate_bytes) is not bytes:
        raise ContractError("invalid_candidate_bytes")
    if not isinstance(sources, (list, tuple)) or any(not isinstance(s, Source) for s in sources):
        raise ContractError("invalid_sources")
    if query is not None and not isinstance(query, LocalDiagnosticQuery):
        raise ContractError("invalid_query")
    if query is not None and query.kind is QueryKind.MISSING_MODULE and not query.allowed_modules:
        issue = IssueRef(code="query_evidence_missing", section="utility", severity="review")
        report = _diagnostic_only_report(
            sources=sources,
            profile=profile or _infer_profile(sources),
            status=SectionStatus.REVIEW,
            issues=(issue,),
            parsed_records=0,
            effective_entities=0,
            uncovered_segments=0,
            max_issues=max_issues,
            synthetic_demo=synthetic_demo,
            query_summary=query.to_public_summary(),
        )
        parsed = ParsedExternalCandidate(
            status=SectionStatus.REVIEW,
            envelope_format=None,
            profile=profile,
            synthetic_demo=False,
            records=(),
            aligned_positions=(),
            missing_positions=(),
            unexpected_positions=(),
            byte_length=len(candidate_bytes),
            issues=(issue,),
            reason_codes=(issue.code,),
        )
        return AuditOutcome(report=report, parsed_candidate=parsed)
    chosen_profile = profile or _infer_profile(sources)
    insp = _inspect_sources_independently(
        sources,
        config=config,
        allowed_basenames=allowed_basenames,
        manual_annotations=manual_annotations,
        _adapted_request_sources=_adapted_request_sources,
        _validate_adapter_cache=_validate_adapter_cache,
    )

    parsed_cand = parse_external_candidate(
        candidate_bytes,
        expected_positions=insp.expected_positions if insp.expected_positions else None,
        external_mapping=external_mapping,
    )

    # 1. Privacy section (V2-03-06).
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

    # 2. Utility section (V2-03-07 request + V2-03-08 traceback + terminal verifier).
    util_statuses: list[SectionStatus] = []
    util_reasons: list[str] = []
    util_issues: list[IssueRef] = []
    util_checked = 0
    comparable_relations = 0
    applicable_queries = 0
    request_result = None
    traceback_results = []

    if insp.request_sources:
        req_res = verify_request_correlation(
            sources,
            parsed_cand,
            config=config,
            source_scopes=source_scopes,
            target_status=(query.status_filter if query is not None and query.kind is QueryKind.HTTP_STATUS else 504),
            max_correlation_pairs=max_correlation_pairs,
            source_adapted=insp.request_adapted,
        )
        request_result = req_res
        util_statuses.append(req_res.status)
        util_reasons.extend(req_res.section.reason_codes)
        util_issues.extend(req_res.issues)
        util_checked += req_res.compared_records
        comparable_relations += req_res.comparable_relations
        applicable_queries += req_res.applicable_queries

    if insp.traceback_sources:
        for tb_src in insp.traceback_sources:
            tb_res = verify_traceback_chain(tb_src, parsed_cand, query=query)
            traceback_results.append(tb_res)
            util_statuses.append(tb_res.status)
            util_reasons.extend(tb_res.section.reason_codes)
            util_issues.extend(tb_res.issues)
            util_checked += tb_res.compared_frames + tb_res.compared_exceptions
            comparable_relations += tb_res.compared_frames
            if tb_res.status is not SectionStatus.NA:
                applicable_queries += 1

    if insp.terminal_source_ids:
        t_status, t_issues, t_reasons, t_checked, t_queries = _verify_terminal_utility(
            insp, parsed_cand
        )
        util_statuses.append(t_status)
        util_reasons.extend(t_reasons)
        util_issues.extend(t_issues)
        util_checked += t_checked
        comparable_relations += t_checked
        applicable_queries += t_queries

    query_summary = None
    if query is not None:
        query_summary = query.to_public_summary()
        if query.kind is QueryKind.HTTP_STATUS:
            if request_result is None:
                issue = IssueRef(code="query_evidence_missing", section="utility", severity="review")
                util_issues.append(issue)
                util_statuses.append(SectionStatus.REVIEW)
                util_reasons.append(issue.code)
            else:
                query_summary = {
                    **query_summary,
                    "matched_count": max(
                        0,
                        request_result.original_match_count - request_result.missing_match_count,
                    ),
                    "missing_match_count": request_result.missing_match_count,
                    "extra_match_count": request_result.extra_match_count,
                }
        elif query.kind is QueryKind.MISSING_MODULE:
            if not insp.traceback_sources:
                if not any(issue.code == "query_evidence_missing" for issue in util_issues):
                    issue = IssueRef(code="query_evidence_missing", section="utility", severity="review")
                    util_issues.append(issue)
                    util_statuses.append(SectionStatus.REVIEW)
                    util_reasons.append(issue.code)
            else:
                query_summary = {
                    **query_summary,
                    "matched_count": sum(result.matched_count for result in traceback_results),
                    "missing_match_count": sum(result.missing_match_count for result in traceback_results),
                    "extra_match_count": sum(result.extra_match_count for result in traceback_results),
                }

    if util_statuses:
        util_status = _combine_statuses(util_statuses)
        dedup_util_reasons = tuple(dict.fromkeys(util_reasons))
    else:
        util_status = SectionStatus.NA
        dedup_util_reasons = ("utility_not_applicable",)

    utility_section = SectionResult(
        name="utility",
        status=util_status,
        reason_codes=dedup_util_reasons,
        checked_count=util_checked,
        issue_count=len(util_issues),
    )

    # 3. Coverage section (candidate parser alignment + source parsing + uncovered counts).
    cov_issues: list[IssueRef] = []
    for iss in parsed_cand.issues:
        cov_issues.append(iss)
    for iss in insp.issues:
        cov_issues.append(iss)

    cov_statuses = [parsed_cand.status]
    if insp.has_source_error:
        cov_statuses.append(SectionStatus.ERROR)
    elif (
        any(issue.severity != "info" for issue in insp.issues)
        or insp.uncovered_segments > 0
        or not sources
        or insp.parsed_records == 0
    ):
        cov_statuses.append(SectionStatus.REVIEW)
    else:
        cov_statuses.append(SectionStatus.PASS)

    cov_status = _combine_statuses(cov_statuses)
    cov_reasons = tuple(
        dict.fromkeys(
            list(parsed_cand.reason_codes)
            + [i.code for i in insp.issues]
        )
    ) or ("coverage_complete",)

    coverage_section = SectionResult(
        name="coverage",
        status=cov_status,
        reason_codes=cov_reasons,
        checked_count=max(insp.parsed_records, len(parsed_cand.records)),
        issue_count=len(cov_issues),
    )

    effective_entities = (
        effective_entities_override
        if effective_entities_override is not None
        else priv_res.checked_targets
    )
    metrics = CoverageMetrics(
        source_count=len(sources),
        parsed_records=insp.parsed_records,
        effective_entities=effective_entities,
        comparable_links=comparable_relations,
        uncovered_segments=insp.uncovered_segments,
        applicable_queries=applicable_queries,
    )

    all_issues = tuple(priv_res.issues) + tuple(util_issues) + tuple(cov_issues)
    report = build_audit_report(
        priv_res.section,
        utility_section,
        coverage_section,
        metrics,
        issues=all_issues,
        max_issues=max_issues,
        mode=mode,
        profile=chosen_profile,
        synthetic_demo=synthetic_demo or parsed_cand.synthetic_demo,
        query_summary=query_summary,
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
    """Independently audit candidate bytes on the public uncached parser path."""
    validate_source_batch(sources, question=question)
    return _audit_candidate_with_cache(
        sources,
        candidate_bytes,
        profile=profile,
        question=question,
        config=config,
        source_scopes=source_scopes,
        allowed_basenames=allowed_basenames,
        manual_annotations=manual_annotations,
        max_issues=max_issues,
        mode=mode,
        synthetic_demo=synthetic_demo,
        effective_entities_override=effective_entities_override,
        query=query,
        external_mapping=external_mapping,
        evidence_source=evidence_source,
        max_correlation_pairs=max_correlation_pairs,
    )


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
    # Import generator modules lazily inside prepare_candidate so audit_candidate
    # stays strictly decoupled from projection and rendering!
    from .project import project_sources
    from .render import render_projection

    validate_source_batch(sources, question=question)
    if query is not None and not isinstance(query, LocalDiagnosticQuery):
        raise ContractError("invalid_query")

    chosen_profile = profile or _infer_profile(sources)
    if not sources:
        empty_issues = [IssueRef(code="no_evidence", section="coverage", severity="review")]
        if query is not None:
            empty_issues.append(IssueRef(code="query_evidence_missing", section="utility", severity="review"))
        report = _diagnostic_only_report(
            sources=sources,
            profile=chosen_profile,
            status=SectionStatus.REVIEW,
            issues=tuple(empty_issues),
            parsed_records=0,
            effective_entities=0,
            uncovered_segments=0,
            max_issues=max_issues,
            synthetic_demo=synthetic_demo,
            query_summary=query.to_public_summary() if query is not None else None,
        )
        return PrepareOutcome(
            report=report,
            snapshot=None,
            input_revision=input_revision,
            policy_revision=policy_revision,
        )

    projection = project_sources(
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

    if (
        projection.status is SectionStatus.ERROR
        or projection.header is None
        or not projection.records
    ):
        report = _diagnostic_only_report(
            sources=sources,
            profile=chosen_profile,
            status=SectionStatus.ERROR if projection.status is SectionStatus.ERROR else SectionStatus.REVIEW,
            issues=projection.issues,
            parsed_records=len(projection.records),
            effective_entities=projection.effective_entities,
            uncovered_segments=projection.uncovered_segments,
            max_issues=max_issues,
            synthetic_demo=synthetic_demo,
            query_summary=query.to_public_summary() if query is not None else None,
        )
        return PrepareOutcome(
            report=report,
            snapshot=None,
            input_revision=input_revision,
            policy_revision=policy_revision,
        )

    blocking_traceback_review_codes = {
        "dangling_exception_connector",
        "repeat_count_exceeds_expansion_limit",
    }
    traceback_boundary_issues = [
        issue
        for issue in projection.issues
        if issue.code in blocking_traceback_review_codes
    ]
    if traceback_boundary_issues:
        report = _diagnostic_only_report(
            sources=sources,
            profile=chosen_profile,
            status=SectionStatus.REVIEW,
            issues=projection.issues,
            parsed_records=len(projection.records),
            effective_entities=projection.effective_entities,
            uncovered_segments=projection.uncovered_segments,
            max_issues=max_issues,
            synthetic_demo=synthetic_demo,
            query_summary=query.to_public_summary() if query is not None else None,
        )
        return PrepareOutcome(
            report=report,
            snapshot=None,
            input_revision=input_revision,
            policy_revision=policy_revision,
        )

    try:
        rendered = render_projection(
            projection,
            envelope_format=envelope_format,
            revision=input_revision,
            allowed_basenames=allowed_basenames,
        )
    except ContractError as exc:
        report = _diagnostic_only_report(
            sources=sources,
            profile=chosen_profile,
            status=SectionStatus.ERROR,
            issues=(IssueRef(code=exc.code, section="coverage", severity="error"),),
            parsed_records=len(projection.records),
            effective_entities=projection.effective_entities,
            uncovered_segments=projection.uncovered_segments,
            max_issues=max_issues,
            synthetic_demo=synthetic_demo,
            query_summary=query.to_public_summary() if query is not None else None,
        )
        return PrepareOutcome(
            report=report,
            snapshot=None,
            input_revision=input_revision,
            policy_revision=policy_revision,
        )

    # Feed ONLY original sources, exact rendered final bytes, and policy into independent audit!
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

    def __init__(self) -> None:
        self._input_revision: int = 1
        self._policy_revision: int = 1
        self._next_run_id: int = 1
        self._sources: tuple[Source, ...] = ()
        self._question: str = ""
        self._query: LocalDiagnosticQuery = LocalDiagnosticQuery()
        self._envelope_format: EnvelopeFormat = EnvelopeFormat.MARKDOWN
        self._profile: str | None = None
        self._config: RequestJSONLConfig = DEFAULT_REQUEST_CONFIG
        self._source_scopes: dict[int, str] = {}
        self._allowed_basenames: frozenset[str] = frozenset()
        self._manual_annotations: tuple[ManualAnnotation, ...] = ()
        self._question_removals: tuple[tuple[int, int], ...] = ()
        self._synthetic_demo: bool = False
        self._active_snapshot: VerifiedSnapshot | None = None
        self._last_report: AuditReport | None = None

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
        return self._sources

    @property
    def question(self) -> str:
        return self._question

    @property
    def query(self) -> LocalDiagnosticQuery:
        return self._query

    def set_query(self, query: LocalDiagnosticQuery) -> None:
        if not isinstance(query, LocalDiagnosticQuery):
            raise ContractError("invalid_query")
        self._query = query
        self._invalidate_policy()

    def _invalidate_input(self) -> None:
        self._input_revision += 1
        self._active_snapshot = None
        self._last_report = None

    def _invalidate_policy(self) -> None:
        self._policy_revision += 1
        self._active_snapshot = None
        self._last_report = None

    def set_sources(self, sources: Sequence[Source], *, synthetic_demo: bool = False) -> None:
        self._sources = validate_source_batch(sources, question=self._question)
        self._synthetic_demo = bool(synthetic_demo)
        self._invalidate_input()

    def set_question(self, question: str) -> None:
        validate_source_batch(self._sources, question=question)
        self._question = question
        self._invalidate_input()

    def set_envelope_format(self, envelope_format: EnvelopeFormat | str) -> None:
        self._envelope_format = (
            envelope_format
            if isinstance(envelope_format, EnvelopeFormat)
            else EnvelopeFormat(envelope_format)
        )
        self._invalidate_policy()

    def set_profile(self, profile: str | None) -> None:
        self._profile = profile
        self._invalidate_policy()

    def set_policy(
        self,
        *,
        source_scopes: Mapping[int, str] | None = None,
        allowed_basenames: Collection[str] | None = None,
        manual_annotations: Sequence[ManualAnnotation] | None = None,
        question_removals: Sequence[tuple[int, int]] | None = None,
        config: RequestJSONLConfig | None = None,
    ) -> None:
        if source_scopes is not None:
            self._source_scopes = dict(source_scopes)
        if allowed_basenames is not None:
            self._allowed_basenames = frozenset(allowed_basenames)
        if manual_annotations is not None:
            self._manual_annotations = tuple(manual_annotations)
        if question_removals is not None:
            self._question_removals = tuple(question_removals)
        if config is not None:
            self._config = config
        self._invalidate_policy()

    def add_manual_annotation(self, annotation: ManualAnnotation) -> None:
        self._manual_annotations = self._manual_annotations + (annotation,)
        self._invalidate_policy()

    def clear(self) -> None:
        self._sources = ()
        self._question = ""
        self._query = LocalDiagnosticQuery()
        self._source_scopes = {}
        self._allowed_basenames = frozenset()
        self._manual_annotations = ()
        self._question_removals = ()
        self._synthetic_demo = False
        self._input_revision += 1
        self._policy_revision += 1
        self._active_snapshot = None
        self._last_report = None

    def begin_prepare(self) -> PrepareToken:
        """Capture current (input_revision, policy_revision) before running prepare."""
        token = PrepareToken(
            run_id=self._next_run_id,
            input_revision=self._input_revision,
            policy_revision=self._policy_revision,
        )
        self._next_run_id += 1
        return token

    def run_for_token(
        self,
        token: PrepareToken,
        *,
        rng: Callable[[int], bytes] | None = None,
        max_issues: int = 100,
    ) -> PrepareOutcome:
        """Execute prepare against the current session snapshot bound to ``token``."""
        return prepare_candidate(
            self._sources,
            envelope_format=self._envelope_format,
            profile=self._profile,
            question=self._question,
            config=self._config,
            source_scopes=dict(self._source_scopes),
            allowed_basenames=self._allowed_basenames,
            manual_annotations=self._manual_annotations,
            question_removals=self._question_removals,
            rng=rng,
            max_issues=max_issues,
            input_revision=token.input_revision,
            policy_revision=token.policy_revision,
            synthetic_demo=self._synthetic_demo,
            query=self._query if self._query.kind is not QueryKind.DEFAULT else None,
        )

    def commit_prepare(self, token: PrepareToken, outcome: PrepareOutcome) -> bool:
        """Accept ``outcome`` ONLY if its revision still matches the live session."""
        if (
            token.input_revision != self._input_revision
            or token.policy_revision != self._policy_revision
            or outcome.input_revision != self._input_revision
            or outcome.policy_revision != self._policy_revision
        ):
            return False
        self._last_report = outcome.report
        self._active_snapshot = outcome.snapshot if outcome.approved else None
        return True

    def prepare_now(
        self,
        *,
        rng: Callable[[int], bytes] | None = None,
        max_issues: int = 100,
    ) -> PrepareOutcome:
        """Synchronous convenience wrapper: begin -> run -> commit."""
        token = self.begin_prepare()
        outcome = self.run_for_token(token, rng=rng, max_issues=max_issues)
        self.commit_prepare(token, outcome)
        return outcome

    def is_snapshot_valid(self, snapshot: VerifiedSnapshot | None) -> bool:
        if snapshot is None or self._active_snapshot is None:
            return False
        return (
            snapshot is self._active_snapshot
            and snapshot.input_revision == self._input_revision
            and snapshot.policy_revision == self._policy_revision
        )
