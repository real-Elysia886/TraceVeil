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
from typing import Any, Collection, Mapping, Sequence

from .adapter_jsonl import (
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
    RecordKind,
    SectionResult,
    SectionStatus,
    Source,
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


def _norm_key(key: str) -> str:
    return key.strip().lower().replace("-", "_")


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
class AuditOutcome:
    """Result of independent external candidate verification."""

    report: AuditReport
    parsed_candidate: ParsedExternalCandidate

    @property
    def exit_code(self) -> int:
        return int(self.report.exit_code)

    @property
    def approved(self) -> bool:
        return self.report.exit_code is ExitCode.PASS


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
    terminal_expected_removed: set[tuple[int, int]]
    terminal_source_ids: set[int]
    traceback_sources: list[Source]
    request_sources: list[Source]


def _inspect_sources_independently(
    sources: Sequence[Source],
    *,
    config: RequestJSONLConfig,
    allowed_basenames: Collection[str],
    manual_annotations: Sequence[ManualAnnotation],
) -> _SourceInspection:
    expected_positions: set[tuple[int, int]] = set()
    parsed_records = 0
    uncovered_segments = 0
    has_source_error = False
    issues: list[IssueRef] = []
    terminal_expected_diag: dict[tuple[int, int], dict[str, Any]] = {}
    terminal_expected_removed: set[tuple[int, int]] = set()
    terminal_source_ids: set[int] = set()
    traceback_sources: list[Source] = []
    request_sources: list[Source] = []

    req_field_set = set(config.request_fields)
    diag_field_set = {config.status_field, config.event_field, config.line_field}

    for src in sources:
        if src.declared_kind is InputKind.REQUEST_JSONL:
            request_sources.append(src)
            adapted = adapt_jsonl_source(src, config=config)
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
                    if key in req_field_set or key in diag_field_set:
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
            if parsed_term.status is SectionStatus.REVIEW:
                issues.extend(parsed_term.issues)
            uncovered_segments += len(parsed_term.uncovered_segments)
            for rec in parsed_term.records:
                loc = rec.location
                pos = (loc.source, loc.record)
                expected_positions.add(pos)
                parsed_records += 1
                if rec.kind is RecordKind.TERMINAL_LINE and rec.public_fields:
                    terminal_expected_diag[pos] = dict(rec.public_fields)
                elif rec.kind is RecordKind.UNCOVERED_SEGMENT:
                    terminal_expected_removed.add(pos)

    return _SourceInspection(
        expected_positions=expected_positions,
        parsed_records=parsed_records,
        uncovered_segments=uncovered_segments,
        has_source_error=has_source_error,
        issues=issues,
        terminal_expected_diag=terminal_expected_diag,
        terminal_expected_removed=terminal_expected_removed,
        terminal_source_ids=terminal_source_ids,
        traceback_sources=traceback_sources,
        request_sources=request_sources,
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

    if parsed_candidate.envelope_format is None:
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

    if not insp.terminal_expected_diag:
        review_issues.append(
            IssueRef(code="no_terminal_diagnostic_evidence", section="utility", severity="review")
        )

    for pos, expected_fields in sorted(insp.terminal_expected_diag.items()):
        cand_rec = cand_by_pos.get(pos)
        if cand_rec is None:
            review_issues.append(
                IssueRef(
                    code="terminal_record_missing",
                    section="utility",
                    severity="review",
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
) -> AuditOutcome:
    """Independently verify final candidate bytes against original sources and policy.

    Never invokes projection or rendering generators and never accepts any alias
    mapping table.
    """
    if type(candidate_bytes) is not bytes:
        raise ContractError("invalid_candidate_bytes")
    if not isinstance(sources, (list, tuple)) or any(not isinstance(s, Source) for s in sources):
        raise ContractError("invalid_sources")

    chosen_profile = profile or _infer_profile(sources)
    insp = _inspect_sources_independently(
        sources,
        config=config,
        allowed_basenames=allowed_basenames,
        manual_annotations=manual_annotations,
    )

    parsed_cand = parse_external_candidate(
        candidate_bytes,
        expected_positions=insp.expected_positions if insp.expected_positions else None,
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
    )

    # 2. Utility section (V2-03-07 request + V2-03-08 traceback + terminal verifier).
    util_statuses: list[SectionStatus] = []
    util_reasons: list[str] = []
    util_issues: list[IssueRef] = []
    util_checked = 0
    comparable_relations = 0
    applicable_queries = 0

    if insp.request_sources:
        req_res = verify_request_correlation(
            sources,
            parsed_cand,
            config=config,
            source_scopes=source_scopes,
        )
        util_statuses.append(req_res.status)
        util_reasons.extend(req_res.section.reason_codes)
        util_issues.extend(req_res.issues)
        util_checked += req_res.compared_records
        comparable_relations += req_res.comparable_relations
        applicable_queries += req_res.applicable_queries

    if insp.traceback_sources:
        for tb_src in insp.traceback_sources:
            tb_res = verify_traceback_chain(tb_src, parsed_cand)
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
    elif insp.issues or insp.uncovered_segments > 0 or not sources or insp.parsed_records == 0:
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
    )
    return AuditOutcome(report=report, parsed_candidate=parsed_cand)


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
) -> PrepareOutcome:
    """Project sources, serialize final bytes ONCE, and independently audit them.

    Returns an immutable ``VerifiedSnapshot`` ONLY when exit_code == 0.
    On exit 1, 2, or 3 returns local diagnostics only (``snapshot=None``).
    """
    # Import generator modules lazily inside prepare_candidate so audit_candidate
    # stays strictly decoupled from projection and rendering!
    from .project import project_sources
    from .render import render_projection

    if not isinstance(sources, (list, tuple)) or any(not isinstance(s, Source) for s in sources):
        raise ContractError("invalid_sources")

    chosen_profile = profile or _infer_profile(sources)
    if not sources:
        report = _diagnostic_only_report(
            sources=sources,
            profile=chosen_profile,
            status=SectionStatus.REVIEW,
            issues=(IssueRef(code="no_evidence", section="coverage", severity="review"),),
            parsed_records=0,
            effective_entities=0,
            uncovered_segments=0,
            max_issues=max_issues,
            synthetic_demo=synthetic_demo,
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

    def _invalidate_input(self) -> None:
        self._input_revision += 1
        self._active_snapshot = None
        self._last_report = None

    def _invalidate_policy(self) -> None:
        self._policy_revision += 1
        self._active_snapshot = None
        self._last_report = None

    def set_sources(self, sources: Sequence[Source], *, synthetic_demo: bool = False) -> None:
        self._sources = tuple(sources)
        self._synthetic_demo = bool(synthetic_demo)
        self._invalidate_input()

    def set_question(self, question: str) -> None:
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
