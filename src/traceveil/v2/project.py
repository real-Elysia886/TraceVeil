"""Policy-driven finite field projection engine (V2-03-03).

Design invariants:
- Consumes immutable ``Source`` inputs (never mutating sources), runs format
  adapters (V2-02-02/03/04), detectors (V2-02-05/06), conflict policy
  (V2-03-01), and an ephemeral ``AliasSession`` (V2-03-02).
- Performs back-to-front Unicode span replacement on text/questions and
  re-encodes structured fields strictly onto allowlisted ``ShareRecord`` keys.
- Shares the exact same ``AliasSession`` across all sources, structured fields,
  and the user question/title so repeated values receive identical aliases
  (and credentials/local path prefixes are removed everywhere).
- Always clears the ephemeral ``AliasSession`` in ``finally`` so mapping tables
  never escape projection or enter downstream verification.
- Explicitly drops unauthorized fields, escalates undecidable free text to
  ``SectionStatus.REVIEW``, and records per-source dispositions.
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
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
from .aliasing import AliasSession
from .contracts import (
    SHARE_FORMAT,
    ConfidenceStatus,
    Finding,
    FindingCategory,
    InputKind,
    IssueRef,
    SHARE_FORMAT_V2,
    Location,
    PolicyAction,
    RecordKind,
    SectionStatus,
    ShareHeader,
    ShareRecord,
    Source,
    TextSpan,
    QueryKind,
    validate_source_batch,
)
from .detect_entities import detect_entities_in_record, detect_entities_in_text
from .detect_secrets import (
    ALL_HIGH_RISK_KEYS,
    detect_high_risk_in_record,
    detect_high_risk_in_text,
    has_unclosed_high_risk_block,
)
from .policy import HIGH_RISK_CATEGORIES, ManualAnnotation, resolve_policy

_CONTROL_STRIP_RE = re.compile(
    r"\x1b\[[0-9;?]*[ -/]*[@-~]"
    r"|\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)"
    r"|\x1b[@-Z\\-_]"
    r"|[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]"
)
_USER_SEG_RE = re.compile(
    r"(?:/(?:home|Users)/|[A-Za-z]:(?:\\\\|\\)Users(?:\\\\|\\))([^/\\\s\"'<>|]+)"
)
_AUTH_COMPONENT_RE = re.compile(
    r"(?i)(?<![A-Za-z0-9_])(?:Bearer|Basic|Token|Digest)\s+([A-Za-z0-9._~+/=-]{4,})"
)
_COOKIE_COMPONENT_RE = re.compile(r"(?:^|[;,\s])([A-Za-z0-9_.-]+)\s*=\s*([^;,\s]+)")
_SENSITIVE_COOKIE_KEY_RE = re.compile(
    r"(?i)(?:^|[_-])(?:sid|session(?:id|token)?|csrf(?:token)?|access(?:token)?|refresh(?:token)?|id_token|auth(?:orization)?|token|secret|key)(?:$|[_-])"
)
_KNOWN_ENTITY_KEYS: Mapping[str, tuple[str, FindingCategory, str]] = {
    "host": ("host", FindingCategory.HOST, "host"),
    "hostname": ("host", FindingCategory.HOST, "host"),
    "fqdn": ("host", FindingCategory.HOST, "host"),
    "server": ("host", FindingCategory.HOST, "host"),
    "user": ("user", FindingCategory.USER_IDENTITY, "user"),
    "username": ("user", FindingCategory.USER_IDENTITY, "user"),
    "email": ("email", FindingCategory.EMAIL, "email"),
    "user_email": ("email", FindingCategory.EMAIL, "email"),
    "ip": ("ip", FindingCategory.IP_ADDRESS, "ip"),
    "client_ip": ("ip", FindingCategory.IP_ADDRESS, "ip"),
    "source_ip": ("ip", FindingCategory.IP_ADDRESS, "ip"),
    "dest_ip": ("ip", FindingCategory.IP_ADDRESS, "ip"),
}
_HARMLESS_DROPPED_KEYS: frozenset[str] = frozenset({"id"})


@dataclass(frozen=True, slots=True)
class SourceDisposition:
    """Public-safe per-source projection summary."""

    source_id: int
    declared_kind: str
    disposition: str  # "projected" | "removed" | "review" | "unprocessed" | "error"
    projected_records: int
    removed_fields: int
    uncovered_count: int

    def to_public_dict(self) -> dict[str, Any]:
        return {
            "source_id": self.source_id,
            "declared_kind": self.declared_kind,
            "disposition": self.disposition,
            "projected_records": self.projected_records,
            "removed_fields": self.removed_fields,
            "uncovered_count": self.uncovered_count,
        }


@dataclass(frozen=True, slots=True)
class ProjectionResult:
    """Immutable finite field projection output ready for V2-03-04 serialization."""

    status: SectionStatus
    profile: str
    header: ShareHeader | None
    records: tuple[ShareRecord, ...]
    dispositions: tuple[SourceDisposition, ...]
    effective_entities: int
    uncovered_segments: int
    issues: tuple[IssueRef, ...]
    reason_codes: tuple[str, ...]

    def to_public_dict(self) -> dict[str, Any]:
        return {
            "status": str(self.status),
            "profile": self.profile,
            "record_count": len(self.records),
            "effective_entities": self.effective_entities,
            "uncovered_segments": self.uncovered_segments,
            "dispositions": [d.to_public_dict() for d in self.dispositions],
            "reason_codes": list(self.reason_codes),
            "issues": [i.to_public_dict() for i in self.issues],
        }


def _norm_key(key: str) -> str:
    return key.strip().lower().replace("-", "_")


def _iter_high_risk_question_values(value: Any, key: str) -> tuple[str, ...]:
    """Return protected scalar values and credential components for question removal."""
    cookie_container = _norm_key(key) in {"cookie", "set_cookie"}
    stack: list[tuple[Any, int]] = [(value, 0)]
    results: list[str] = []
    visited = 0
    while stack:
        current, depth = stack.pop()
        visited += 1
        if visited > 1024 or depth > 12:
            break
        if type(current) is str:
            if current:
                results.append(current)
                results.extend(match.group(1) for match in _AUTH_COMPONENT_RE.finditer(current))
                for match in _COOKIE_COMPONENT_RE.finditer(current):
                    if _SENSITIVE_COOKIE_KEY_RE.search(_norm_key(match.group(1))):
                        results.append(match.group(2))
        elif isinstance(current, (list, tuple)):
            if visited + len(current) > 1024:
                break
            stack.extend((item, depth + 1) for item in reversed(current))
        elif isinstance(current, Mapping):
            if visited + len(current) > 1024:
                break
            for child_key, child in reversed(tuple(current.items())):
                normalized = _norm_key(child_key) if type(child_key) is str else ""
                if cookie_container and not _SENSITIVE_COOKIE_KEY_RE.search(normalized):
                    continue
                stack.append((child, depth + 1))
    return tuple(dict.fromkeys(results))


def _split_path_canonical(raw_path: str) -> tuple[str, str]:
    normalized = raw_path.replace("\\\\", "/").replace("\\", "/")
    basename = normalized.rsplit("/", 1)[-1] if "/" in normalized else normalized
    return normalized, basename


def _infer_profile(sources: Sequence[Source]) -> str:
    kinds = {src.declared_kind for src in sources}
    if kinds == {InputKind.REQUEST_JSONL}:
        return "request"
    if kinds == {InputKind.PYTHON_TRACEBACK}:
        return "traceback"
    if kinds <= {InputKind.TERMINAL_TEXT, InputKind.UNKNOWN}:
        return "terminal"
    return "mixed"


def apply_back_to_front(
    text: str,
    decisions: Sequence[Any],
    *,
    alias_session: AliasSession,
    scope: str,
) -> str:
    """Apply non-overlapping PolicyPlan decisions strictly back-to-front in Unicode offsets."""
    ordered = sorted(
        (d for d in decisions if d.location.span is not None),
        key=lambda d: (d.location.span.start, d.location.span.end),
    )
    out = text
    for dec in reversed(ordered):
        span = dec.location.span
        assert span is not None
        if span.end > len(out):
            continue
        original = out[span.start : span.end]
        if dec.action is PolicyAction.REMOVE:
            replacement = "" if dec.category is FindingCategory.PATH_PREFIX else "[REMOVED]"
        elif dec.action is PolicyAction.ALIAS:
            if dec.category in HIGH_RISK_CATEGORIES:
                replacement = "[REMOVED]"
            else:
                replacement = alias_session.alias(dec.category, scope, original)
        elif dec.action is PolicyAction.KEEP:
            continue
        else:
            continue
        out = out[: span.start] + replacement + out[span.end :]
    return out


def _sanitize_text_with_known_values(
    text: str,
    *,
    alias_session: AliasSession,
    default_scope: str,
    known_aliases: Sequence[tuple[str, FindingCategory, str]],
    known_removals: Sequence[tuple[str, FindingCategory]],
    allowed_basenames: Collection[str],
    manual_removals: Sequence[tuple[int, int]] = (),
    source_id: int = 1,
) -> tuple[str, list[IssueRef]]:
    """Sanitize a title/question/text using back-to-front replacement & shared AliasSession."""
    cleaned = _CONTROL_STRIP_RE.sub("", text)
    if not cleaned:
        return "", []

    findings: list[Finding] = []
    findings.extend(detect_high_risk_in_text(cleaned, source=source_id, record=1))
    findings.extend(
        detect_entities_in_text(
            cleaned,
            source=source_id,
            record=1,
            allowed_basenames=allowed_basenames,
        )
    )

    # Also locate occurrences of any already-observed structured values (e.g. r-17, demo_user, secrets)
    # so the title/question uses the exact same session aliases and removals!
    extra_idx = 0
    for val, cat in known_removals:
        if not val:
            continue
        pos = 0
        while True:
            hit = cleaned.find(val, pos)
            if hit == -1:
                break
            extra_idx += 1
            findings.append(
                Finding(
                    finding_id=f"KN-RM-{extra_idx:04d}",
                    location=Location(
                        source=source_id,
                        record=1,
                        line=1,
                        span=TextSpan(start=hit, end=hit + len(val)),
                    ),
                    category=cat,
                    rule_id="project.known_removal",
                    confidence=ConfidenceStatus.CONFIRMED,
                    suggested_action=PolicyAction.REMOVE,
                )
            )
            pos = hit + len(val)

    scope_by_span: dict[tuple[int, int], str] = {}
    for val, cat, val_scope in known_aliases:
        if not val or len(val) < 2:
            continue
        pos = 0
        while True:
            hit = cleaned.find(val, pos)
            if hit == -1:
                break
            extra_idx += 1
            sp = (hit, hit + len(val))
            scope_by_span[sp] = val_scope
            findings.append(
                Finding(
                    finding_id=f"KN-AL-{extra_idx:04d}",
                    location=Location(
                        source=source_id,
                        record=1,
                        line=1,
                        span=TextSpan(start=sp[0], end=sp[1]),
                    ),
                    category=cat,
                    rule_id="project.known_alias",
                    confidence=ConfidenceStatus.CONFIRMED,
                    suggested_action=PolicyAction.ALIAS,
                    scope=val_scope,
                )
            )
            pos = hit + len(val)

    manual_anns = [
        ManualAnnotation(
            location=Location(
                source=source_id,
                record=1,
                line=1,
                span=TextSpan(start=s, end=e),
            ),
            action=PolicyAction.REMOVE,
            category=FindingCategory.UNCOVERED_TEXT,
        )
        for s, e in manual_removals
        if 0 <= s < e <= len(cleaned)
    ]

    plan = resolve_policy(
        findings,
        manual_annotations=manual_anns,
        source_lengths={source_id: len(cleaned)},
    )
    out = cleaned
    ordered = sorted(
        (d for d in plan.decisions if d.location.span is not None),
        key=lambda d: (d.location.span.start, d.location.span.end),
    )
    for dec in reversed(ordered):
        span = dec.location.span
        assert span is not None
        original = out[span.start : span.end]
        if dec.action is PolicyAction.REMOVE:
            rep = "" if dec.category is FindingCategory.PATH_PREFIX else "[REMOVED]"
        elif dec.action is PolicyAction.ALIAS:
            dec_scope = scope_by_span.get((span.start, span.end), default_scope)
            rep = alias_session.alias(dec.category, dec_scope, original)
        else:
            continue
        out = out[: span.start] + rep + out[span.end :]

    return out, list(plan.issues)


def _project_sources_with_cache(
    sources: Sequence[Source],
    *,
    profile: str | None = None,
    question: str = "",
    query: Any = None,
    config: RequestJSONLConfig = DEFAULT_REQUEST_CONFIG,
    _adapted_request_sources: Mapping[int, Any] | None = None,
    source_scopes: Mapping[int, str] | None = None,
    allowed_basenames: Collection[str] = (),
    manual_annotations: Sequence[ManualAnnotation] = (),
    question_removals: Sequence[tuple[int, int]] = (),
    rng: Callable[[int], bytes] | None = None,
    synthetic_demo: bool = False,
) -> ProjectionResult:
    """Project immutable Sources into finite allowlisted ShareRecords using one-shot aliases."""
    chosen_profile = profile or (_infer_profile(sources) if sources else "request")
    if not sources:
        issue = IssueRef(code="empty_input", section="coverage", severity="review")
        return ProjectionResult(
            status=SectionStatus.REVIEW,
            profile=chosen_profile,
            header=None,
            records=(),
            dispositions=(),
            effective_entities=0,
            uncovered_segments=0,
            issues=(issue,),
            reason_codes=("empty_input",),
        )

    scopes = source_scopes or {}
    missing_query = query if getattr(query, "kind", None) is QueryKind.MISSING_MODULE else None
    allowed_set = set(allowed_basenames)
    alias_session = AliasSession(rng=rng)

    share_records: list[ShareRecord] = []
    dispositions: list[SourceDisposition] = []
    issues: list[IssueRef] = []
    hard_error = False
    total_uncovered = 0

    known_aliases: list[tuple[str, FindingCategory, str]] = []
    known_removals: list[tuple[str, FindingCategory]] = []
    track_question_values = bool(question)
    manual_by_record: dict[tuple[int, int], list[ManualAnnotation]] = {}
    for annotation in manual_annotations:
        annotation_key = (annotation.location.source, annotation.location.record)
        manual_by_record.setdefault(annotation_key, []).append(annotation)

    try:
        for src in sources:
            scope = scopes.get(src.source_id, "shared")

            if src.declared_kind is InputKind.REQUEST_JSONL:
                cached = (
                    _adapted_request_sources.get(src.source_id)
                    if isinstance(_adapted_request_sources, Mapping)
                    else None
                )
                adapted = (
                    cached[1]
                    if (
                        type(cached) is tuple
                        and len(cached) == 3
                        and cached[0] is src
                        and cached[2] == config
                        and isinstance(cached[1], AdapterResult)
                        and cached[1].source_id == src.source_id
                    )
                    else adapt_jsonl_source(src, config=config)
                )
                if adapted.status is SectionStatus.ERROR:
                    hard_error = True
                    issues.extend(adapted.issues)
                    dispositions.append(
                        SourceDisposition(src.source_id, str(src.declared_kind), "error", 0, 0, 0)
                    )
                    continue
                if adapted.status is SectionStatus.REVIEW:
                    issues.extend(adapted.issues)

                src_projected = 0
                src_removed = 0
                src_uncovered = 0
                req_field_set = set(config.request_fields)
                diag_field_set = {config.status_field, config.event_field, config.line_field}
                configured_roots = {
                    field_name.split(".", 1)[0]
                    for field_name in (*config.request_fields, *diag_field_set)
                }

                for rec in adapted.records:
                    raw_fields = rec.raw_fields
                    resolved_fields = rec.resolved_fields
                    raw_line = rec.raw_text
                    loc = rec.location


                    # Run detectors + V2-03-01 conflict policy on each record line.
                    sec_hits = detect_high_risk_in_record(
                        raw_fields, raw_line, source=loc.source, record=loc.record, line=loc.line
                    )
                    if has_unclosed_high_risk_block(sec_hits):
                        issues.append(
                            IssueRef(
                                code="unclosed_high_risk_block",
                                section="privacy",
                                severity="review",
                                source=loc.source,
                                record=loc.record,
                                line=loc.line,
                                category=FindingCategory.UNCLOSED_BLOCK,
                            )
                        )
                    ent_hits = detect_entities_in_record(
                        raw_fields,
                        raw_line,
                        source=loc.source,
                        record=loc.record,
                        line=loc.line,
                        request_fields=req_field_set,
                        request_scope=scope,
                        allowed_basenames=allowed_set,
                    )
                    rec_manual = manual_by_record.get((loc.source, loc.record), ())
                    plan = resolve_policy(
                        sec_hits + ent_hits,
                        manual_annotations=rec_manual,
                        source_lengths={(loc.source, loc.record): len(raw_line)},
                        _include_decisions=False,
                    )
                    if plan.status is not SectionStatus.PASS:
                        issues.extend(plan.issues)

                    out_fields: dict[str, Any] = dict(rec.public_fields)

                    # Bind explicit request field(s) strictly typed through AliasSession.
                    request_value = resolved_fields.get("request")
                    if request_value is None:
                        for rkey in config.request_fields:
                            if rkey in raw_fields:
                                request_value = raw_fields[rkey]
                                break
                    if type(request_value) in (str, int) and request_value != "":
                        out_fields["request"] = alias_session.alias(
                            FindingCategory.REQUEST_ID, scope, request_value
                        )
                        if track_question_values and type(request_value) is str:
                            known_aliases.append((request_value, FindingCategory.REQUEST_ID, scope))

                    # Process remaining keys strictly via allowlist; remove secrets; drop unknowns.
                    for key, val in raw_fields.items():
                        if key in req_field_set or key in diag_field_set or key in configured_roots or key in _HARMLESS_DROPPED_KEYS:
                            continue
                        nk = _norm_key(key)
                        if nk in ALL_HIGH_RISK_KEYS:
                            src_removed += 1
                            if track_question_values:
                                known_removals.extend(
                                    (component, FindingCategory.CREDENTIAL)
                                    for component in _iter_high_risk_question_values(val, nk)
                                )
                            if nk == "authorization":
                                out_fields["authorization"] = "[REMOVED]"
                            continue
                        if nk == "file" and type(val) is str and val:
                            canonical, basename = _split_path_canonical(val)
                            file_alias = alias_session.alias(
                                FindingCategory.FILENAME, "file_identity", canonical
                            )
                            src_removed += 1
                            if track_question_values:
                                for m in _USER_SEG_RE.finditer(val):
                                    known_removals.append((m.group(1), FindingCategory.USER_IDENTITY))
                                if "/" in canonical:
                                    prefix = val[: max(val.rfind("/"), val.rfind("\\")) + 1]
                                    if prefix:
                                        known_removals.append((prefix, FindingCategory.PATH_PREFIX))
                            if basename in allowed_set:
                                out_fields["file"] = basename
                                out_fields["file_id"] = file_alias
                            else:
                                out_fields["file"] = file_alias
                                out_fields["file_id"] = file_alias
                            continue
                        if nk in _KNOWN_ENTITY_KEYS and type(val) is str and val.strip():
                            target_key, cat, ent_scope = _KNOWN_ENTITY_KEYS[nk]
                            out_fields[target_key] = alias_session.alias(cat, ent_scope, val)
                            if track_question_values:
                                known_aliases.append((val, cat, ent_scope))
                            continue

                        # Unknown / arbitrary free-text field: NEVER copy raw value; flag for review!
                        src_removed += 1
                        if type(val) is str and val.strip():
                            src_uncovered += 1
                            total_uncovered += 1
                            issues.append(
                                IssueRef(
                                    code="uncovered_free_text",
                                    section="coverage",
                                    severity="review",
                                    source=loc.source,
                                    record=loc.record,
                                    line=loc.line,
                                    category=FindingCategory.UNCOVERED_TEXT,
                                )
                            )
                        else:
                            # Non-string unapproved metadata is explicitly dropped & accounted for.
                            src_uncovered += 1
                            total_uncovered += 1
                            issues.append(
                                IssueRef(
                                    code="dropped_unapproved_field",
                                    section="coverage",
                                    severity="review",
                                    source=loc.source,
                                    record=loc.record,
                                    line=loc.line,
                                )
                            )

                    if "status" in out_fields and "event" not in out_fields and "line" not in out_fields:
                        rec_kind = RecordKind.REQUEST_GATEWAY
                    elif "event" in out_fields or "line" in out_fields:
                        rec_kind = RecordKind.REQUEST_APP
                    else:
                        rec_kind = RecordKind.REQUEST_RECORD

                    if out_fields:
                        share_records.append(
                            ShareRecord(
                                source=loc.source,
                                record=loc.record,
                                kind=rec_kind,
                                fields=out_fields,
                            )
                        )
                        src_projected += 1

                disp = (
                    "review"
                    if (adapted.status is SectionStatus.REVIEW or src_uncovered > 0)
                    else ("projected" if src_projected > 0 else "unprocessed")
                )
                dispositions.append(
                    SourceDisposition(
                        src.source_id,
                        str(src.declared_kind),
                        disp,
                        src_projected,
                        src_removed,
                        src_uncovered,
                    )
                )

            elif src.declared_kind is InputKind.PYTHON_TRACEBACK:
                parsed_tb = parse_python_traceback(src, allowed_basenames=allowed_set)
                if parsed_tb.status is not SectionStatus.PASS:
                    issues.extend(parsed_tb.issues)

                # Collect sensitive tokens only when question sanitization can use them.
                if track_question_values:
                    for frame in parsed_tb.frames:
                        for m in _USER_SEG_RE.finditer(frame.raw_path):
                            known_removals.append((m.group(1), FindingCategory.USER_IDENTITY))
                    for sec_hit in detect_high_risk_in_text(src.raw_text, source=src.source_id, record=1):
                        if sec_hit.location.span is not None:
                            known_removals.append(
                                (
                                    src.raw_text[sec_hit.location.span.start : sec_hit.location.span.end],
                                    sec_hit.category,
                                )
                            )

                src_projected = 0
                src_removed = len(parsed_tb.pending_segments)
                missing_evidence = _scan_missing_module_evidence(src.raw_text) if missing_query is not None else None
                mod_entries = [entry for entry in (missing_evidence or ()) if entry[2] in {"ModuleNotFoundError", "builtins.ModuleNotFoundError"}]
                evidence_valid = bool(mod_entries) and all(name is not None and name in missing_query.allowed_modules for _chain, _relation, _typ, name, _index in mod_entries) and not any(issue.code == "dangling_exception_connector" for issue in parsed_tb.issues)
                if missing_query is not None and not evidence_valid and not any(issue.code == "query_evidence_missing" and issue.source == src.source_id for issue in issues):
                    issues.append(IssueRef(code="query_evidence_missing", section="utility", severity="review", source=src.source_id))
                if evidence_valid:
                    for _chain, _relation, _typ, module_name, _record in mod_entries:
                        if track_question_values:
                            known_removals.append((module_name, FindingCategory.UNKNOWN))
                for rec in parsed_tb.records:
                    out_fields = dict(rec.public_fields)
                    if rec.kind is RecordKind.TRACEBACK_EXCEPTION:
                        if rec.raw_fields.get("message") is not None:
                            out_fields["message"] = "[REMOVED]"
                        if evidence_valid:
                            for chain, relation, typ, name, exception_index in mod_entries:
                                current_index = sum(1 for prior in parsed_tb.records if prior.kind is RecordKind.TRACEBACK_EXCEPTION and prior.location.record <= rec.location.record) - 1
                                if (chain, relation, typ, exception_index) == (out_fields.get("chain_index"), out_fields.get("relation"), rec.raw_fields.get("exception_type"), current_index):
                                    out_fields["missing_module"] = name
                                    break
                    if rec.kind is RecordKind.TRACEBACK_FRAME:
                        raw_path = rec.raw_fields.get("raw_path", "")
                        canonical, basename = _split_path_canonical(str(raw_path))
                        file_alias = alias_session.alias(
                            FindingCategory.FILENAME, "file_identity", canonical
                        )
                        out_fields["file_id"] = file_alias
                        out_fields["file"] = basename if basename in allowed_set else file_alias
                        src_removed += 1
                    share_records.append(
                        ShareRecord(
                            source=rec.location.source,
                            record=rec.location.record,
                            kind=rec.kind,
                            fields=out_fields,
                        )
                    )
                    src_projected += 1

                disp = (
                    "review"
                    if parsed_tb.status is not SectionStatus.PASS
                    else ("projected" if src_projected > 0 else "unprocessed")
                )
                dispositions.append(
                    SourceDisposition(
                        src.source_id,
                        str(src.declared_kind),
                        disp,
                        src_projected,
                        src_removed,
                        0 if parsed_tb.status is SectionStatus.PASS else 1,
                    )
                )

            else:
                parsed_term = parse_terminal_source(
                    src,
                    question="",
                    allowed_basenames=allowed_set,
                    manual_annotations=manual_annotations,
                )
                if parsed_term.status is SectionStatus.ERROR:
                    hard_error = True
                    issues.extend(parsed_term.issues)
                    dispositions.append(
                        SourceDisposition(src.source_id, str(src.declared_kind), "error", 0, 0, 0)
                    )
                    continue
                if parsed_term.status is SectionStatus.REVIEW:
                    issues.extend(parsed_term.issues)

                src_uncovered = len(parsed_term.uncovered_segments)
                total_uncovered += src_uncovered
                src_projected = 0
                src_removed = sum(
                    1 for seg in parsed_term.segments if seg.kind in ("sensitive", "excluded_manual", "control_sequence")
                )
                for seg in parsed_term.segments:
                    if seg.kind == "sensitive" and seg.raw_text:
                        cat = seg.category or FindingCategory.CREDENTIAL
                        if not track_question_values:
                            continue
                        if cat in HIGH_RISK_CATEGORIES:
                            known_removals.append((seg.raw_text, cat))
                        elif cat is FindingCategory.PATH_PREFIX:
                            known_removals.append((seg.raw_text, cat))
                        else:
                            known_aliases.append((seg.raw_text, cat, scope))

                for rec in parsed_term.records:
                    if rec.kind is RecordKind.TERMINAL_LINE and rec.public_fields:
                        share_records.append(
                            ShareRecord(
                                source=rec.location.source,
                                record=rec.location.record,
                                kind=rec.kind,
                                fields=dict(rec.public_fields),
                            )
                        )
                        src_projected += 1
                    elif rec.kind is RecordKind.UNCOVERED_SEGMENT:
                        share_records.append(
                            ShareRecord(
                                source=rec.location.source,
                                record=rec.location.record,
                                kind=rec.kind,
                                fields={"status": "[REMOVED]", "reason": "manual_or_non_diagnostic"},
                            )
                        )
                        src_projected += 1

                disp = (
                    "review"
                    if (parsed_term.status is SectionStatus.REVIEW or src_uncovered > 0)
                    else ("projected" if src_projected > 0 else "unprocessed")
                )
                dispositions.append(
                    SourceDisposition(
                        src.source_id,
                        str(src.declared_kind),
                        disp,
                        src_projected,
                        src_removed,
                        src_uncovered,
                    )
                )

        # Sanitize user question/title using the EXACT SAME session aliases & removals!
        sanitized_question, q_issues = _sanitize_text_with_known_values(
            question,
            alias_session=alias_session,
            default_scope=scopes.get(1, "shared"),
            known_aliases=known_aliases,
            known_removals=known_removals,
            allowed_basenames=allowed_set,
            manual_removals=question_removals,
        )
        issues.extend(q_issues)

        effective_entities = alias_session.public_view()["alias_count"]
    finally:
        alias_session.clear()

    share_records.sort(key=lambda r: r.position_key)

    if hard_error:
        status = SectionStatus.ERROR
        header = None
    elif not share_records or any(issue.code == "query_evidence_missing" for issue in issues):
        status = SectionStatus.REVIEW
        if not share_records:
            issues.append(IssueRef(code="empty_projection", section="coverage", severity="review"))
        header = None
    else:
        status = SectionStatus.REVIEW if issues else SectionStatus.PASS
        header = ShareHeader(
            format=SHARE_FORMAT_V2 if query is not None else SHARE_FORMAT,
            version=2 if query is not None else 1,
            profile=chosen_profile,
            question=sanitized_question,
            synthetic_demo=synthetic_demo,
        )

    reason_codes = (
        tuple(dict.fromkeys(i.code for i in issues))
        if issues
        else ("projection_complete",)
    )

    return ProjectionResult(
        status=status,
        profile=chosen_profile,
        header=header,
        records=tuple(share_records),
        dispositions=tuple(dispositions),
        effective_entities=effective_entities,
        uncovered_segments=total_uncovered,
        issues=tuple(issues),
        reason_codes=reason_codes,
    )


def project_sources(
    sources: Sequence[Source],
    *,
    profile: str | None = None,
    question: str = "",
    query: Any = None,
    config: RequestJSONLConfig = DEFAULT_REQUEST_CONFIG,
    source_scopes: Mapping[int, str] | None = None,
    allowed_basenames: Collection[str] = (),
    manual_annotations: Sequence[ManualAnnotation] = (),
    question_removals: Sequence[tuple[int, int]] = (),
    rng: Callable[[int], bytes] | None = None,
    synthetic_demo: bool = False,
) -> ProjectionResult:
    """Project sources using the public uncached, fully validating path."""
    validate_source_batch(sources, question=question)
    return _project_sources_with_cache(
        sources,
        profile=profile,
        question=question,
        query=query,
        config=config,
        source_scopes=source_scopes,
        allowed_basenames=allowed_basenames,
        manual_annotations=manual_annotations,
        question_removals=question_removals,
        rng=rng,
        synthetic_demo=synthetic_demo,
    )


def _scan_missing_module_evidence(text: str):
    """Strictly parse exception tails without importing or executing modules."""
    header = "Traceback (most recent call last):"
    cause = "The above exception was the direct cause of the following exception:"
    context = "During handling of the above exception, another exception occurred:"
    exc_re = re.compile(r"^(?P<type>[A-Za-z_][A-Za-z0-9_]*(?:\.[A-Za-z_][A-Za-z0-9_]*)*)(?::(?P<msg>.*))?$")
    message_re = re.compile(r'''^No module named (?:'([^']*)'|"([^"]*)")$''')
    result = []
    chain = -1
    relation = "primary"
    in_tb = False
    record = 0
    for line in text.splitlines():
        if line == header:
            chain += 1
            in_tb = True
            continue
        if line == cause:
            relation = "cause"
            continue
        if line == context:
            relation = "context"
            continue
        if in_tb:
            match = exc_re.fullmatch(line)
            if match:
                typ, msg = match.group("type"), match.group("msg")
                name = None
                if typ in {"ModuleNotFoundError", "builtins.ModuleNotFoundError"} and msg is not None:
                    parsed = message_re.fullmatch(msg.strip())
                    if parsed:
                        candidate = parsed.group(1) if parsed.group(1) is not None else parsed.group(2)
                        if candidate and all(part.isidentifier() for part in candidate.split(".")):
                            name = candidate
                result.append((chain, relation, typ, name, len(result)))
                in_tb = False
                relation = "primary"
                continue
    return result or None


def _strict_missing_module_name(message):
    if message is None:
        return None
    match = re.fullmatch(r'''No module named (?:'([^']*)'|"([^"]*)")''', message.strip())
    if match is None:
        return None
    name = match.group(1) if match.group(1) is not None else match.group(2)
    parts = name.split(".")
    return name if all(part.isidentifier() for part in parts) else None
