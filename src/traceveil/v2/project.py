"""Project allowlisted diagnostics and the question using one ephemeral alias session."""

from __future__ import annotations

from collections.abc import Callable, Collection, Iterator, Mapping, Sequence
from dataclasses import dataclass, field
import re
from typing import Any

from .adapter_jsonl import (
    DEFAULT_REQUEST_CONFIG,
    AdapterResult,
    RequestJSONLConfig,
    adapt_jsonl_source,
    normalize_request_key,
    request_entity_field,
    uncovered_field_issue,
)
from .adapter_terminal import ParsedTerminalResult, parse_terminal_source
from .adapter_traceback import ParsedTracebackResult, parse_python_traceback
from .aliasing import AliasSession
from .contracts import (
    SHARE_FORMAT,
    SHARE_FORMAT_V2,
    ConfidenceStatus,
    ContractError,
    Decision,
    Finding,
    FindingCategory,
    InputKind,
    IssueRef,
    LocalDiagnosticQuery,
    Location,
    PolicyAction,
    QueryKind,
    Record,
    RecordKind,
    SectionStatus,
    SUPPORTED_PROFILES,
    ShareHeader,
    ShareRecord,
    Source,
    TextSpan,
    infer_source_profile,
    request_record_kind,
    validate_source_batch,
)
from .detect_entities import (
    detect_entities_in_record, detect_entities_in_text, is_request_identifier, path_identities, split_path_components,
)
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
_AUTH_COMPONENT_RE = re.compile(
    r"(?i)(?<![A-Za-z0-9_])(?:Bearer|Basic|Token|Digest)\s+([A-Za-z0-9._~+/=-]{4,})"
)
_COOKIE_COMPONENT_RE = re.compile(r"(?:^|[;,\s])([A-Za-z0-9_.-]+)\s*=\s*([^;,\s]+)")
_SENSITIVE_COOKIE_KEY_RE = re.compile(
    r"(?i)(?:^|[_-])(?:sid|session(?:id|token)?|csrf(?:token)?|access(?:token)?|refresh(?:token)?|id_token|auth(?:orization)?|token|secret|key)(?:$|[_-])"
)


@dataclass(frozen=True, slots=True)
class SourceDisposition:
    """Public-safe per-source projection summary."""

    source_id: int
    declared_kind: str
    disposition: str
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
    """Immutable projection ready for serialization."""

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


def _iter_high_risk_question_values(value: Any, key: str) -> Iterator[str]:
    """Yield protected scalars and credential components for question removal."""
    cookie_container = key in {"cookie", "set_cookie"}
    stack: list[tuple[Any, int]] = [(value, 0)]
    visited = 0
    while stack:
        current, depth = stack.pop()
        visited += 1
        if visited > 1024 or depth > 12:
            break
        if type(current) is str:
            if current:
                yield current
                for match in _AUTH_COMPONENT_RE.finditer(current):
                    yield match.group(1)
                for match in _COOKIE_COMPONENT_RE.finditer(current):
                    if _SENSITIVE_COOKIE_KEY_RE.search(normalize_request_key(match.group(1))):
                        yield match.group(2)
        elif isinstance(current, (list, tuple)):
            if visited + len(current) > 1024:
                break
            stack.extend((item, depth + 1) for item in reversed(current))
        elif isinstance(current, Mapping):
            if visited + len(current) > 1024:
                break
            for child_key, child in reversed(tuple(current.items())):
                normalized = normalize_request_key(child_key) if type(child_key) is str else ""
                if cookie_container and not _SENSITIVE_COOKIE_KEY_RE.search(normalized):
                    continue
                stack.append((child, depth + 1))


def apply_back_to_front(
    text: str,
    decisions: Sequence[Decision],
    *,
    alias_session: AliasSession,
    scope: str,
    scope_by_span: Mapping[tuple[int, int], str] | None = None,
) -> str:
    """Replace disjoint spans right to left without copying the whole string per hit."""
    scopes = scope_by_span or {}
    replacements = sorted(
        (d for d in decisions if d.location.span is not None),
        key=lambda d: (d.location.span.start, d.location.span.end),
        reverse=True,
    )
    pieces: list[str] = []
    cursor = len(text)
    for decision in replacements:
        span = decision.location.span
        assert span is not None
        if span.end > cursor:
            continue
        if decision.action is PolicyAction.REMOVE:
            replacement = "" if decision.category is FindingCategory.PATH_PREFIX else "[REMOVED]"
        elif decision.action is PolicyAction.ALIAS:
            if decision.category in HIGH_RISK_CATEGORIES:
                replacement = "[REMOVED]"
            else:
                target_scope = scopes.get((span.start, span.end), scope)
                replacement = alias_session.alias(decision.category, target_scope, text[span.start:span.end])
        else:
            continue
        pieces.extend((text[span.end:cursor], replacement))
        cursor = span.start
    pieces.append(text[:cursor])
    return "".join(reversed(pieces))


def _authorized_modules(
    parsed: ParsedTracebackResult, query: LocalDiagnosticQuery,
) -> tuple[dict[int, str], IssueRef | None]:
    """A missing or unauthorized name invalidates the entire chain for this source."""
    if any(issue.code == "dangling_exception_connector" for issue in parsed.issues):
        return {}, IssueRef("query_evidence_missing", "utility", "review", parsed.source_id)
    modules: dict[int, str] = {}
    for exc in parsed.exceptions:
        if exc.exception_type not in {"ModuleNotFoundError", "builtins.ModuleNotFoundError"}:
            continue
        match = re.fullmatch(r'''No module named (?:'([^']*)'|"([^"]*)")''', exc.raw_message or "")
        name = (match.group(1) or match.group(2)) if match else None
        if not name or name not in query.allowed_modules or not all(part.isidentifier() for part in name.split(".")):
            return {}, IssueRef(
                "query_evidence_missing", "utility", "review", parsed.source_id, exc.record, exc.line_number_in_source,
            )
        modules[exc.record] = name
    return modules, None


@dataclass(slots=True, repr=False)
class _Projection:
    """Keep aliases and sensitive matching values private to one projection."""

    aliases: AliasSession
    allowed_basenames: set[str]
    question: str
    records: list[ShareRecord] = field(default_factory=list)
    dispositions: list[SourceDisposition] = field(default_factory=list)
    issues: list[IssueRef] = field(default_factory=list)
    # An absent scope denotes removal. A value may require both aliasing and removal
    # in different contexts, so keep the category and scope until policy resolution.
    known_values: dict[tuple[str, FindingCategory, str | None], None] = field(default_factory=dict)

    def remember(self, value: str, category: FindingCategory, scope: str | None = None) -> None:
        if not value or len(value) > len(self.question) or (scope is not None and len(value) < 2):
            return
        key = (value, category, scope)
        # Deduplicate repeated values without changing the last observed scope for a span.
        self.known_values.pop(key, None)
        self.known_values[key] = None

    def sanitize_question(self, scope: str, removals: Sequence[tuple[int, int]]) -> str:
        text = self.question
        if not text:
            return ""
        findings = list(detect_high_risk_in_text(text))
        findings.extend(detect_entities_in_text(text, allowed_basenames=self.allowed_basenames))
        scopes: dict[tuple[int, int], str] = {}
        for value, category, value_scope in self.known_values:
            pos = 0
            while (start := text.find(value, pos)) != -1:
                pos = start + len(value)
                if value_scope is not None:
                    scopes[start, pos] = value_scope
                findings.append(
                    Finding(
                        finding_id=f"KN-{len(findings) + 1:04d}",
                        location=Location(1, 1, 1, TextSpan(start, pos)),
                        category=category,
                        rule_id="project.known_alias" if value_scope is not None else "project.known_removal",
                        confidence=ConfidenceStatus.CONFIRMED,
                        suggested_action=PolicyAction.ALIAS if value_scope is not None else PolicyAction.REMOVE,
                        scope=value_scope,
                    )
                )
        manual = [
            ManualAnnotation(
                location=Location(1, 1, 1, TextSpan(start, end)),
                action=PolicyAction.REMOVE,
                category=FindingCategory.UNCOVERED_TEXT,
            )
            for start, end in removals
            if 0 <= start < end <= len(text)
        ]
        plan = resolve_policy(findings, manual_annotations=manual, source_lengths={1: len(text)})
        self.issues.extend(plan.issues)
        return apply_back_to_front(
            text, plan.decisions, alias_session=self.aliases, scope=scope, scope_by_span=scopes
        )

    def project_file(self, fields: dict[str, Any], path: str, *, remove_prefix: bool = False) -> None:
        prefix_end, canonical, basename = split_path_components(path)
        file_id = self.aliases.alias(FindingCategory.FILENAME, "file_identity", canonical)
        fields["file"] = basename if basename in self.allowed_basenames else file_id
        fields["file_id"] = file_id
        if self.question:
            if remove_prefix and prefix_end:
                self.remember(path[:prefix_end], FindingCategory.PATH_PREFIX)
            for name, category in path_identities(path):
                self.remember(name, category)

    def check_request_policy(
        self,
        rec: Record,
        request_fields: set[str],
        scope: str,
        annotations: Sequence[ManualAnnotation],
    ) -> None:
        loc = rec.location
        secrets = detect_high_risk_in_record(
            rec.raw_fields, rec.raw_text, source=loc.source, record=loc.record, line=loc.line
        )
        if secrets and has_unclosed_high_risk_block(secrets):
            self.issues.append(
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
        entities = detect_entities_in_record(
            rec.raw_fields,
            rec.raw_text,
            source=loc.source,
            record=loc.record,
            line=loc.line,
            request_fields=request_fields,
            request_scope=scope,
            allowed_basenames=self.allowed_basenames,
        )
        plan = resolve_policy(
            secrets + entities,
            manual_annotations=annotations,
            source_lengths={(loc.source, loc.record): len(rec.raw_text)},
            _include_decisions=False,
        )
        self.issues.extend(plan.issues)

    def requests(
        self,
        parsed: AdapterResult,
        config: RequestJSONLConfig,
        scope: str,
        annotations: Mapping[tuple[int, int], Sequence[ManualAnnotation]],
    ) -> tuple[int, int]:
        self.issues.extend(parsed.issues)
        if parsed.status is SectionStatus.ERROR:
            return 0, 0
        request_fields = set(config.request_fields)
        ignored = config.reserved_keys()
        removed = uncovered = 0
        for rec in parsed.records:
            loc = rec.location
            per_record = annotations.get((loc.source, loc.record), ())
            self.check_request_policy(rec, request_fields, scope, per_record)
            fields = dict(rec.public_fields)
            request = rec.resolved_fields.get("request")
            if is_request_identifier(request):
                fields["request"] = self.aliases.alias(FindingCategory.REQUEST_ID, scope, request)
                if self.question and type(request) is str:
                    self.remember(request, FindingCategory.REQUEST_ID, scope)
            elif type(request) is str and request:
                self.issues.append(IssueRef("query_placeholder_request_id", "utility", "review",
                                            loc.source, loc.record, loc.line))

            for key, value in rec.raw_fields.items():
                if key in ignored:
                    continue
                name = normalize_request_key(key)
                if name in ALL_HIGH_RISK_KEYS:
                    removed += 1
                    if self.question:
                        for component in _iter_high_risk_question_values(value, name):
                            self.remember(component, FindingCategory.CREDENTIAL)
                    if name == "authorization":
                        fields["authorization"] = "[REMOVED]"
                    continue
                entity = request_entity_field(name, value)
                if entity is None:
                    removed += 1
                    uncovered += 1
                    self.issues.append(uncovered_field_issue(loc, value))
                    continue
                target, category = entity
                if category is FindingCategory.FILENAME:
                    self.project_file(fields, value, remove_prefix=True)
                    removed += 1
                else:
                    fields[target] = self.aliases.alias(category, target, value)
                    if self.question:
                        self.remember(value, category, target)
            if fields:
                self.records.append(ShareRecord(loc.source, loc.record, request_record_kind(fields), fields))
        return removed, uncovered

    def traceback(
        self,
        source: Source,
        parsed: ParsedTracebackResult,
        query: LocalDiagnosticQuery | None,
    ) -> tuple[int, int]:
        self.issues.extend(parsed.issues)
        modules: dict[int, str] = {}
        if query is not None and query.kind is QueryKind.MISSING_MODULE:
            modules, issue = _authorized_modules(parsed, query)
            if not modules:
                self.issues.append(
                    issue or IssueRef(
                        code="query_evidence_missing", section="utility", severity="review", source=source.source_id
                    )
                )
        if self.question:
            for hit in detect_high_risk_in_text(source.raw_text, source=source.source_id):
                span = hit.location.span
                if span is not None:
                    self.remember(source.raw_text[span.start:span.end], hit.category)
            for name in modules.values():
                self.remember(name, FindingCategory.UNKNOWN)

        for rec in parsed.records:
            fields = dict(rec.public_fields)
            loc = rec.location
            if rec.kind is RecordKind.TRACEBACK_FRAME:
                self.project_file(fields, rec.raw_fields["raw_path"])
            elif rec.kind is RecordKind.TRACEBACK_EXCEPTION:
                if rec.raw_fields.get("message") is not None:
                    fields["message"] = "[REMOVED]"
                if loc.record in modules:
                    fields["missing_module"] = modules[loc.record]
            self.records.append(ShareRecord(loc.source, loc.record, rec.kind, fields))
        removed = len(parsed.pending_segments) + len(parsed.frames)
        return removed, int(parsed.status is not SectionStatus.PASS)

    def terminal(self, parsed: ParsedTerminalResult, scope: str) -> tuple[int, int]:
        if parsed.status is not SectionStatus.PASS:
            self.issues.extend(parsed.issues)
        removed = 0
        for segment in parsed.segments:
            if segment.kind in ("sensitive", "excluded_manual", "control_sequence"):
                removed += 1
            if self.question and segment.kind == "sensitive" and segment.raw_text:
                category = segment.category or FindingCategory.CREDENTIAL
                if category in HIGH_RISK_CATEGORIES or category is FindingCategory.PATH_PREFIX:
                    self.remember(segment.raw_text, category)
                    if category is FindingCategory.PATH_PREFIX:
                        for name, identity in path_identities(segment.raw_text):
                            self.remember(name, identity)
                else:
                    self.remember(segment.raw_text, category, scope)
        for rec in parsed.records:
            if rec.kind is RecordKind.UNCOVERED_SEGMENT:
                fields: Mapping[str, Any] = {"status": "[REMOVED]", "reason": "manual_or_non_diagnostic"}
            elif rec.kind is RecordKind.TERMINAL_LINE and rec.public_fields:
                fields = rec.public_fields
            else:
                continue
            self.records.append(ShareRecord(rec.location.source, rec.location.record, rec.kind, fields))
        return removed, len(parsed.uncovered_segments)

    def finish(
        self,
        *,
        profile: str,
        question: str,
        synthetic_demo: bool,
        query: LocalDiagnosticQuery | None,
    ) -> ProjectionResult:
        issues = self.issues
        header = None
        if any(item.disposition == "error" for item in self.dispositions):
            status = SectionStatus.ERROR
        elif not self.records or any(issue.code in {"query_evidence_missing", "query_placeholder_request_id"}
                                     for issue in issues):
            status = SectionStatus.REVIEW
            if not self.records:
                issues.append(IssueRef(code="empty_projection", section="coverage", severity="review"))
        else:
            status = SectionStatus.REVIEW if issues else SectionStatus.PASS
            header = ShareHeader(
                format=SHARE_FORMAT_V2 if query is not None else SHARE_FORMAT,
                version=2 if query is not None else 1,
                profile=profile,
                question=question,
                synthetic_demo=synthetic_demo,
            )
        return ProjectionResult(
            status=status,
            profile=profile,
            header=header,
            records=tuple(self.records),
            dispositions=tuple(self.dispositions),
            effective_entities=self.aliases.public_view()["alias_count"],
            # A traceback review marks the source, not an uncovered text segment.
            uncovered_segments=sum(
                item.uncovered_count for item in self.dispositions
                if item.declared_kind != InputKind.PYTHON_TRACEBACK
            ),
            issues=tuple(issues),
            reason_codes=tuple(dict.fromkeys(i.code for i in issues)) or ("projection_complete",),
        )


def _disposition(
    source: Source, status: SectionStatus, projected: int, removed: int, uncovered: int
) -> SourceDisposition:
    if status is SectionStatus.ERROR:
        outcome = "error"
    elif status is SectionStatus.REVIEW or uncovered:
        outcome = "review"
    else:
        outcome = "projected" if projected else "unprocessed"
    return SourceDisposition(source.source_id, str(source.declared_kind), outcome, projected, removed, uncovered)


def project_validated_sources(
    sources: Sequence[Source],
    *,
    profile: str | None = None,
    question: str = "",
    query: LocalDiagnosticQuery | None = None,
    config: RequestJSONLConfig = DEFAULT_REQUEST_CONFIG,
    parsed_requests: Mapping[int, AdapterResult] | None = None,
    source_scopes: Mapping[int, str] | None = None,
    allowed_basenames: Collection[str] = (),
    manual_annotations: Sequence[ManualAnnotation] = (),
    question_removals: Sequence[tuple[int, int]] = (),
    rng: Callable[[int], bytes] | None = None,
    synthetic_demo: bool = False,
) -> ProjectionResult:
    """Project a source batch whose structural contract was already validated.

    ``project_sources`` is the public boundary for untrusted source batches.
    This entry point exists for callers that already validated the same batch
    and need to avoid repeating that work, such as the prepare service and the
    benchmark stage breakdown.
    """
    if profile is not None and (type(profile) is not str or profile not in SUPPORTED_PROFILES):
        raise ContractError("unsupported_profile")
    chosen_profile = (infer_source_profile(sources) if sources else "request") if profile is None else profile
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
    annotations: dict[tuple[int, int], list[ManualAnnotation]] = {}
    for annotation in manual_annotations:
        loc = annotation.location
        annotations.setdefault((loc.source, loc.record), []).append(annotation)

    output = _Projection(
        allowed_basenames=set(allowed_basenames),
        question=_CONTROL_STRIP_RE.sub("", question),
        aliases=AliasSession(rng=rng),
    )
    try:
        for source in sources:
            start = len(output.records)
            scope = scopes.get(source.source_id, "shared")
            if source.declared_kind is InputKind.REQUEST_JSONL:
                if parsed_requests is None:
                    parsed = adapt_jsonl_source(source, config=config, include_field_spans=False)
                else:
                    parsed = parsed_requests[source.source_id]
                removed, uncovered = output.requests(parsed, config, scope, annotations)
            elif source.declared_kind is InputKind.PYTHON_TRACEBACK:
                parsed = parse_python_traceback(source, allowed_basenames=output.allowed_basenames)
                removed, uncovered = output.traceback(source, parsed, query)
            else:
                parsed = parse_terminal_source(
                    source,
                    allowed_basenames=output.allowed_basenames,
                    manual_annotations=manual_annotations,
                )
                removed, uncovered = output.terminal(parsed, scope)
            projected = len(output.records) - start
            output.dispositions.append(_disposition(source, parsed.status, projected, removed, uncovered))
            # Release the raw record batch before parsing the next source.
            del parsed

        return output.finish(
            profile=chosen_profile,
            question=output.sanitize_question(scopes.get(1, "shared"), question_removals),
            synthetic_demo=synthetic_demo,
            query=query,
        )
    finally:
        output.aliases.clear()


def project_sources(
    sources: Sequence[Source],
    *,
    profile: str | None = None,
    question: str = "",
    query: LocalDiagnosticQuery | None = None,
    config: RequestJSONLConfig = DEFAULT_REQUEST_CONFIG,
    source_scopes: Mapping[int, str] | None = None,
    allowed_basenames: Collection[str] = (),
    manual_annotations: Sequence[ManualAnnotation] = (),
    question_removals: Sequence[tuple[int, int]] = (),
    rng: Callable[[int], bytes] | None = None,
    synthetic_demo: bool = False,
) -> ProjectionResult:
    """Validate the batch before projecting it into share records."""
    validated = validate_source_batch(sources, question=question)
    return project_validated_sources(
        validated,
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
