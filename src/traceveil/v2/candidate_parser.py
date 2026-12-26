"""Independent native and external candidate parsing and source alignment.

Raw text and extra prose stay private for residual checks, even on malformed
or unverifiable input. Syntax errors and missing evidence have distinct exits.
"""

from __future__ import annotations

from dataclasses import dataclass, field, replace
import hashlib
import json
import re
from types import MappingProxyType
from typing import Any, Mapping, Sequence

from .contracts import (
    physical_lines,
    ALLOWED_RECORD_FIELDS,
    MAX_CANDIDATE_BYTES,
    MAX_SOURCES,
    ContractError,
    parse_json_object,
    request_record_kind,
    strict_json_loads,
    thaw_json_value,
    validate_version,
    SUPPORTED_SHARE_FORMATS,
    SUPPORTED_PROFILES,
    EnvelopeFormat,
    IssueRef,
    RecordKind,
    SectionStatus,
)
from .detect_entities import is_request_identifier

_FENCE_OPEN_RE = re.compile(r"^(`{3,})([A-Za-z0-9_-]*)$")
_FENCE_CLOSE_RE = re.compile(r"^(`{3,})$")
_DECLARED_HEADING_PREFIX = "# TraceVeil Share ("
_ALLOWED_MARKDOWN_HEADINGS = {f"# TraceVeil Share ({item})" for item in SUPPORTED_SHARE_FORMATS}
_MAX_JSON_VALUE_DEPTH = 64
_MAX_JSON_VALUE_NODES = 8192


def _freeze_value(value: Any) -> Any:
    """Freeze decoded candidate JSON under per-record structural limits."""
    nodes = 0

    def freeze(item: Any, depth: int) -> Any:
        nonlocal nodes
        nodes += 1
        if depth > _MAX_JSON_VALUE_DEPTH or nodes > _MAX_JSON_VALUE_NODES:
            raise ContractError("candidate_structure_budget_exceeded")
        if type(item) is dict:
            return MappingProxyType({key: freeze(child, depth + 1) for key, child in item.items()})
        if type(item) is list:
            return tuple(freeze(child, depth + 1) for child in item)
        return item

    return freeze(value, 0)


def _json_failure_result(
    code: str,
    *,
    byte_length: int,
    raw_text: str,
    envelope_format: EnvelopeFormat | None = None,
    line: int | None = None,
    extra_prose: tuple[str, ...] = (),
) -> ParsedExternalCandidate:
    if code == "invalid_unicode":
        code = "invalid_utf8"
    if code in {"input_too_deep", "candidate_structure_budget_exceeded"}:
        return _review_unstructured(
            "candidate_structure_budget_exceeded",
            byte_length=byte_length,
            raw_text=raw_text,
            envelope_format=envelope_format,
            line=line,
            extra_prose=extra_prose,
        )
    return _error_result(
        code,
        byte_length=byte_length,
        envelope_format=envelope_format,
        line=line,
        raw_text=raw_text,
        extra_prose=extra_prose,
    )


@dataclass(frozen=True, slots=True)
class ParsedCandidateRecord:
    """One parsed record from external candidate bytes. Fields stay redacted in repr."""

    source: int
    record: int
    kind: str
    fields: Mapping[str, Any] = field(repr=False)
    line_number: int
    raw_line: str = field(repr=False)

    @property
    def position_key(self) -> tuple[int, int]:
        return (self.source, self.record)

    def to_public_dict(self) -> dict[str, Any]:
        return {
            "source": self.source,
            "record": self.record,
            "kind": self.kind,
            "line_number": self.line_number,
        }


@dataclass(frozen=True, slots=True)
class ParsedExternalCandidate:
    """Result of independent external candidate byte parsing and source alignment."""

    status: SectionStatus
    envelope_format: EnvelopeFormat | None
    profile: str | None
    synthetic_demo: bool
    records: tuple[ParsedCandidateRecord, ...]
    aligned_positions: tuple[tuple[int, int], ...]
    missing_positions: tuple[tuple[int, int], ...]
    unexpected_positions: tuple[tuple[int, int], ...]
    byte_length: int
    issues: tuple[IssueRef, ...]
    reason_codes: tuple[str, ...]
    header: Mapping[str, Any] | None = field(default=None, repr=False)
    question: str | None = field(default=None, repr=False)
    extra_prose_lines: tuple[str, ...] = field(default=(), repr=False)
    raw_text: str | None = field(default=None, repr=False)
    raw_sha256: str = ""
    mapping_version: str | None = None
    mapped_sha256: str | None = None
    external_mapped: bool = False

    def to_public_dict(self) -> dict[str, Any]:
        return {
            "status": str(self.status),
            "envelope_format": None if self.envelope_format is None else str(self.envelope_format),
            "profile": self.profile,
            "synthetic_demo": self.synthetic_demo,
            "record_count": len(self.records),
            "aligned_positions": [list(p) for p in self.aligned_positions],
            "missing_positions": [list(p) for p in self.missing_positions],
            "unexpected_positions": [list(p) for p in self.unexpected_positions],
            "extra_prose_line_count": len(self.extra_prose_lines),
            "byte_length": self.byte_length,
            "raw_sha256": self.raw_sha256,
            "mapping_version": self.mapping_version,
            "mapped_sha256": self.mapped_sha256,
            "external_mapped": self.external_mapped,
            "reason_codes": list(self.reason_codes),
            "issues": [issue.to_public_dict() for issue in self.issues],
        }


def _dedupe_codes(issues: Sequence[IssueRef]) -> tuple[str, ...]:
    return tuple(dict.fromkeys(item.code for item in issues))


def _error_result(
    code: str,
    *,
    byte_length: int,
    envelope_format: EnvelopeFormat | None = None,
    line: int | None = None,
    raw_text: str | None = None,
    extra_prose: tuple[str, ...] = (),
) -> ParsedExternalCandidate:
    issue = IssueRef(code=code, section="coverage", severity="error", line=line)
    return ParsedExternalCandidate(
        status=SectionStatus.ERROR,
        envelope_format=envelope_format,
        profile=None,
        synthetic_demo=False,
        records=(),
        aligned_positions=(),
        missing_positions=(),
        unexpected_positions=(),
        byte_length=byte_length,
        issues=(issue,),
        reason_codes=(code,),
        header=None,
        question=None,
        extra_prose_lines=extra_prose,
        raw_text=raw_text,
    )


def _review_unstructured(
    code: str,
    *,
    byte_length: int,
    raw_text: str,
    envelope_format: EnvelopeFormat | None = None,
    extra_prose: tuple[str, ...] = (),
    line: int | None = None,
) -> ParsedExternalCandidate:
    issue = IssueRef(code=code, section="coverage", severity="review", line=line)
    return ParsedExternalCandidate(
        status=SectionStatus.REVIEW,
        envelope_format=envelope_format,
        profile=None,
        synthetic_demo=False,
        records=(),
        aligned_positions=(),
        missing_positions=(),
        unexpected_positions=(),
        byte_length=byte_length,
        issues=(issue,),
        reason_codes=(code,),
        header=None,
        question=None,
        extra_prose_lines=extra_prose,
        raw_text=raw_text,
    )


def _scan_markdown_blocks(
    lines: list[str],
) -> tuple[list[tuple[int, int, str, list[tuple[int, str]]]], bool, int | None]:
    """Scan fenced code blocks. Returns (blocks, has_unclosed, unclosed_line)."""
    blocks: list[tuple[int, int, str, list[tuple[int, str]]]] = []
    idx = 0
    total = len(lines)
    while idx < total:
        match = _FENCE_OPEN_RE.fullmatch(lines[idx])
        if match:
            fence = match.group(1)
            lang = match.group(2).lower()
            open_idx = idx
            idx += 1
            body: list[tuple[int, str]] = []
            closed = False
            while idx < total:
                close_match = _FENCE_CLOSE_RE.fullmatch(lines[idx])
                if close_match and close_match.group(1) == fence:
                    blocks.append((open_idx, idx, lang, body))
                    closed = True
                    idx += 1
                    break
                body.append((idx + 1, lines[idx]))
                idx += 1
            if not closed:
                return blocks, True, open_idx + 1
            continue
        idx += 1
    return blocks, False, None


def _looks_like_traceveil_header_text(line: str) -> bool:
    return '"format"' in line and "traceveil-share-" in line


def _extract_envelope(
    text: str,
) -> tuple[
    EnvelopeFormat | None,
    list[tuple[int, str]],
    tuple[str, ...],
    list[IssueRef],
    tuple[str, int | None] | None,
]:
    """Detect Markdown or JSONL envelope.

    Returns:
      (envelope_format, numbered_json_lines, extra_prose_lines, review_issues, hard_error)
    """
    normalized = text.replace("\r\n", "\n")
    lines = normalized.split("\n")
    if lines and lines[-1] == "":
        lines = lines[:-1]

    if not lines or all(not ln.strip() for ln in lines):
        return (
            None,
            [],
            tuple(lines),
            [IssueRef(code="empty_candidate", section="coverage", severity="review")],
            None,
        )

    blocks, has_unclosed, unclosed_line = _scan_markdown_blocks(lines)
    has_declared_heading = any(ln.startswith(_DECLARED_HEADING_PREFIX) for ln in lines)

    if has_unclosed and (has_declared_heading or any(_looks_like_traceveil_header_text(ln) for ln in lines)):
        return (
            EnvelopeFormat.MARKDOWN,
            [],
            tuple(lines),
            [],
            ("unclosed_envelope_fence", unclosed_line),
        )

    jsonl_blocks = [b for b in blocks if b[2] == "jsonl"]
    if has_declared_heading or jsonl_blocks:
        if not jsonl_blocks:
            return (EnvelopeFormat.MARKDOWN, [], tuple(lines), [], ("invalid_envelope", 1))
        open_idx, close_idx, _lang, body = jsonl_blocks[0]
        is_declared = has_declared_heading or (
            bool(body) and _looks_like_traceveil_header_text(body[0][1])
        )
        if not is_declared:
            return (
                None,
                [],
                tuple(lines),
                [IssueRef(code="unsupported_candidate_format", section="coverage", severity="review")],
                None,
            )

        issues: list[IssueRef] = []
        extra_prose: list[str] = []

        prefix_lines = lines[:open_idx]
        suffix_lines = lines[close_idx + 1 :]
        canonical_prefix = len(prefix_lines) == 2 and prefix_lines[0] in _ALLOWED_MARKDOWN_HEADINGS and prefix_lines[1] == ""
        if not canonical_prefix:
            extra_prose.extend(ln for ln in prefix_lines if ln not in _ALLOWED_MARKDOWN_HEADINGS and ln != "")
            issues.append(
                IssueRef(
                    code="extra_envelope_prose",
                    section="coverage",
                    severity="review",
                    line=1,
                )
            )
        if suffix_lines or len(blocks) > 1:
            extra_prose.extend(ln for ln in suffix_lines if ln != "")
            issues.append(
                IssueRef(
                    code="extra_envelope_prose",
                    section="coverage",
                    severity="review",
                    line=close_idx + 2 if suffix_lines else open_idx + 1,
                )
            )
        return (
            EnvelopeFormat.MARKDOWN,
            body,
            tuple(extra_prose),
            issues,
            None,
        )

    # Otherwise test pure JSONL candidate.
    first_line = lines[0]
    stripped = first_line.lstrip()
    if stripped.startswith("{"):
        try:
            first_obj = strict_json_loads(first_line)
        except ContractError as exc:
            if _looks_like_traceveil_header_text(first_line):
                return (EnvelopeFormat.JSONL, [], tuple(lines), [], (exc.code, 1))
            return (
                None,
                [],
                tuple(lines),
                [IssueRef(code="unsupported_candidate_format", section="coverage", severity="review")],
                None,
            )
        if type(first_obj) is dict and isinstance(first_obj.get("format"), str) and first_obj["format"].startswith("traceveil-share-"):
            return (
                EnvelopeFormat.JSONL,
                [(i + 1, ln) for i, ln in enumerate(lines)],
                (),
                [],
                None,
            )

    # Valid UTF-8 third-party text or non-TraceVeil JSONL -> unsupported format (review, exit 3).
    return (
        None,
        [],
        tuple(lines),
        [IssueRef(code="unsupported_candidate_format", section="coverage", severity="review")],
        None,
    )


_HEADER_KEYS = frozenset({"format", "version", "profile", "question"})
_RECORD_KEYS = frozenset({"source", "record", "kind", "fields"})
_Position = tuple[int, int]


def _header_issues(header: dict[str, Any], line: int, title: str | None) -> list[IssueRef]:
    codes = []
    fmt, version = header.get("format"), header.get("version")
    supported = type(fmt) is str and fmt in SUPPORTED_SHARE_FORMATS
    if not supported:
        codes.append("unsupported_format")
    if type(version) is not int:
        codes.append("unsupported_version")
    elif supported:
        try:
            validate_version("share", fmt, version)
        except ContractError as exc:
            codes.append(exc.code)
    if not _HEADER_KEYS.issubset(header):
        codes.append("missing_required_field")
    if header.keys() - _HEADER_KEYS - {"synthetic_demo"}:
        codes.append("unexpected_field")
    profile = header.get("profile")
    if type(profile) is not str or profile not in SUPPORTED_PROFILES:
        codes.append("unsupported_profile")
    if "question" in header and type(header["question"]) is not str:
        codes.append("invalid_question")
    issues = [_external_issue(code, line=line) for code in codes]
    if title is not None and (not supported or title != f"# TraceVeil Share ({fmt})"):
        issues.append(_external_issue("format_title_mismatch", line=1))
    if type(header.get("synthetic_demo", False)) is not bool:
        issues.append(_external_issue("invalid_synthetic_flag", line=line))
    return issues


def _native_record(text: str, line: int, issues: list[IssueRef]) -> ParsedCandidateRecord | None:
    obj = parse_json_object(text)
    if not _RECORD_KEYS.issubset(obj):
        issues.append(_external_issue("missing_required_field", line=line))
        return None
    if len(obj) != len(_RECORD_KEYS):
        issues.append(_external_issue("unexpected_field", line=line))
    source, index = obj["source"], obj["record"]
    if type(source) is not int or not 1 <= source <= MAX_SOURCES or type(index) is not int or index < 1:
        issues.append(_external_issue("invalid_position", line=line))
        return None
    fields, kind = obj["fields"], obj["kind"]
    if type(fields) is not dict:
        issues.append(_external_issue("invalid_record_fields", source=source, record=index, line=line))
        return None
    if type(kind) is not str:
        kind = "unknown"
    allowed = ALLOWED_RECORD_FIELDS.get(kind)
    if allowed is None:
        issues.append(_external_issue("invalid_record_kind", source=source, record=index, line=line))
    elif not fields.keys() <= allowed.keys():
        issues.append(_external_issue("unexpected_record_field", source=source, record=index, line=line))
    elif any(type(value) not in allowed[key] for key, value in fields.items()):
        issues.append(_external_issue("invalid_field_type", source=source, record=index, line=line))
    # Retain unexpected fields for privacy checks even if the record requires review.
    return ParsedCandidateRecord(source, index, kind, _freeze_value(fields), line, text)


def _align_records(
    records: Sequence[ParsedCandidateRecord], expected: Sequence[_Position] | None, issues: list[IssueRef],
) -> tuple[tuple[_Position, ...], tuple[_Position, ...], tuple[_Position, ...]]:
    seen: set[_Position] = set()
    duplicates: set[_Position] = set()
    ordered = True
    previous = (0, 0)
    for record in records:
        pos = record.position_key
        if pos in seen:
            duplicates.add(pos)
            issues.append(_external_issue("duplicate_position", source=pos[0], record=pos[1], line=record.line_number))
        if pos < previous:
            ordered = False
            issues.append(_external_issue("unsorted_records", source=pos[0], record=pos[1], line=record.line_number))
        seen.add(pos)
        previous = pos
    if expected is None:
        aligned = tuple(r.position_key for r in records if r.position_key not in duplicates) if ordered else ()
        return aligned, (), ()
    expected_set = expected if isinstance(expected, (set, frozenset)) else set(expected)
    missing = tuple(pos for pos in expected if pos not in seen)
    unexpected = [r.position_key for r in records if r.position_key not in expected_set]
    issues.extend(_external_issue("missing_source_record", source=s, record=i) for s, i in missing)
    issues.extend(_external_issue("unexpected_source_record", source=s, record=i) for s, i in unexpected)
    aligned = tuple(pos for pos in expected if pos in seen and pos not in duplicates) if ordered else ()
    return aligned, missing, tuple(dict.fromkeys(unexpected))


def _parse_native_candidate(
    raw_text: str, byte_length: int, expected_positions: Sequence[_Position] | None,
) -> ParsedExternalCandidate:
    envelope, lines, extra, issues, error = _extract_envelope(raw_text)
    if error is not None:
        code, line = error
        return _json_failure_result(
            code, byte_length=byte_length, envelope_format=envelope, line=line, raw_text=raw_text, extra_prose=extra,
        )
    if not lines:
        if envelope is not None:
            issues.append(_external_issue("empty_candidate_records"))
        return ParsedExternalCandidate(
            status=SectionStatus.REVIEW, envelope_format=envelope, profile=None, synthetic_demo=False,
            records=(), aligned_positions=(), missing_positions=tuple(expected_positions or ()),
            unexpected_positions=(), byte_length=byte_length, issues=tuple(issues),
            reason_codes=_dedupe_codes(issues) or ("unsupported_candidate_format",),
            extra_prose_lines=extra, raw_text=raw_text,
        )
    line, header_text = lines[0]
    records = []
    try:
        header = parse_json_object(header_text)
        frozen_header = _freeze_value(header)
        title = None
        if envelope is EnvelopeFormat.MARKDOWN:
            title = next((ln for ln in physical_lines(raw_text) if ln.startswith(_DECLARED_HEADING_PREFIX)), None)
        issues.extend(_header_issues(header, line, title))
        for line, text in lines[1:]:
            record = _native_record(text, line, issues)
            if record is not None:
                records.append(record)
    except ContractError as exc:
        return _json_failure_result(
            exc.code, byte_length=byte_length, envelope_format=envelope, line=line, raw_text=raw_text, extra_prose=extra,
        )
    if not records:
        issues.append(_external_issue("empty_candidate_records"))
    aligned, missing, unexpected = _align_records(records, expected_positions, issues)
    profile, question = header.get("profile"), header.get("question")
    return ParsedExternalCandidate(
        status=SectionStatus.REVIEW if issues else SectionStatus.PASS,
        envelope_format=envelope, profile=profile if type(profile) is str and profile in SUPPORTED_PROFILES else None,
        synthetic_demo=header.get("synthetic_demo") is True, records=tuple(records),
        aligned_positions=aligned, missing_positions=missing, unexpected_positions=unexpected,
        byte_length=byte_length, issues=tuple(issues), reason_codes=_dedupe_codes(issues) or ("candidate_aligned",),
        header=frozen_header, question=question if type(question) is str else None,
        extra_prose_lines=extra, raw_text=raw_text,
    )


_EXTERNAL_MAPPING_NAMES = frozenset(
    {"auto", "none", "external-jsonl-v1", "external-bundle-v1"}
)
_EXTERNAL_CLAIM_KEYS = frozenset(
    {
        "verdict", "approved", "exit_code", "passed", "pass", "privacy_passed",
        "audit_result", "status_override", "query", "query_kind", "status_filter",
        "allowed_modules", "verified", "trust_me",
    }
)
_EXTERNAL_REDACTION_VALUES = frozenset(
    {"[removed]", "[redacted]", "<redacted>", "***"}
)
_EXTERNAL_FRAME_TAGS = frozenset({"traceback_frame", "frame"})
_EXTERNAL_EXCEPTION_TAGS = frozenset({"traceback_exception", "exception"})
_EXTERNAL_REPEAT_TAGS = frozenset({"traceback_repeat", "repeat"})
_EXTERNAL_METADATA = frozenset({"source", "record", "kind", "type", "record_type"})


def _external_issue(
    code: str,
    *,
    source: int | None = None,
    record: int | None = None,
    line: int | None = None,
) -> IssueRef:
    return IssueRef(
        code=code,
        section="coverage",
        severity="review",
        source=source,
        record=record,
        line=line,
    )


def _claim_issues(
    value: Mapping[str, Any],
    *,
    source: int | None = None,
    record: int | None = None,
    line: int | None = None,
) -> list[IssueRef]:
    claims: list[IssueRef] = []
    pending: list[tuple[Any, int]] = [(value, 0)]
    nodes = 0
    while pending:
        current, depth = pending.pop()
        nodes += 1
        if depth > _MAX_JSON_VALUE_DEPTH or nodes > _MAX_JSON_VALUE_NODES:
            claims.append(
                _external_issue(
                    "candidate_structure_budget_exceeded",
                    source=source,
                    record=record,
                    line=line,
                )
            )
            break
        if isinstance(current, Mapping):
            for key, child in current.items():
                if key in _EXTERNAL_CLAIM_KEYS:
                    claims.append(
                        _external_issue("untrusted_candidate_claim", source=source, record=record, line=line)
                    )
                if isinstance(child, (Mapping, list, tuple)):
                    pending.append((child, depth + 1))
        elif isinstance(current, (list, tuple)):
            pending.extend((child, depth + 1) for child in current)
    return claims


def _external_traceback_fields(
    value: Mapping[str, Any], kind: RecordKind,
) -> tuple[str | None, dict[str, Any], list[IssueRef]]:
    issues: list[IssueRef] = []
    schema = ALLOWED_RECORD_FIELDS[kind]
    if value.keys() - _EXTERNAL_METADATA - schema.keys():
        issues.append(_external_issue("unexpected_record_field"))
    fields = {name: value[name] for name in schema if name in value}
    if not fields.keys() - {"file_id"}:
        return None, {}, issues
    for name, item in fields.items():
        # A third-party frame must provide a concrete line number if present.
        if item is None or type(item) not in schema[name]:
            issues.append(_external_issue("invalid_external_field"))
            if kind is RecordKind.TRACEBACK_EXCEPTION and str in schema[name]:
                fields[name] = json.dumps(item, ensure_ascii=False, sort_keys=True)
        elif name == "message" and item.strip().lower() in _EXTERNAL_REDACTION_VALUES:
            fields[name] = "[REMOVED]"
    return str(kind), fields, issues


def _external_request_fields(
    value: Mapping[str, Any],
) -> tuple[str | None, dict[str, Any], list[IssueRef]]:
    schema = ALLOWED_RECORD_FIELDS[RecordKind.REQUEST_RECORD]
    aliases = [value[name] for name in ("request_id", "req", "request") if name in value]
    if not aliases and schema.keys().isdisjoint(value):
        return None, {}, []

    fields: dict[str, Any] = {}
    issues: list[IssueRef] = []
    if aliases:
        request, *others = aliases
        if any(type(item) is not type(request) or item != request for item in others):
            issues.append(_external_issue("ambiguous_external_request_field"))
        if is_request_identifier(request):
            fields["request"] = request
        else:
            issues.append(_external_issue("invalid_external_field"))
        if any(not is_request_identifier(item) for item in others):
            issues.append(_external_issue("invalid_external_field"))

    # Keep vendor metadata in the raw text for privacy checks. Only mapped
    # columns contribute to the digest and the request-correlation check.
    for name, expected in schema.items():
        if name == "request" or name not in value:
            continue
        item = value[name]
        if type(item) not in expected:
            issues.append(_external_issue("invalid_external_field"))
            if str not in expected:
                continue
            item = json.dumps(item, ensure_ascii=False, sort_keys=True)
        elif name == "authorization" and item.strip().lower() in _EXTERNAL_REDACTION_VALUES:
            item = "[REMOVED]"
        fields[name] = item
    return str(request_record_kind(fields)), fields, issues


def _external_record_fields(
    value: Mapping[str, Any],
) -> tuple[str | None, dict[str, Any], list[IssueRef]]:
    tag = next((value[key] for key in ("kind", "type", "record_type") if key in value), None)
    tag = tag.strip().lower() if type(tag) is str else ""
    if tag in _EXTERNAL_FRAME_TAGS:
        return _external_traceback_fields(value, RecordKind.TRACEBACK_FRAME)
    if tag in _EXTERNAL_EXCEPTION_TAGS:
        return _external_traceback_fields(value, RecordKind.TRACEBACK_EXCEPTION)
    if tag in _EXTERNAL_REPEAT_TAGS:
        extra = value.keys() - _EXTERNAL_METADATA - {"chain_index", "frame_index", "count", "repeat_count"}
        return None, {}, [_external_issue("unexpected_record_field")] if extra else []
    return _external_request_fields(value)


def _mapped_records_sha256(records: Sequence[ParsedCandidateRecord]) -> str:
    canonical = [
        {
            "source": record.source,
            "record": record.record,
            "kind": record.kind,
            "fields": thaw_json_value(record.fields),
        }
        for record in records
    ]
    payload = json.dumps(
        canonical,
        ensure_ascii=False,
        allow_nan=False,
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")
    return hashlib.sha256(payload).hexdigest()


def _external_mapped_result(
    *,
    raw_text: str,
    raw_bytes: bytes,
    mapping_version: str,
    rows: Sequence[tuple[int, int, Mapping[str, Any], int, str]],
    expected_positions: Sequence[tuple[int, int]] | None,
    issues: Sequence[IssueRef],
) -> ParsedExternalCandidate:
    all_issues = list(issues)
    records: list[ParsedCandidateRecord] = []
    for source, record_index, row, line_number, raw_line in rows:
        row_issues = _claim_issues(row, source=source, record=record_index, line=line_number)
        all_issues.extend(row_issues)
        kind, fields, field_issues = _external_record_fields(row)
        all_issues.extend(
            replace(issue, source=source, record=record_index, line=line_number)
            for issue in field_issues
        )
        if kind is None:
            all_issues.append(
                _external_issue(
                    "unsupported_candidate_record",
                    source=source,
                    record=record_index,
                    line=line_number,
                )
            )
            continue
        try:
            frozen_fields = _freeze_value(fields)
        except ContractError as exc:
            return _json_failure_result(
                exc.code,
                byte_length=len(raw_bytes),
                raw_text=raw_text,
                line=line_number,
            )
        records.append(
            ParsedCandidateRecord(
                source=source,
                record=record_index,
                kind=kind,
                fields=frozen_fields,
                line_number=line_number,
                raw_line=raw_line,
            )
        )

    if not records:
        if not any(issue.code == "unsupported_candidate_format" for issue in all_issues):
            all_issues.append(_external_issue("unsupported_candidate_format"))

    aligned, missing_positions, unexpected_positions = _align_records(records, expected_positions, all_issues)
    external_mapped = bool(records)
    mapped_sha = _mapped_records_sha256(records) if external_mapped else None
    final_status = SectionStatus.REVIEW if all_issues else SectionStatus.PASS
    return ParsedExternalCandidate(
        status=final_status,
        envelope_format=None,
        profile=None,
        synthetic_demo=False,
        records=tuple(records),
        aligned_positions=aligned,
        missing_positions=missing_positions,
        unexpected_positions=unexpected_positions,
        byte_length=len(raw_bytes),
        issues=tuple(all_issues),
        reason_codes=_dedupe_codes(all_issues) if all_issues else ("candidate_aligned",),
        raw_text=raw_text,
        mapping_version=mapping_version if external_mapped else None,
        mapped_sha256=mapped_sha,
        external_mapped=external_mapped,
    )


def _external_rows_from_jsonl(
    text: str,
    *,
    expected_positions: Sequence[tuple[int, int]] | None,
) -> tuple[list[tuple[int, int, Mapping[str, Any], int, str]], list[IssueRef], str | None]:
    raw_objects: list[tuple[int, dict[str, Any], str]] = []
    for line_number, line_with_end in enumerate(physical_lines(text, keepends=True), start=1):
        line = line_with_end.rstrip("\r\n")
        if not line.strip():
            continue
        try:
            value = parse_json_object(line)
        except ContractError as exc:
            return [], [], exc.code
        raw_objects.append((line_number, value, line))

    issues: list[IssueRef] = []
    if not raw_objects:
        return [], [_external_issue("empty_candidate_records")], None
    expected_sources = sorted({source for source, _record in (expected_positions or ())})
    any_position = any("source" in obj or "record" in obj for _line, obj, _raw in raw_objects)
    if not any_position and len(expected_sources) > 1:
        issues.append(_external_issue("external_alignment_unprovable"))
        return [], issues, None

    default_source = expected_sources[0] if len(expected_sources) == 1 else 1
    rows: list[tuple[int, int, Mapping[str, Any], int, str]] = []
    for row_index, (line_number, obj, raw_line) in enumerate(raw_objects, start=1):
        source: Any = obj.get("source")
        record_index: Any = obj.get("record")
        if any_position:
            if type(source) is not int or not 1 <= source <= MAX_SOURCES or type(record_index) is not int or record_index < 1:
                issues.append(_external_issue("invalid_position", line=line_number))
                continue
        else:
            source, record_index = default_source, row_index
        rows.append((source, record_index, obj, line_number, raw_line))
    return rows, issues, None


def _external_rows_from_bundle(
    document: Mapping[str, Any],
    *,
    expected_positions: Sequence[tuple[int, int]] | None,
) -> tuple[list[tuple[int, int, Mapping[str, Any], int, str]], list[IssueRef]]:
    issues = _claim_issues({key: value for key, value in document.items() if key not in {"sources", "records"}})
    expected_sources = sorted({source for source, _record in (expected_positions or ())})
    rows: list[tuple[int, int, Mapping[str, Any], int, str]] = []
    if "sources" in document and "records" in document:
        issues.append(_external_issue("ambiguous_external_bundle"))
        return rows, issues

    if "sources" in document:
        groups = document.get("sources")
        if type(groups) is not list:
            issues.append(_external_issue("invalid_external_sources"))
            return rows, issues
        seen_sources: set[int] = set()
        previous_source: int | None = None
        for group_index, group in enumerate(groups, start=1):
            if type(group) is not dict:
                issues.append(_external_issue("invalid_external_source_group", line=group_index))
                continue
            group_source = group.get("source")
            if type(group_source) is not int or not 1 <= group_source <= MAX_SOURCES:
                issues.append(_external_issue("invalid_position", line=group_index))
                continue
            issues.extend(
                _claim_issues(
                    {key: value for key, value in group.items() if key != "records"},
                    source=group_source,
                    line=group_index,
                )
            )
            if group_source in seen_sources:
                issues.append(_external_issue("duplicate_source", source=group_source, line=group_index))
            if previous_source is not None and group_source < previous_source:
                issues.append(_external_issue("unsorted_sources", source=group_source, line=group_index))
            seen_sources.add(group_source)
            previous_source = group_source
            group_records = group.get("records")
            if type(group_records) is not list:
                issues.append(_external_issue("invalid_external_records", source=group_source, line=group_index))
                continue
            has_record_positions = any(type(item) is dict and "record" in item for item in group_records)
            for local_index, item in enumerate(group_records, start=1):
                line_number = local_index
                if type(item) is not dict:
                    issues.append(_external_issue("record_not_object", source=group_source, record=local_index, line=line_number))
                    continue
                raw_source = item.get("source", group_source)
                if type(raw_source) is not int or raw_source != group_source:
                    issues.append(_external_issue("invalid_position", source=group_source, record=local_index, line=line_number))
                    continue
                if has_record_positions:
                    record_index = item.get("record")
                    if type(record_index) is not int or record_index < 1:
                        issues.append(_external_issue("invalid_position", source=group_source, line=line_number))
                        continue
                else:
                    record_index = local_index
                rows.append((group_source, record_index, item, line_number, json.dumps(item, ensure_ascii=False, separators=(",", ":"))))
        return rows, issues

    document_records = document.get("records")
    if type(document_records) is not list:
        issues.append(_external_issue("unsupported_candidate_format"))
        return rows, issues
    any_position = any(type(item) is dict and ("source" in item or "record" in item) for item in document_records)
    if not any_position and len(expected_sources) > 1:
        issues.append(_external_issue("external_alignment_unprovable"))
        return rows, issues
    default_source = expected_sources[0] if len(expected_sources) == 1 else 1
    for row_index, item in enumerate(document_records, start=1):
        if type(item) is not dict:
            issues.append(_external_issue("record_not_object", line=row_index))
            continue
        source = item.get("source")
        record_index = item.get("record")
        if any_position:
            if type(source) is not int or not 1 <= source <= MAX_SOURCES or type(record_index) is not int or record_index < 1:
                issues.append(_external_issue("invalid_position", line=row_index))
                continue
        else:
            source, record_index = default_source, row_index
        rows.append((source, record_index, item, row_index, json.dumps(item, ensure_ascii=False, separators=(",", ":"))))
    return rows, issues


def _looks_like_native_declaration(text: str) -> bool:
    if text.startswith(_DECLARED_HEADING_PREFIX) or "\n" + _DECLARED_HEADING_PREFIX in text:
        return True
    first = text.lstrip().partition("\n")[0]
    try:
        value = strict_json_loads(first)
    except ContractError:
        return bool(re.search(r'"format"\s*:\s*"traceveil-share-', first))
    return (
        type(value) is dict
        and type(value.get("format")) is str
        and value["format"].startswith("traceveil-share-")
    )


def _bundle_declarations(value: Mapping[str, Any]) -> tuple[list[str], bool]:
    names = [value[key] for key in ("mapping_version", "format") if type(value.get(key)) is str]
    external = [name for name in names if name.startswith(("external-bundle-", "external-jsonl-"))]
    conflict = len(names) == 2 and names[0] != names[1]
    return external, conflict or any(name not in _EXTERNAL_MAPPING_NAMES for name in external)


def _parse_mapped_candidate(
    raw_bytes: bytes, text: str, mapping: str, expected: Sequence[_Position] | None,
) -> ParsedExternalCandidate | None:
    """None means automatic detection found no supported external representation."""
    def review(code: str = "unsupported_candidate_format") -> ParsedExternalCandidate:
        return _review_unstructured(code, byte_length=len(raw_bytes), raw_text=text)

    def error(code: str) -> ParsedExternalCandidate:
        return _json_failure_result(code, byte_length=len(raw_bytes), raw_text=text)

    invalid = object()
    document = invalid
    try:
        document = strict_json_loads(text)
    except ContractError as exc:
        # A malformed declaration counts only at the start of the root object.
        if mapping != "external-jsonl-v1":
            marker = re.match(r'\s*\{\s*"(?:mapping_version|format)"\s*:\s*"(external-bundle-v\d+)"', text)
            if marker and marker[1] != "external-bundle-v1":
                return review("unsupported_version")
            if marker or mapping == "external-bundle-v1":
                return error(exc.code)
            if not all(line.lstrip().startswith("{") for line in physical_lines(text) if line.strip()):
                return None

    if type(document) is dict:
        declarations, unsupported = _bundle_declarations(document)
        bundle = any(name.startswith("external-bundle-") for name in declarations)
        if mapping == "external-jsonl-v1":
            if (bundle or type(document.get("sources")) is list) and len(physical_lines(text.strip())) == 1:
                return review()
        elif unsupported:
            return review("unsupported_version")
        elif bundle:
            if "mapping_version" in document and "format" in document and document["mapping_version"] != document["format"]:
                return review("unsupported_version")
            rows, issues = _external_rows_from_bundle(document, expected_positions=expected)
            return _external_mapped_result(
                raw_text=text, raw_bytes=raw_bytes, mapping_version="external-bundle-v1",
                rows=rows, expected_positions=expected, issues=issues,
            )
        elif mapping == "auto" and "\n" in text.strip():
            # A pretty-printed third-party object is one JSON document, not
            # JSONL. Leave it for the native parser to classify as unstructured.
            return None
    elif document is not invalid and mapping == "auto":
        return None
    if mapping == "external-bundle-v1":
        return review()
    rows, issues, parse_error = _external_rows_from_jsonl(text, expected_positions=expected)
    if parse_error is not None:
        return error(parse_error)
    result = _external_mapped_result(
        raw_text=text, raw_bytes=raw_bytes, mapping_version="external-jsonl-v1",
        rows=rows, expected_positions=expected, issues=issues,
    )
    if mapping == "auto" and type(document) is dict and not result.external_mapped:
        return None
    return result


def parse_external_candidate(
    raw_bytes: bytes,
    *,
    expected_positions: Sequence[tuple[int, int]] | None = None,
    external_mapping: str = "auto",
) -> ParsedExternalCandidate:
    """Parse native shares or explicitly supported third-party formats."""
    if type(external_mapping) is not str or external_mapping not in _EXTERNAL_MAPPING_NAMES:
        raise ContractError("unsupported_external_mapping")
    if type(raw_bytes) is not bytes:
        return _error_result("invalid_candidate_bytes", byte_length=0)
    digest = hashlib.sha256(raw_bytes).hexdigest()
    length = len(raw_bytes)
    if length > MAX_CANDIDATE_BYTES:
        return replace(_error_result("candidate_too_large", byte_length=length), raw_sha256=digest)
    try:
        text = raw_bytes.decode("utf-8")
    except UnicodeError:
        return replace(_error_result("invalid_utf8", byte_length=length), raw_sha256=digest)

    # A native declaration takes precedence. Never reinterpret a malformed share
    # as an independent third-party result with a more permissive schema.
    if external_mapping != "none" and not _looks_like_native_declaration(text):
        mapped = _parse_mapped_candidate(raw_bytes, text, external_mapping, expected_positions)
        if mapped is not None:
            return replace(mapped, raw_sha256=digest)
    native = _parse_native_candidate(text, length, expected_positions)
    fmt = native.header.get("format") if native.header else None
    version = fmt if type(fmt) is str and fmt in SUPPORTED_SHARE_FORMATS else None
    return replace(native, raw_sha256=digest, mapping_version=version)
