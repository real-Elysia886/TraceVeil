"""Check final bytes and decoded values against original inputs and local policy.

Only recognized schema tokens and explicitly authorized module values may be
masked. Unknown fields and extra prose must remain visible to the scanners.
"""

from __future__ import annotations

from collections import deque
from dataclasses import dataclass, field
from bisect import bisect_right
import json
import math
import re
from collections.abc import Collection, Iterator, Mapping, Sequence
from typing import Any

from .adapter_jsonl import AdapterResult, normalize_request_key
from .candidate_parser import ParsedCandidateRecord, ParsedExternalCandidate
from .contracts import (
    physical_lines,
    ALLOWED_RECORD_FIELDS,
    EnvelopeFormat,
    FindingCategory,
    InputKind,
    IssueRef,
    PolicyAction,
    RecordKind,
    SHARE_FORMAT,
    SHARE_FORMAT_V2,
    SectionResult,
    SectionStatus,
    Source,
    SUPPORTED_PROFILES,
)
from .detect_entities import (
    DEFAULT_EMAIL_FIELDS,
    DEFAULT_HOST_FIELDS,
    DEFAULT_IP_FIELDS,
    DEFAULT_REQUEST_FIELDS,
    DEFAULT_USER_FIELDS,
    is_placeholder_value,
    detect_entities_in_record,
    detect_entities_in_text,
    path_identities,
    split_path_components,
)
from .detect_secrets import (
    ALL_HIGH_RISK_KEYS,
    may_contain_secret,
    secret_category_for_key,
    normalize_secret_key,
    is_safe_placeholder,
    detect_high_risk_in_record,
    detect_high_risk_in_text,
    has_unclosed_high_risk_block,
)
from .policy import HIGH_RISK_CATEGORIES, ManualAnnotation
from .verify_traceback import scan_original_traceback

_PROTOCOL_INTEGERS = frozenset(
    {"source", "record", "version", "status", "line", "chain_index", "frame_index"}
)
_MAX_ANCHOR_FIND_GROUPS = 512
_SHORT_FIND_GROUP_MIN_TARGETS = 128
_SHORT_AUTOMATON_MIN_PRESENT_CHARACTERS = 512
_TargetKey = tuple[str, str, FindingCategory, bool]

_CONN_CREDS_RE = re.compile(
    r"://([^/\s\"'<>@:]+):([^/\s\"'<>@]+)@"
)
_JSONL_FENCE_OPEN_RE = re.compile(r"^(`{3,})([A-Za-z0-9_-]*)$")
_JSONL_FENCE_CLOSE_RE = re.compile(r"^(`{3,})$")
_SHORT_ID_CONTEXT_RE = re.compile(
    r"\b(?:request(?:[\s_-]*id)?|req(?:[\s_-]*id)?|correlation[\s_-]*id|identifier|id)\b",
    re.IGNORECASE,
)
_SHORT_DIAGNOSTIC_ASSIGNMENT_RE = re.compile(
    r"\b(?:status|line|chain_index|frame_index)[\"']?\s*[:=]\s*$",
    re.IGNORECASE,
)
_JSON_ESCAPE_RE = re.compile(r"\\u([0-9A-Fa-f]{4})|\\/")
_AUTH_COMPONENT_RE = re.compile(
    r"(?i)(?<![A-Za-z0-9_])(?:Bearer|Basic|Token|Digest)\s+([A-Za-z0-9._~+/=-]{4,})"
)
_COOKIE_COMPONENT_RE = re.compile(r"(?:^|[;,\s])([A-Za-z0-9_.-]+)\s*=\s*([^;,\s]+)")
_SENSITIVE_COOKIE_KEY_RE = re.compile(
    r"(?i)(?:^|[_-])(?:sid|session(?:id|token)?|csrf(?:token)?|access(?:token)?|refresh(?:token)?|id_token|auth(?:orization)?|token|secret|key)(?:$|[_-])"
)
_MAX_CREDENTIAL_NODES = 1024
_MAX_CREDENTIAL_DEPTH = 12
_MASK_NON_LINEBREAK_RE = re.compile(r"[^\r\n]")
_HEADER_PROTOCOL_KEYS = frozenset(
    {"format", "version", "profile", "question", "synthetic_demo"}
)
_RECORD_PROTOCOL_KEYS = frozenset({"source", "record", "kind", "fields"})
_RECORD_KIND_VALUES = frozenset(item.value for item in RecordKind)
_ALLOWED_RECORD_FIELDS_BY_KIND = {
    str(kind): frozenset(fields)
    for kind, fields in ALLOWED_RECORD_FIELDS.items()
}
_JSON_RAW_DECODE = json.JSONDecoder().raw_decode
_ASCII_LOWER_TABLE = str.maketrans({chr(code): chr(code + 32) for code in range(ord("A"), ord("Z") + 1)})


def _ascii_lower_view(value: str) -> str:
    """Return an ASCII-only lowercase comparison view.

    Privacy matching deliberately avoids Unicode case folding, normalization,
    confusable mapping, and implicit IDNA conversion.  Only EMAIL and HOST
    targets use this view, and the original value remains stored unchanged.
    """
    return value.lower() if value.isascii() else value.translate(_ASCII_LOWER_TABLE)


@dataclass(frozen=True, slots=True)
class _SensitiveTarget:
    """In-memory check target (redacted from repr; never serialized to reports)."""

    value: str = field(repr=False)
    category: FindingCategory
    strategy: str  # "substring" | "domain" | "ipv4" | "ipv6" | "short_structured"
    source: int
    record: int
    number: int | float | None = field(default=None, repr=False)
    module_evidence: bool = False


@dataclass(frozen=True, slots=True)
class PrivacyVerificationResult:
    """Public-safe result of final-candidate residual verification."""

    section: SectionResult
    issues: tuple[IssueRef, ...]
    checked_targets: int
    residual_hits: int
    new_high_risk_hits: int

    @property
    def status(self) -> SectionStatus:
        return self.section.status

    def to_public_dict(self) -> dict[str, Any]:
        return {
            "section": self.section.to_public_dict(),
            "checked_targets": self.checked_targets,
            "residual_hits": self.residual_hits,
            "new_high_risk_hits": self.new_high_risk_hits,
            "issues": [issue.to_public_dict() for issue in self.issues],
        }


@dataclass(frozen=True, slots=True)
class _JsonScanNode:
    """Decoded JSON value with source spans for its string and member tokens."""

    value: Any = field(repr=False)
    start: int
    end: int
    string_span: tuple[int, int] | None = None
    members: tuple[tuple[str, tuple[int, int], "_JsonScanNode"], ...] = ()
    items: tuple["_JsonScanNode", ...] = ()


def _iter_json_string_tokens(text: str) -> list[tuple[tuple[int, int], str]]:
    """Lex every JSON string token visible in text, including unstructured prose.

    External candidates may contain valid escaped JSON strings in formats that
    the structural parser cannot map. Scanning each quote-delimited token keeps
    that content available for privacy checks without requiring the enclosing
    document or record to be recognized.
    """
    found: list[tuple[tuple[int, int], str]] = []
    offset = 0
    while offset < len(text):
        if text[offset] != '"':
            offset += 1
            continue
        try:
            value, end = json.decoder.scanstring(text, offset + 1, True)
        except (ValueError, UnicodeError):
            offset += 1
            continue
        found.append(((offset, end), value))
        offset = end
    return found


def _decode_json_escape_view(text: str) -> str:
    """Decode JSON Unicode and slash escapes without relying on quote pairing.

    This deliberately scans every escape-shaped sequence in the raw text. It
    provides a conservative privacy view even when malformed prose earlier on
    the same line makes token-based JSON string scanning ambiguous.
    """
    if "\\" not in text:
        return text
    matches = list(_JSON_ESCAPE_RE.finditer(text))
    if not matches:
        return text
    output: list[str] = []
    cursor = 0
    index = 0
    while index < len(matches):
        match = matches[index]
        output.append(text[cursor : match.start()])
        if match.group(1) is None:
            output.append("/")
        else:
            codepoint = int(match.group(1), 16)
            if 0xD800 <= codepoint <= 0xDBFF and index + 1 < len(matches):
                following = matches[index + 1]
                if (
                    following.start() == match.end()
                    and following.group(1) is not None
                    and 0xDC00 <= int(following.group(1), 16) <= 0xDFFF
                ):
                    low = int(following.group(1), 16)
                    output.append(chr(0x10000 + ((codepoint - 0xD800) << 10) + (low - 0xDC00)))
                    cursor = following.end()
                    index += 2
                    continue
            output.append(chr(codepoint))
        cursor = match.end()
        index += 1
    output.append(text[cursor:])
    return "".join(output)


def _replace_json_string_tokens(
    text: str,
    tokens: Sequence[tuple[tuple[int, int], str]],
    *,
    masked_spans: set[tuple[int, int]],
    include_masked: bool,
) -> str:
    """Return a full-content view with JSON escapes decoded and exact spans masked."""
    chunks: list[str] = []
    cursor = 0
    for span, value in tokens:
        start, end = span
        if start < cursor or end > len(text):
            continue
        chunks.append(text[cursor:start])
        if span in masked_spans and not include_masked:
            chunks.append("".join("\r" if ch == "\r" else "\n" if ch == "\n" else " " for ch in text[start:end]))
        else:
            chunks.append(value)
        cursor = end
    chunks.append(text[cursor:])
    return "".join(chunks)


def _full_candidate_scan_views(
    raw_text: str,
    masked_spans: set[tuple[int, int]],
    *,
    extra_short_views: Sequence[str] = (),
    include_short_views: bool = True,
    presorted_spans: Sequence[tuple[int, int]] | None = None,
) -> tuple[str, list[str], list[str], list[str]]:
    """Build raw, full-decoded and decoded-secret views for every candidate format."""
    has_backslash = "\\" in raw_text
    tokens = _iter_json_string_tokens(raw_text) if has_backslash else []
    if presorted_spans is not None:
        # The structured candidate scanner supplies validated, ordered,
        # disjoint spans, so it can avoid a second sort and merge pass.
        merged_spans = presorted_spans
    else:
        valid_spans = sorted(
            (start, end)
            for start, end in masked_spans
            if type(start) is int and type(end) is int and 0 <= start < end <= len(raw_text)
        )
        merged: list[tuple[int, int]] = []
        for start, end in valid_spans:
            if merged and start <= merged[-1][1]:
                previous_start, previous_end = merged[-1]
                merged[-1] = (previous_start, max(previous_end, end))
            else:
                merged.append((start, end))
        merged_spans = merged

    masked_chunks: list[str] = []
    cursor = 0
    for start, end in merged_spans:
        masked_chunks.append(raw_text[cursor:start])
        # A same-length replacement preserves all character offsets and CR/LF line boundaries.
        segment = raw_text[start:end]
        if "\n" not in segment and "\r" not in segment:
            masked_chunks.append(" " * (end - start))
        else:
            masked_chunks.append(_MASK_NON_LINEBREAK_RE.sub(" ", segment))
        cursor = end
    masked_chunks.append(raw_text[cursor:])
    masked_raw = "".join(masked_chunks)

    decoded_values: list[str] = []
    decoded_secret_values: list[str] = []
    has_unmasked_decoding = False
    for (start, end), value in tokens:
        raw_value = raw_text[start + 1 : end - 1] if end > start + 1 else ""
        if raw_value != value:
            decoded_secret_values.append(value)
            if (start, end) not in masked_spans:
                has_unmasked_decoding = True
        if (start, end) not in masked_spans:
            decoded_values.append(value)

    escape_decoded_residual = _decode_json_escape_view(masked_raw)
    escape_decoded_secrets = _decode_json_escape_view(raw_text)
    needs_decoded_scan = has_unmasked_decoding or escape_decoded_residual != masked_raw
    if needs_decoded_scan:
        decoded_residual = _replace_json_string_tokens(
            raw_text,
            tokens,
            masked_spans=masked_spans,
            include_masked=False,
        )
        decoded_joined = "\n".join(decoded_values)
        residual_views = [decoded_residual, decoded_joined, escape_decoded_residual]
        short_views = (
            [masked_raw, decoded_residual, decoded_joined, escape_decoded_residual, *extra_short_views]
            if include_short_views
            else []
        )
    else:
        residual_views = []
        short_views = [masked_raw, *extra_short_views] if include_short_views else []
    secret_views = list(decoded_secret_values)
    if escape_decoded_secrets != raw_text:
        secret_views.append(escape_decoded_secrets)
    return masked_raw, residual_views, short_views, secret_views


def _scan_document(text: str) -> _JsonScanNode | None:
    """If exact offsets cannot be established, leave all input visible."""
    try:
        node, end = _scan_json_node(text)
    except (ValueError, RecursionError):
        return None
    if _skip_json_space(text, end) != len(text) or type(node.value) is not dict:
        return None
    return node


def _bundle_rows(root: _JsonScanNode, spans: set[tuple[int, int]], sources: set[int]) -> Iterator[_JsonScanNode]:
    """Visit only the bundle's declared rows, never lookalikes nested in unknown fields."""
    for key, key_span, child in root.members:
        if key in ("mapping_version", "format") and child.value == "external-bundle-v1":
            spans.add(key_span)
            spans.add(child.string_span)
        if key not in ("sources", "records") or type(child.value) is not list:
            continue
        spans.add(key_span)
        if key == "records":
            yield from child.items
            continue
        for group in child.items:
            if type(group.value) is not dict:
                continue
            source = group.value.get("source")
            if type(source) is not int or source not in sources or type(group.value.get("records")) is not list:
                continue
            for label, span, item in group.members:
                if label in ("source", "records"):
                    spans.add(span)
                if label == "records":
                    yield from item.items


def _external_record_masks(
    record: ParsedCandidateRecord, node: _JsonScanNode, authorized_modules: Collection[str],
) -> Iterator[tuple[int, int]]:
    kind = record.kind
    if kind == RecordKind.TRACEBACK_FRAME:
        allowed = _ALLOWED_RECORD_FIELDS_BY_KIND[kind]
        tags = ("traceback_frame", "frame")
    elif kind == RecordKind.TRACEBACK_EXCEPTION:
        allowed = _ALLOWED_RECORD_FIELDS_BY_KIND[kind]
        tags = ("traceback_exception", "exception")
    else:
        allowed = _ALLOWED_RECORD_FIELDS_BY_KIND[RecordKind.REQUEST_RECORD] | {"request_id", "req"}
        tags = ()
    for key, span, child in node.members:
        if key in ("source", "record") and type(child.value) is int and child.value == getattr(record, key):
            yield span
        elif key in ("kind", "type", "record_type") and child.value in tags:
            yield span
            yield child.string_span
        elif key in allowed:
            yield span
            if (
                key == "missing_module" and child.string_span is not None and child.value in authorized_modules
                and node.value.get("exception_type") in ("ModuleNotFoundError", "builtins.ModuleNotFoundError")
            ):
                yield child.string_span


def _external_candidate_mask_spans(
    parsed_candidate: ParsedExternalCandidate, raw_text: str, authorized_modules: Collection[str],
    scalars: set[str | int | float] | None,
) -> set[tuple[int, int]]:
    spans: set[tuple[int, int]] = set()
    if parsed_candidate.mapping_version == "external-jsonl-v1":
        by_line = {row.line_number: row for row in parsed_candidate.records}
        offset = 0
        for number, line in enumerate(physical_lines(raw_text, keepends=True), 1):
            record = by_line.get(number)
            node = _scan_document(line)
            if node is not None:
                masks = set()
                if record and line.rstrip("\r\n") == record.raw_line:
                    masks.update(_external_record_masks(record, node, authorized_modules))
                    spans.update((offset + start, offset + end) for start, end in masks)
                if scalars is not None:
                    _collect_structured_values(node, masks, scalars)
            offset += len(line)
        return spans

    root = _scan_document(raw_text)
    if root is None or parsed_candidate.mapping_version != "external-bundle-v1":
        return spans
    # Match each original row once, including repeated identical rows. A single
    # index avoids searching every nested object for each candidate record.
    by_row: dict[str, deque[_JsonScanNode]] = {}
    sources = {record.source for record in parsed_candidate.records}
    for node in _bundle_rows(root, spans, sources):
        if type(node.value) is dict:
            key = json.dumps(node.value, ensure_ascii=False, separators=(",", ":"))
            by_row.setdefault(key, deque()).append(node)
    for record in parsed_candidate.records:
        rows = by_row.get(record.raw_line)
        if rows:
            spans.update(_external_record_masks(record, rows.popleft(), authorized_modules))
    if scalars is not None:
        _collect_structured_values(root, spans, scalars)
    return spans


def _skip_json_space(text: str, offset: int) -> int:
    while offset < len(text) and text[offset] in " \t\r\n":
        offset += 1
    return offset


def _scan_json_key(text: str, offset: int) -> tuple[str, tuple[int, int], int]:
    """Read the key span and the offset of its value, preserving escaped key names."""
    start = _skip_json_space(text, offset)
    if start >= len(text) or text[start] != '"':
        raise ValueError("invalid JSON object key")
    key, end = json.decoder.scanstring(text, start + 1, True)
    colon = _skip_json_space(text, end)
    if colon >= len(text) or text[colon] != ":":
        raise ValueError("invalid JSON object member")
    return key, (start, end), _skip_json_space(text, colon + 1)


def _scan_json_node(text: str, offset: int = 0) -> tuple[_JsonScanNode, int]:
    """Parse one JSON value and retain token offsets without exposing its value."""

    length = len(text)
    if offset < length and text[offset] in " \t\r\n":
        offset = _skip_json_space(text, offset)
    if offset >= length:
        raise ValueError("missing JSON value")
    start = offset
    char = text[offset]
    if char == '"':
        value, end = json.decoder.scanstring(text, offset + 1, True)
        return _JsonScanNode(value=value, start=start, end=end, string_span=(start, end)), end
    if char == "{":
        offset += 1
        members: list[tuple[str, tuple[int, int], _JsonScanNode]] = []
        values: dict[str, Any] = {}
        if offset < length and text[offset] in " \t\r\n":
            offset = _skip_json_space(text, offset)
        if offset < length and text[offset] == "}":
            return _JsonScanNode(value=values, start=start, end=offset + 1), offset + 1
        while offset < length:
            key, span, offset = _scan_json_key(text, offset)
            child, offset = _scan_json_node(text, offset)
            members.append((key, span, child))
            values[key] = child.value
            if offset < length and text[offset] in " \t\r\n":
                offset = _skip_json_space(text, offset)
            if offset < length and text[offset] == ",":
                offset += 1
                continue
            if offset < length and text[offset] == "}":
                end = offset + 1
                return _JsonScanNode(value=values, start=start, end=end, members=tuple(members)), end
            raise ValueError("invalid JSON object delimiter")
        raise ValueError("unterminated JSON object")
    if char == "[":
        offset += 1
        items: list[_JsonScanNode] = []
        values: list[Any] = []
        if offset < length and text[offset] in " \t\r\n":
            offset = _skip_json_space(text, offset)
        if offset < length and text[offset] == "]":
            return _JsonScanNode(value=values, start=start, end=offset + 1), offset + 1
        while offset < length:
            child, offset = _scan_json_node(text, offset)
            items.append(child)
            values.append(child.value)
            if offset < length and text[offset] in " \t\r\n":
                offset = _skip_json_space(text, offset)
            if offset < length and text[offset] == ",":
                offset += 1
                continue
            if offset < length and text[offset] == "]":
                end = offset + 1
                return _JsonScanNode(value=values, start=start, end=end, items=tuple(items)), end
            raise ValueError("invalid JSON array delimiter")
        raise ValueError("unterminated JSON array")

    value, end = _JSON_RAW_DECODE(text, offset)
    return _JsonScanNode(value=value, start=start, end=end), end


def _scan_flat_json_fields(
    text: str, offset: int, allowed_fields: Collection[str], authorized_modules: Collection[str],
) -> tuple[list[tuple[int, int]], int]:
    """Read one flat fields object, falling back for any nested value."""
    if offset >= len(text) or text[offset] != "{":
        raise ValueError("expected_flat_object")
    offset = _skip_json_space(text, offset + 1)
    seen: set[str] = set()
    masks: list[tuple[int, int]] = []
    if offset < len(text) and text[offset] == "}":
        return masks, offset + 1
    while offset < len(text):
        key, span, start = _scan_json_key(text, offset)
        if key in seen:
            raise ValueError("duplicate_flat_object_key")
        seen.add(key)
        if start >= len(text) or text[start] in "[{":
            raise ValueError("nested_json_value")
        value, end = _JSON_RAW_DECODE(text, start)
        if key in allowed_fields:
            masks.append(span)
            if key == "missing_module" and type(value) is str and value in authorized_modules:
                masks.append((start, end))
        offset = _skip_json_space(text, end)
        if offset < len(text) and text[offset] == "}":
            return masks, offset + 1
        if offset >= len(text) or text[offset] != ",":
            raise ValueError("invalid_flat_object_delimiter")
        offset += 1
    raise ValueError("unterminated_flat_object")


def _fast_native_jsonl_record_masks(
    raw_line: str, line_offset: int, record: ParsedCandidateRecord, authorized_modules: Collection[str],
) -> list[tuple[int, int]] | None:
    """Avoid building a full JSON tree for reordered or escaped flat records."""
    offset = _skip_json_space(raw_line, 0)
    if offset >= len(raw_line) or raw_line[offset] != "{" or record.kind not in _RECORD_KIND_VALUES:
        return None
    offset += 1
    seen: set[str] = set()
    masks: list[tuple[int, int]] = []
    try:
        while offset < len(raw_line):
            key, span, start = _scan_json_key(raw_line, offset)
            if key not in _RECORD_PROTOCOL_KEYS or key in seen or start >= len(raw_line):
                return None
            seen.add(key)
            masks.append(span)
            if key == "fields":
                fields, end = _scan_flat_json_fields(
                    raw_line, start, _ALLOWED_RECORD_FIELDS_BY_KIND[record.kind], authorized_modules,
                )
                masks.extend(fields)
            else:
                if raw_line[start] in "[{":
                    return None
                value, end = _JSON_RAW_DECODE(raw_line, start)
                if key == "kind":
                    if value != record.kind:
                        return None
                    masks.append((start, end))
                elif type(value) is not int or value != getattr(record, key):
                    return None
            offset = _skip_json_space(raw_line, end)
            if offset < len(raw_line) and raw_line[offset] == "}":
                if seen != _RECORD_PROTOCOL_KEYS or _skip_json_space(raw_line, offset + 1) != len(raw_line):
                    return None
                return [(line_offset + start, line_offset + end) for start, end in masks]
            if offset >= len(raw_line) or raw_line[offset] != ",":
                return None
            offset += 1
    except ValueError:
        return None
    return None


def _fast_canonical_flat_record_masks(
    raw_line: str,
    line_offset: int,
    record: ParsedCandidateRecord,
    authorized_modules: Collection[str],
) -> list[tuple[int, int]] | None:
    """Mask canonical flat JSONL records without rescanning every scalar.

    The fast path is intentionally narrow. It requires the exact serializer
    prefix and an unescaped, flat ``fields`` object. Any nested value, escape,
    whitespace variation, or shape mismatch falls through to the strict
    character scanner above.
    """
    if not isinstance(record.kind, str) or record.kind not in _RECORD_KIND_VALUES:
        return None
    if any(type(value) not in (str, int, float, bool, type(None)) for value in record.fields.values()):
        return None
    # Every allowed kind is a fixed ASCII identifier.
    kind_json = f'"{record.kind}"'
    prefix = (
        f'{{"source":{record.source},"record":{record.record},'
        f'"kind":{kind_json},"fields":{{'
    )
    if not raw_line.startswith(prefix) or not raw_line.endswith("}}"):
        return None
    field_body = raw_line[len(prefix) : -2]
    if not field_body or any(ch in field_body for ch in "\\{}\r\n\t"):
        return None

    masks: list[tuple[int, int]] = []
    for key in ("source", "record", "kind", "fields"):
        marker = f'"{key}"'
        pos = raw_line.find(marker)
        if pos < 0:
            return None
        masks.append((line_offset + pos, line_offset + pos + len(marker)))
    kind_value_start = raw_line.find(kind_json, raw_line.find('"kind"') + len('"kind"'))
    if kind_value_start < 0:
        return None
    masks.append((line_offset + kind_value_start, line_offset + kind_value_start + len(kind_json)))

    allowed_fields = _ALLOWED_RECORD_FIELDS_BY_KIND[record.kind]
    body_offset = line_offset + len(prefix)
    for key in record.fields:
        if key not in allowed_fields:
            continue
        marker = f'"{key}":'
        pos = field_body.find(marker)
        if pos < 0:
            continue
        masks.append((body_offset + pos, body_offset + pos + len(key) + 2))
        if (
            record.kind == str(RecordKind.TRACEBACK_EXCEPTION)
            and key == "missing_module"
            and type(record.fields.get(key)) is str
            and record.fields[key] in authorized_modules
        ):
            value_start = pos + len(marker)
            if value_start < len(field_body) and field_body[value_start] == '"':
                _value, value_end = json.decoder.scanstring(field_body, value_start + 1, True)
                masks.append((body_offset + value_start, body_offset + value_end))
    masks.sort()
    return masks


def _markdown_header_line_number(raw_text: str, expected_header: Mapping[str, Any]) -> int | None:
    lines = [line[:-1] if line.endswith("\r") else line for line in raw_text.split("\n")]
    index = 0
    while index < len(lines):
        match = _JSONL_FENCE_OPEN_RE.fullmatch(lines[index])
        if not match:
            index += 1
            continue
        fence, language = match.group(1), match.group(2).lower()
        close_index = index + 1
        while close_index < len(lines):
            close = _JSONL_FENCE_CLOSE_RE.fullmatch(lines[close_index])
            if close and close.group(1) == fence:
                break
            close_index += 1
        if language == "jsonl" and index + 1 < close_index:
            try:
                node, end = _scan_json_node(lines[index + 1])
                if (
                    _skip_json_space(lines[index + 1], end) == len(lines[index + 1])
                    and node.value == dict(expected_header)
                ):
                    return index + 2
            except (ValueError, TypeError, RecursionError):
                pass
        index = close_index + 1
    return None


def _valid_share_header(header: Mapping[str, Any] | None) -> bool:
    if not isinstance(header, Mapping):
        return False
    return (
        type(header.get("format")) is str
        and header.get("format") in {SHARE_FORMAT, SHARE_FORMAT_V2}
        and type(header.get("version")) is int
        and header.get("version") == (1 if header.get("format") == SHARE_FORMAT else 2)
        and type(header.get("profile")) is str
        and header.get("profile") in SUPPORTED_PROFILES
        and type(header.get("question")) is str
    )


def _collect_structured_values(
    node: _JsonScanNode, masked: set[tuple[int, int]], scalars: set[str | int | float],
    short: list[str] | None = None, root_keys: Collection[str] = (),
) -> None:
    """Use exact token positions so nested vendor keys never inherit protocol exemptions."""
    if node.string_span is not None and node.string_span not in masked:
        scalars.add(node.value)
        if short is not None:
            short.append(node.value)
    elif type(node.value) in (int, float):
        scalars.add(node.value)
    for key, span, child in node.members:
        if span not in masked:
            scalars.add(key)
            if short is not None:
                short.append(key)
        elif key == "question" and child.string_span:
            # The title is prose. A bare short word there remains ambiguous.
            if short is not None:
                short.append(child.value)
            continue
        elif type(child.value) is int and key in _PROTOCOL_INTEGERS:
            continue
        if (
            short is not None and key not in root_keys
            and type(child.value) not in (dict, list) and child.string_span not in masked
        ):
            short.append(f"{key}={child.value}")
        _collect_structured_values(child, masked, scalars, short)
    for item in node.items:
        _collect_structured_values(item, masked, scalars, short)


def _native_record_masks(
    node: _JsonScanNode, record: ParsedCandidateRecord, authorized_modules: Collection[str],
) -> set[tuple[int, int]]:
    if (
        record.kind not in _RECORD_KIND_VALUES or node.value.get("kind") != record.kind
        or node.value.get("source") != record.source or node.value.get("record") != record.record
        or type(node.value.get("fields")) is not dict
    ):
        return set()
    masks = set()
    for key, span, child in node.members:
        if key in _RECORD_PROTOCOL_KEYS:
            masks.add(span)
        if key == "kind" and child.string_span:
            masks.add(child.string_span)
        if key != "fields":
            continue
        allowed = _ALLOWED_RECORD_FIELDS_BY_KIND[record.kind]
        for name, field_span, value in child.members:
            if name in allowed:
                masks.add(field_span)
            if (record.kind == RecordKind.TRACEBACK_EXCEPTION and name == "missing_module"
                    and value.string_span and value.value in authorized_modules):
                masks.add(value.string_span)
    return masks


def _candidate_scan_views(
    parsed_candidate: ParsedExternalCandidate,
    raw_text: str,
    authorized_modules: Collection[str] = (),
    *,
    include_short_views: bool = True,
    scalars: set[str | int | float] | None = None,
) -> tuple[str, list[str], list[str], list[str]]:
    """Mask only schema key/enum tokens in recognized envelopes and expose decoded data."""

    decoded_short: list[str] = []
    if parsed_candidate.external_mapped and parsed_candidate.status is not SectionStatus.ERROR:
        return _full_candidate_scan_views(
            raw_text,
            _external_candidate_mask_spans(parsed_candidate, raw_text, authorized_modules, scalars),
            include_short_views=include_short_views,
        )

    # Even an unsupported header can have readable records. Check their
    # structured values without hiding any bytes of the untrusted envelope.
    header_line_number = None
    if parsed_candidate.status is not SectionStatus.ERROR and _valid_share_header(parsed_candidate.header):
        if parsed_candidate.envelope_format is EnvelopeFormat.JSONL:
            header_line_number = 1
        elif parsed_candidate.envelope_format is EnvelopeFormat.MARKDOWN:
            header_line_number = _markdown_header_line_number(raw_text, parsed_candidate.header)
    if header_line_number is None and (scalars is None or not parsed_candidate.records):
        return _full_candidate_scan_views(raw_text, set(), include_short_views=include_short_views)

    global_masked_spans: list[tuple[int, int]] = []
    records_by_line = {record.line_number: record for record in parsed_candidate.records}
    offset = 0
    raw_lines = raw_text.split("\n")
    for line_number, raw_line in enumerate(raw_lines, start=1):
        line_length = len(raw_line)
        if raw_line.endswith("\r"):
            raw_line = raw_line[:-1]
        line_offset = offset
        offset += line_length + (1 if line_number < len(raw_lines) else 0)
        record = records_by_line.get(line_number)
        if not record and line_number != header_line_number:
            continue
        if (
            record and parsed_candidate.envelope_format is EnvelopeFormat.JSONL
            and scalars is None and not include_short_views
        ):
            fast_masks = _fast_canonical_flat_record_masks(raw_line, line_offset, record, authorized_modules)
            if fast_masks is None:
                fast_masks = _fast_native_jsonl_record_masks(raw_line, line_offset, record, authorized_modules)
            if fast_masks is not None:
                global_masked_spans.extend(fast_masks)
                continue
        node = _scan_document(raw_line)
        if node is None:
            continue
        if record:
            keys = _RECORD_PROTOCOL_KEYS
            masks = _native_record_masks(node, record, authorized_modules)
        else:
            if node.value != parsed_candidate.header:
                continue
            keys = _HEADER_PROTOCOL_KEYS
            masks = {span for key, span, _ in node.members if key in keys}
            for key, _, child in node.members:
                if key in ("format", "profile") and child.string_span:
                    masks.add(child.string_span)
        if header_line_number is not None:
            global_masked_spans.extend((line_offset + start, line_offset + end) for start, end in sorted(masks))
        if scalars is not None:
            _collect_structured_values(node, masks, scalars, decoded_short if include_short_views else None, keys)

    # Every mask covers a distinct token on this line. Only escaped strings
    # need an additional set for membership checks during decoded scanning.
    if include_short_views:
        decoded_short.extend(parsed_candidate.extra_prose_lines)
    return _full_candidate_scan_views(
        raw_text, set(global_masked_spans) if "\\" in raw_text else set(),
        extra_short_views=decoded_short, include_short_views=include_short_views,
        presorted_spans=global_masked_spans,
    )


def _short_match_disposition(target: _SensitiveTarget, text: str) -> str | None:
    """Return fail for contextual IDs, review for ambiguous matches, or None."""

    pattern = re.compile(rf"(?<![A-Za-z0-9_]){re.escape(target.value)}(?![A-Za-z0-9_])")
    ambiguous = False
    for match in pattern.finditer(text):
        before = text[max(0, match.start() - 48) : match.start()]
        after = text[match.end() : min(len(text), match.end() + 48)]
        if _SHORT_DIAGNOSTIC_ASSIGNMENT_RE.search(before):
            continue
        context = before + " " + after
        if _SHORT_ID_CONTEXT_RE.search(context):
            return "fail"
        ambiguous = True
    return "review" if ambiguous else None


def _is_short_low_info(value: str) -> bool:
    return len(value) <= 2 or (len(value) <= 4 and value.isdigit())


def _strategy_for(category: FindingCategory, value: str) -> str:
    if category in HIGH_RISK_CATEGORIES:
        return "substring"
    if category is FindingCategory.IP_ADDRESS:
        return "ipv6" if ":" in value else "ipv4"
    if category is FindingCategory.HOST:
        return "domain"
    if _is_short_low_info(value):
        return "short_structured"
    return "substring"


def _number_equivalent(text: str) -> int | float | None:
    """Derive numeric equality from the deduplication key, regardless of arrival order."""
    if text[0] not in "-0123456789":
        return None
    try:
        number = json.loads(text)
    except ValueError:
        return None
    if type(number) is int or (type(number) is float and math.isfinite(number)):
        return number
    return None


def _add_target(
    targets: list[_SensitiveTarget],
    seen: set[_TargetKey],
    *,
    value: str,
    category: FindingCategory,
    source: int,
    record: int,
    strategy_override: str | None = None,
    module_evidence: bool = False,
) -> None:
    cleaned = value.strip()
    if not cleaned:
        return
    if cleaned.lower() in {"[removed]", "[redacted]", "null", "none"}:
        return
    if category in HIGH_RISK_CATEGORIES and not any(char.isalnum() for char in cleaned):
        return
    strategy = strategy_override or _strategy_for(category, cleaned)
    # Equal spellings may carry different obligations (case folding, numeric
    # credential checks, or permission to disclose only an exception name).
    key = (cleaned, strategy, category, module_evidence)
    if key in seen:
        return
    seen.add(key)
    targets.append(
        _SensitiveTarget(
            value=cleaned,
            number=_number_equivalent(cleaned) if strategy in ("short_structured", "substring") else None,
            module_evidence=module_evidence,
            category=category,
            strategy=strategy,
            source=source,
            record=record,
        )
    )


def _add_inline_credential_components(
    value: str,
    *,
    targets: list[_SensitiveTarget],
    seen: set[_TargetKey],
    category: FindingCategory,
    source: int,
    record: int,
) -> None:
    """Add independently meaningful auth and cookie values from a protected value."""
    for match in _AUTH_COMPONENT_RE.finditer(value):
        _add_target(
            targets,
            seen,
            value=match.group(1),
            category=FindingCategory.AUTH_HEADER,
            source=source,
            record=record,
            strategy_override="substring",
        )
    for match in _COOKIE_COMPONENT_RE.finditer(value):
        if not _SENSITIVE_COOKIE_KEY_RE.search(normalize_secret_key(match.group(1))):
            continue
        _add_target(
            targets,
            seen,
            value=match.group(2),
            category=category,
            source=source,
            record=record,
            strategy_override="substring",
        )


def _add_high_risk_value_targets(
    value: Any,
    *,
    key: str,
    category: FindingCategory,
    source: int,
    record: int,
    targets: list[_SensitiveTarget],
    seen: set[_TargetKey],
) -> bool:
    """Collect a protected value and its bounded scalar members.

    Returns False when a container exceeds the traversal budget so callers can
    mark privacy evidence as incomplete instead of granting export.
    """
    cookie_container = normalize_secret_key(key) in {"cookie", "set_cookie"}
    stack: list[tuple[Any, int]] = [(value, 0)]
    visited = 0
    while stack:
        current, depth = stack.pop()
        visited += 1
        if visited > _MAX_CREDENTIAL_NODES or depth > _MAX_CREDENTIAL_DEPTH:
            return False
        if type(current) is str:
            if not is_safe_placeholder(current):
                _add_target(
                    targets,
                    seen,
                    value=current,
                    category=category,
                    source=source,
                    record=record,
                )
                _add_inline_credential_components(
                    current,
                    targets=targets,
                    seen=seen,
                    category=category,
                    source=source,
                    record=record,
                )
        elif type(current) in (int, float):
            if type(current) is float and not math.isfinite(current):
                return False
            _add_target(
                targets,
                seen,
                value=str(current),
                category=category,
                source=source,
                record=record,
            )
        elif isinstance(current, (list, tuple)):
            if visited + len(current) > _MAX_CREDENTIAL_NODES:
                return False
            stack.extend((item, depth + 1) for item in reversed(current))
        elif isinstance(current, Mapping):
            if visited + len(current) > _MAX_CREDENTIAL_NODES:
                return False
            for child_key, child in reversed(tuple(current.items())):
                normalized = normalize_secret_key(child_key) if type(child_key) is str else ""
                if cookie_container and not _SENSITIVE_COOKIE_KEY_RE.search(normalized):
                    continue
                stack.append((child, depth + 1))
    return True


_ParsedLine = tuple[int, str, Mapping[str, Any]]
_JSON_IDENTITY_FIELDS = {
    **dict.fromkeys(DEFAULT_HOST_FIELDS, FindingCategory.HOST),
    **dict.fromkeys(DEFAULT_IP_FIELDS, FindingCategory.IP_ADDRESS),
    **dict.fromkeys(DEFAULT_EMAIL_FIELDS, FindingCategory.EMAIL),
    **dict.fromkeys(DEFAULT_USER_FIELDS, FindingCategory.USER_IDENTITY),
}
_TEXT_MARKER = re.compile(r"[/\\@.:]")


def _request_lines(source: Source, adapted: AdapterResult | None) -> list[_ParsedLine]:
    if adapted is not None and adapted.records:
        return [(r.location.line or r.location.record, r.raw_text, r.raw_fields) for r in adapted.records]
    lines = []
    for number, line in enumerate(physical_lines(source.raw_text), 1):
        if not line.strip():
            continue
        try:
            obj = json.loads(line)
        except (ValueError, RecursionError):
            return []
        if type(obj) is not dict:
            return []
        lines.append((number, line, obj))
    return lines


def _needs_text_detection(lines: Sequence[_ParsedLine], request_fields: Collection[str]) -> bool:
    # Flat diagnostic scalars are checked by key. Free text, nested values and
    # strings with possible embedded entities also require the text detectors.
    known = ALL_HIGH_RISK_KEYS.union(request_fields, ("status", "line", "event", "file"))
    for _, _, fields in lines:
        for key, value in fields.items():
            name = normalize_request_key(key)
            if name not in known or type(value) not in (str, int, float, bool, type(None)):
                return True
            if type(value) is not str or name == "file":
                continue
            if _TEXT_MARKER.search(value) or (name not in ALL_HIGH_RISK_KEYS and may_contain_secret(value)):
                return True
    return False


def _scan_request_chunks(
    source: Source, rows: Sequence[_ParsedLine], allowed_basenames: Collection[str],
    targets: list[_SensitiveTarget], seen: set[_TargetKey],
) -> bool:
    """Use the same physical offset to rebase both detectors' bounded scans."""
    raw_lines = physical_lines(source.raw_text, keepends=True)
    record_by_line = {number: index for index, (number, _, _) in enumerate(rows, 1)}
    starts = [0]
    for line in raw_lines:
        starts.append(starts[-1] + len(line))
    unclosed = False
    for index in range(0, len(raw_lines), 16):
        offset = starts[index]
        chunk = "".join(raw_lines[index:index + 16])
        secrets = detect_high_risk_in_text(chunk, source=source.source_id, record=1, base_line=index + 1)
        entities = detect_entities_in_text(
            chunk, source=source.source_id, record=1, base_line=index + 1, allowed_basenames=allowed_basenames,
        )
        unclosed |= has_unclosed_high_risk_block(secrets)
        for hit in secrets + entities:
            span = hit.location.span
            if span is not None:
                physical = bisect_right(starts, offset + span.start)
                _collect_finding_targets(
                    hit, source.raw_text, targets, seen,
                    span_offset=offset, record_override=record_by_line.get(physical, 1),
                )
    return unclosed


def _file_targets(value: str, allowed_basenames: Collection[str]) -> Iterator[tuple[str, FindingCategory]]:
    yield from path_identities(value)
    split_at, canonical, basename = split_path_components(value)
    if split_at and (basename in allowed_basenames or value.startswith("\\\\")):
        yield value[:split_at], FindingCategory.PATH_PREFIX
    if basename in allowed_basenames:
        return
    yield canonical, FindingCategory.FILENAME
    if basename and basename != canonical:
        yield basename, FindingCategory.FILENAME


def _nested_members(value: Any) -> Iterator[tuple[str, Any]]:
    """Walk decoded JSON containers. Known credential containers have their own bounds."""
    if isinstance(value, Mapping):
        for key, child in value.items():
            yield key, child
            if normalize_secret_key(key) not in ALL_HIGH_RISK_KEYS:
                yield from _nested_members(child)
    elif isinstance(value, (tuple, list)):
        for child in value:
            yield from _nested_members(child)


def _add_request_targets(
    source: Source, lines: Sequence[_ParsedLine], adapted: AdapterResult | None,
    request_fields: Collection[str], allowed_basenames: Collection[str],
    targets: list[_SensitiveTarget], seen: set[_TargetKey],
) -> bool:
    source_id = source.source_id

    def add_request(value: Any, index: int) -> None:
        if type(value) in (str, int) and not is_placeholder_value(value):
            _add_target(
                targets, seen, value=str(value), category=FindingCategory.REQUEST_ID,
                source=source_id, record=index, strategy_override="short_structured" if type(value) is int else None,
            )

    # The independently parsed binding covers dotted paths. Ambiguous bindings
    # still require checking every explicit ID present in the raw object.
    if adapted is not None:
        for rec in adapted.records:
            add_request(rec.resolved_fields.get("request"), rec.location.record)
    has_pem = "-----BEGIN " in source.raw_text
    unclosed = False
    if not has_pem and _needs_text_detection(lines, request_fields):
        unclosed = _scan_request_chunks(source, lines, allowed_basenames, targets, seen)
    for index, (line_no, line, fields) in enumerate(lines, 1):
        if has_pem:
            secrets = detect_high_risk_in_record(fields, line, source=source_id, record=index, line=line_no)
            entities = detect_entities_in_record(
                fields, line, source=source_id, record=index, line=line_no,
                request_fields=request_fields, allowed_basenames=allowed_basenames,
            )
            unclosed |= has_unclosed_high_risk_block(secrets)
            for hit in secrets + entities:
                _collect_finding_targets(hit, line, targets, seen)
        for key, value in _nested_members(fields):
            if key in request_fields and type(value) in (str, int):
                add_request(value, index)
            elif type(value) is str and (category := _JSON_IDENTITY_FIELDS.get(normalize_request_key(key))):
                if not is_placeholder_value(value):
                    _add_target(targets, seen, value=value, category=category, source=source_id, record=index)
            name = normalize_secret_key(key)
            if name in ALL_HIGH_RISK_KEYS and value is not None and type(value) is not bool:
                complete = _add_high_risk_value_targets(
                    value, key=name, category=secret_category_for_key(name), source=source_id, record=index,
                    targets=targets, seen=seen,
                )
                unclosed |= not complete
            if name == "file" and type(value) is str and value.strip():
                for piece, category in _file_targets(value, allowed_basenames):
                    _add_target(targets, seen, value=piece, category=category, source=source_id, record=index)
    return unclosed


# Restrict the exemption to the exact module token in a simple import statement.
# A comment, URL, alias or string on the same line is still scanned in full.
_IMPORT_STMT = re.compile(r"    [ \t]*import[ \t]+([\w.]+)(?:[ \t]+as[ \t]+\w+)?[ \t]*(?:#.*)?")
_FROM_STMT = re.compile(r"    [ \t]*from[ \t]+([\w.]+)[ \t]+import[ \t]+\w+(?:[ \t]+as[ \t]+\w+)?[ \t]*(?:#.*)?")


def _add_traceback_targets(
    source: Source, targets: list[_SensitiveTarget], seen: set[_TargetKey], allowed_modules: Collection[str],
) -> set[tuple[int, int]]:
    # A dotted name resembles a hostname. Exempt only the parsed token, so
    # an identical host in a URL or on another line remains protected.
    syntax_spans = set()
    scan = scan_original_traceback(source)
    imports = {}
    if not scan.exceptions:
        return syntax_spans
    lines = physical_lines(source.raw_text, keepends=True)
    offsets = [0]
    for line in lines:
        offsets.append(offsets[-1] + len(line))
    for exc in scan.exceptions:
        start = offsets[exc.line - 1]
        if exc.exception_type.startswith("builtins."):
            syntax_spans.add((start, start + len(exc.exception_type)))
        if exc.exception_type not in {"ModuleNotFoundError", "builtins.ModuleNotFoundError"}:
            continue
        _add_target(
            targets, seen, value=exc.message or "", category=FindingCategory.UNKNOWN,
            source=source.source_id, record=1, strategy_override="substring",
        )
        if name := exc.missing_module:
            if "." in name:
                name_start = start + lines[exc.line - 1].rindex(name)
                syntax_spans.add((name_start, name_start + len(name)))
                if name in allowed_modules:
                    imports[exc.chain_index] = name
            _add_target(
                targets, seen, value=name, category=FindingCategory.UNKNOWN,
                source=source.source_id, record=1, strategy_override="short_structured" if len(name) <= 2 else "substring",
                module_evidence=True,
            )
    if imports:
        for frame in scan.frame_runs:
            # Source line numbers are one-based. The snippet immediately after
            # a frame therefore has this index in the zero-based list of lines.
            index = frame.source_line
            name = imports.get(frame.chain_index)
            if not name or index >= len(lines):
                continue
            snippet = lines[index].rstrip("\r\n")
            match = _IMPORT_STMT.fullmatch(snippet) or _FROM_STMT.fullmatch(snippet)
            if match and match[1] == name:
                syntax_spans.add((offsets[index] + match.start(1), offsets[index] + match.end(1)))
    return syntax_spans


def _extract_targets_from_sources(
    sources: Sequence[Source], *, manual_annotations: Sequence[ManualAnnotation] = (),
    request_fields: Collection[str] = DEFAULT_REQUEST_FIELDS, allowed_basenames: Collection[str] = (),
    request_adapted: Mapping[int, AdapterResult] | None = None,
    request_bindings: Sequence[tuple[int, int, str | int]] = (),
    allowed_modules: Collection[str] = (),
) -> tuple[list[_SensitiveTarget], bool]:
    """Derive targets exclusively from originals and manual annotations."""
    targets: list[_SensitiveTarget] = []
    seen: set[_TargetKey] = set()
    # Independent brief readback can bind dotted IDs even on omitted rows.
    # Keep the default identity scans as well, including unselected keys.
    for sid, record, value in request_bindings:
        if not is_placeholder_value(value):
            _add_target(targets, seen, value=str(value), category=FindingCategory.REQUEST_ID,
                        source=sid, record=record,
                        strategy_override="short_structured" if type(value) is int else None)
    has_unclosed = False
    for source in sources:
        text = source.raw_text
        if not text:
            continue
        if source.declared_kind is InputKind.REQUEST_JSONL:
            adapted = request_adapted.get(source.source_id) if request_adapted else None
            lines = _request_lines(source, adapted)
            if lines:
                has_unclosed |= _add_request_targets(
                    source, lines, adapted, request_fields, allowed_basenames, targets, seen,
                )
                continue
        syntax_spans = set()
        if source.declared_kind is InputKind.PYTHON_TRACEBACK:
            syntax_spans = _add_traceback_targets(source, targets, seen, allowed_modules)
        secrets = detect_high_risk_in_text(text, source=source.source_id, record=1)
        entities = detect_entities_in_text(text, source=source.source_id, record=1, allowed_basenames=allowed_basenames)
        has_unclosed |= has_unclosed_high_risk_block(secrets)
        for hit in secrets + entities:
            span = hit.location.span
            if hit.category is FindingCategory.HOST and span and (span.start, span.end) in syntax_spans:
                continue
            _collect_finding_targets(hit, text, targets, seen)

    source_map = {src.source_id: src for src in sources}
    for annotation in manual_annotations:
        location = annotation.location
        src = source_map.get(location.source)
        span = location.span
        if annotation.action not in (PolicyAction.REMOVE, PolicyAction.ALIAS) or not src or not span:
            continue
        if 0 <= span.start < span.end <= len(src.raw_text):
            _add_target(
                targets, seen, value=src.raw_text[span.start:span.end], category=annotation.category,
                source=location.source, record=location.record,
            )
    return targets, has_unclosed


def _collect_finding_targets(
    hit: Any,
    backing_text: str,
    targets: list[_SensitiveTarget],
    seen: set[_TargetKey],
    *,
    span_offset: int = 0,
    record_override: int | None = None,
) -> None:
    if hit.suggested_action is PolicyAction.KEEP:
        return
    span = hit.location.span
    if span is None:
        return
    start = span_offset + span.start
    end = span_offset + span.end
    raw_slice = backing_text[start:end]
    if not raw_slice:
        return
    record = hit.location.record if record_override is None else record_override

    # Decode JSON escape sequences if this came from a JSON string literal.
    decoded_variants = [raw_slice]
    if "\\" in raw_slice:
        try:
            unescaped = json.loads(f'"{raw_slice}"')
            if type(unescaped) is str and unescaped != raw_slice:
                decoded_variants.append(unescaped)
        except ValueError:
            pass

    for variant in decoded_variants:
        _add_target(
            targets,
            seen,
            value=variant,
            category=hit.category,
            source=hit.location.source,
            record=record,
        )
        if hit.category in HIGH_RISK_CATEGORIES:
            _add_inline_credential_components(
                variant,
                targets=targets,
                seen=seen,
                category=hit.category,
                source=hit.location.source,
                record=record,
            )
        if hit.category is FindingCategory.PATH_PREFIX:
            for name, category in path_identities(variant):
                if category is FindingCategory.HOST or len(name) >= 3:
                    _add_target(
                        targets,
                        seen,
                        value=name,
                        category=category,
                        source=hit.location.source,
                        record=record,
                        strategy_override="substring" if category is FindingCategory.USER_IDENTITY else None,
                    )
        # Extract inner body lines from PEM blocks so partial key leaks are caught too.
        if hit.category in (FindingCategory.PRIVATE_KEY, FindingCategory.UNCLOSED_BLOCK):
            for pem_line in variant.splitlines():
                stripped = pem_line.strip()
                if len(stripped) >= 8 and not stripped.startswith("-----"):
                    _add_target(
                        targets,
                        seen,
                        value=stripped,
                        category=FindingCategory.PRIVATE_KEY,
                        source=hit.location.source,
                        record=record,
                        strategy_override="substring",
                    )
        # Extract embedded password from connection strings so partial credential leak is caught.
        if hit.category is FindingCategory.CONNECTION_STRING:
            for cm in _CONN_CREDS_RE.finditer(variant):
                pwd = cm.group(2)
                if len(pwd) >= 3:
                    _add_target(
                        targets,
                        seen,
                        value=pwd,
                        category=FindingCategory.CREDENTIAL,
                        source=hit.location.source,
                        record=record,
                        strategy_override="substring",
                    )


class _TargetAutomaton:
    """Exact text prefilter using short values and grouped four-character anchors."""

    __slots__ = (
        "_targets",
        "_anchor_groups",
        "_short_targets",
        "_short_first_characters",
        "_short_lengths",
        "_short_automaton",
        "_case_insensitive_indices",
    )

    def __init__(self, targets: Sequence[_SensitiveTarget]) -> None:
        self._targets = tuple(targets)
        anchor_groups: dict[str, dict[int, dict[str, list[int]]]] = {}
        short_targets: dict[str, list[int]] = {}
        case_insensitive_indices = []
        for idx, target in enumerate(self._targets):
            value = target.value
            if target.category in (FindingCategory.EMAIL, FindingCategory.HOST):
                case_insensitive_indices.append(idx)
            if len(value) < 4:
                short_targets.setdefault(value, []).append(idx)
                continue
            by_length = anchor_groups.setdefault(value[:4], {})
            by_value = by_length.setdefault(len(value), {})
            by_value.setdefault(value, []).append(idx)

        self._anchor_groups = anchor_groups
        self._short_targets = short_targets
        if len(short_targets) >= _SHORT_FIND_GROUP_MIN_TARGETS:
            self._short_first_characters = frozenset(value[0] for value in short_targets)
            self._short_lengths = tuple(sorted({len(value) for value in short_targets}))
        else:
            self._short_first_characters = None
            self._short_lengths = ()
        self._short_automaton: tuple[
            list[dict[str, int]], list[int], list[list[int]]
        ] | None = None
        self._case_insensitive_indices = tuple(case_insensitive_indices)

    def _short_automaton_hits(self, text: str) -> set[int]:
        if self._short_automaton is None:
            edges: list[dict[str, int]] = [{}]
            fail = [0]
            out: list[list[int]] = [[]]
            for value, indices in self._short_targets.items():
                state = 0
                for character in value:
                    next_state = edges[state].get(character)
                    if next_state is None:
                        next_state = len(edges)
                        edges[state][character] = next_state
                        edges.append({})
                        fail.append(0)
                        out.append([])
                    state = next_state
                out[state].extend(indices)

            queue = deque(edges[0].values())
            while queue:
                current = queue.popleft()
                for character, next_state in edges[current].items():
                    queue.append(next_state)
                    failure = fail[current]
                    while failure and character not in edges[failure]:
                        failure = fail[failure]
                    fail[next_state] = edges[failure].get(character, 0)
                    out[next_state].extend(out[fail[next_state]])
            self._short_automaton = edges, fail, out

        edges, fail, out = self._short_automaton
        hits: set[int] = set()
        state = 0
        for character in text:
            while state and character not in edges[state]:
                state = fail[state]
            state = edges[state].get(character, 0)
            if out[state]:
                hits.update(out[state])
        return hits

    def _raw_hits(self, text: str) -> set[int]:
        hits: set[int] = set()
        if self._short_first_characters is None:
            for value, indices in self._short_targets.items():
                if value in text:
                    hits.update(indices)
        else:
            present_first_characters = self._short_first_characters.intersection(text)
            if len(present_first_characters) > _SHORT_AUTOMATON_MIN_PRESENT_CHARACTERS:
                # Build a trie only when repeated finds would lose to one text scan.
                hits.update(self._short_automaton_hits(text))
            else:
                for first_character in present_first_characters:
                    position = text.find(first_character)
                    while position >= 0:
                        for length in self._short_lengths:
                            hits.update(self._short_targets.get(text[position : position + length], ()))
                        position = text.find(first_character, position + 1)

        if not self._anchor_groups:
            return hits

        # C-level anchor searches win for moderate prefix sets. For larger sets,
        # index text anchors once instead of rescanning the full text per prefix.
        use_text_anchor_index = len(self._anchor_groups) > _MAX_ANCHOR_FIND_GROUPS
        if use_text_anchor_index:
            if len(text) < 4:
                return hits
            present_anchors = {
                text[position : position + 4]
                for position in range(len(text) - 3)
            }
        else:
            present_anchors = self._anchor_groups
        for anchor, by_length in self._anchor_groups.items():
            if anchor not in present_anchors:
                continue
            if use_text_anchor_index:
                for by_value in by_length.values():
                    for value, indices in by_value.items():
                        if value in text:
                            hits.update(indices)
            else:
                position = text.find(anchor)
                while position >= 0:
                    for length, values in by_length.items():
                        hits.update(values.get(text[position : position + length], ()))
                    position = text.find(anchor, position + 1)
        return hits

    def match_indices(self, text: str) -> list[int]:
        if not text or not self._targets:
            return []
        raw_hits = self._raw_hits(text)
        candidates = sorted(raw_hits.union(self._case_insensitive_indices))
        folded = None
        matched = []
        for index in candidates:
            target = self._targets[index]
            if target.category in (FindingCategory.EMAIL, FindingCategory.HOST):
                if folded is None:
                    folded = _ascii_lower_view(text)
                if _matches_in_text(target, text, folded=folded):
                    matched.append(index)
            elif index in raw_hits and (target.strategy == "substring" or _matches_in_text(target, text)):
                matched.append(index)
        return matched


def _matches_in_text(target: _SensitiveTarget, text: str, *, folded: str | None = None) -> bool:
    if not text:
        return False
    val = target.value
    if target.category in (FindingCategory.EMAIL, FindingCategory.HOST):
        val = _ascii_lower_view(val)
        text = _ascii_lower_view(text) if folded is None else folded
    if target.strategy == "substring":
        return val in text
    if target.strategy == "ipv4":
        pattern = re.compile(rf"(?<![0-9A-Za-z.]){re.escape(val)}(?![0-9A-Za-z.])")
        return pattern.search(text) is not None
    if target.strategy == "ipv6":
        pattern = re.compile(rf"(?<![0-9A-Fa-f:]){re.escape(val)}(?![0-9A-Fa-f:])")
        return pattern.search(text) is not None
    if target.strategy == "domain":
        pattern = re.compile(rf"(?<![A-Za-z0-9-]){re.escape(val)}(?![A-Za-z0-9-])")
        return pattern.search(text) is not None
    return False


def _text_residuals(
    targets: Sequence[_SensitiveTarget], masked: str, decoded: Sequence[str],
    scalars: set[str | int | float],
) -> Iterator[IssueRef]:
    matcher = _TargetAutomaton(targets)
    found: set[int] = set()
    for code, text in (("original_value_residual", masked), ("decoded_candidate_residual", "\n".join(decoded))):
        for index in matcher.match_indices(text):
            if index not in found:
                found.add(index)
                target = targets[index]
                yield IssueRef(
                    code, "privacy", "fail", source=target.source, record=target.record,
                    category=target.category, rule_id=f"residual.{target.strategy}",
                )

    # Exponent notation can represent the same number with different text.
    if not scalars:
        return
    for index, target in enumerate(targets):
        if index not in found and target.number is not None and target.number in scalars:
            yield IssueRef(
                "decoded_candidate_residual", "privacy", "fail", source=target.source, record=target.record,
                category=target.category, rule_id=f"residual.{target.strategy}",
            )


def _short_residuals(
    targets: Mapping[str, _SensitiveTarget], candidate: ParsedExternalCandidate,
    views: Sequence[str], authorized: Collection[str], scalars: set[str | int | float],
) -> Iterator[IssueRef]:
    for value, target in targets.items():
        confirmed = ambiguous = False
        if value in authorized and candidate.question and re.search(
            rf"(?<![A-Za-z0-9_]){re.escape(value)}(?![A-Za-z0-9_])", candidate.question,
        ):
            confirmed = True
        elif not value.isdigit():
            for view in views:
                disposition = _short_match_disposition(target, view)
                if disposition == "fail":
                    confirmed = True
                    break
                ambiguous |= disposition == "review"
        if confirmed:
            yield IssueRef(
                "short_identifier_residual", "privacy", "fail", source=target.source,
                record=target.record, category=target.category, rule_id="residual.short_context",
            )
        elif value in scalars or target.number in scalars:
            yield IssueRef(
                "structured_short_residual", "privacy", "fail", source=target.source,
                record=target.record, category=target.category, rule_id="residual.short_structured",
            )
        elif ambiguous:
            yield IssueRef(
                "ambiguous_short_identifier_residual", "privacy", "review", source=target.source,
                record=target.record, category=target.category, rule_id="residual.short_ambiguous",
            )


def _output_secret_issues(
    records: Sequence[ParsedCandidateRecord], raw_text: str, decoded: Sequence[str],
) -> Iterator[IssueRef]:
    for record in records:
        value = record.fields.get("authorization")
        if type(value) is str and value.strip().lower() not in {"[removed]", "[redacted]", ""}:
            yield IssueRef(
                "output_high_risk_detected", "privacy", "fail", source=record.source, record=record.record,
                line=record.line_number, category=FindingCategory.AUTH_HEADER, rule_id="output.auth_field",
            )
    seen = set()
    for text in (raw_text, *decoded):
        for hit in detect_high_risk_in_text(text, source=1, record=1):
            location = hit.location
            review = hit.suggested_action is PolicyAction.REVIEW or hit.category is FindingCategory.UNCLOSED_BLOCK
            if not review:
                key = (location.source, location.record, hit.rule_id, hit.category)
                if key in seen:
                    continue
                seen.add(key)
            yield IssueRef(
                "output_unclosed_high_risk_block" if review else "output_high_risk_detected",
                "privacy", "review" if review else "fail", source=location.source, record=location.record,
                line=location.line, category=hit.category, rule_id=hit.rule_id,
            )


def _name_residuals(
    targets: Sequence[_SensitiveTarget], names: Collection[str], allowed_modules: Collection[str],
) -> Iterator[IssueRef]:
    """Check variable identifiers independently of approved module token masks."""
    values = set(names)
    visible = [t for t in targets if not (t.module_evidence and t.value in allowed_modules)]
    yield from _text_residuals(
        [t for t in visible if t.strategy != "short_structured"], "\n".join(names), (), values,
    )
    for target in visible:
        if target.strategy == "short_structured" and target.value in values:
            yield IssueRef("structured_short_residual", "privacy", "fail",
                           source=target.source, record=target.record, category=target.category)


def verify_brief_values(
    sources: Sequence[Source],
    raw_text: str,
    names: Sequence[str],
    *,
    allowed_modules: Collection[str] = (),
    diagnostic_numbers: Collection[int] = (),
    request_bindings: Sequence[tuple[int, int, str | int]] = (),
) -> tuple[IssueRef, ...]:
    """Inspect variable cells after strict validation of the entire brief grammar.

    The only variable strings are plain ASCII event or module identifiers. All
    other bytes have already been matched to fixed copy, bounded diagnostic
    integers or exact source coordinates. Do not apply this to free-form text.
    An approved module is exempt only as a module, never as a credential.
    """
    targets, unclosed = _extract_targets_from_sources(
        sources, request_bindings=request_bindings, allowed_modules=allowed_modules,
    )
    # A status or code line may legitimately equal a short request ID. A
    # protected credential with the same value is never authorized by that.
    numbers = set(diagnostic_numbers)
    if numbers:
        for target in targets:
            if target.category in HIGH_RISK_CATEGORIES and target.number in numbers:
                return (IssueRef("brief_credential_collision", "privacy", "fail",
                                 source=target.source, record=target.record, category=target.category),)
    issues = list(_name_residuals(targets, names, allowed_modules))
    issues.extend(_output_secret_issues((), raw_text, names))
    if unclosed:
        issues.append(IssueRef("source_unclosed_high_risk_block", "privacy", "review"))
    return tuple(issues)


def verify_privacy_residuals(
    sources: Sequence[Source],
    parsed_candidate: ParsedExternalCandidate,
    *,
    manual_annotations: Sequence[ManualAnnotation] = (),
    request_fields: Collection[str] = DEFAULT_REQUEST_FIELDS,
    allowed_basenames: Collection[str] = (),
    extra_targets: Sequence[tuple[str, FindingCategory]] = (),
    question: str = "",
    allowed_missing_modules: Collection[str] = (),
    request_adapted: Mapping[int, AdapterResult] | None = None,
) -> PrivacyVerificationResult:
    """Verify final candidate bytes & decoded fields contain zero original-value residuals."""
    if parsed_candidate.raw_text is None:
        issue = IssueRef(code="candidate_unreadable", section="privacy", severity="error")
        return PrivacyVerificationResult(
            section=SectionResult(
                name="privacy",
                status=SectionStatus.ERROR,
                reason_codes=("candidate_unreadable",),
                checked_count=0,
                issue_count=1,
            ),
            issues=(issue,),
            checked_targets=0,
            residual_hits=0,
            new_high_risk_hits=0,
        )

    insufficient_evidence = (
        not sources
        or all(not src.raw_text.strip() for src in sources)
        or not parsed_candidate.raw_text.strip()
    )
    if insufficient_evidence:
        targets: list[_SensitiveTarget] = []
        has_unclosed_source = False
    else:
        targets, has_unclosed_source = _extract_targets_from_sources(
            sources,
            manual_annotations=manual_annotations,
            request_fields=request_fields,
            allowed_basenames=allowed_basenames,
            request_adapted=request_adapted,
            allowed_modules=allowed_missing_modules,
        )
    seen = (
        {(t.value, t.strategy, t.category, t.module_evidence) for t in targets}
        if extra_targets or question else set()
    )
    if question:
        # A local title can introduce identities absent from every log. Apply
        # the same component checks and basename policy as for source text.
        secrets = detect_high_risk_in_text(question)
        entities = detect_entities_in_text(question, allowed_basenames=allowed_basenames)
        for hit in secrets + entities:
            _collect_finding_targets(hit, question, targets, seen)
    for raw_val, cat in extra_targets:
        _add_target(targets, seen, value=raw_val, category=cat, source=1, record=1)

    authorized_modules = frozenset(allowed_missing_modules)
    short = {t.value: t for t in targets if t.strategy == "short_structured"}
    text_targets = [t for t in targets if t.strategy != "short_structured"]
    scalars: set[str | int | float] = set()
    need_scalars = bool(short) or any(t.number is not None for t in text_targets)
    masked, decoded, short_views, decoded_secrets = _candidate_scan_views(
        parsed_candidate, parsed_candidate.raw_text, authorized_modules,
        include_short_views=any(not value.isdigit() for value in short),
        scalars=scalars if need_scalars else None,
    )
    issues = list(_text_residuals(text_targets, masked, decoded, scalars))
    if authorized_modules:
        published = {name for record in parsed_candidate.records
                     if type(name := record.fields.get("missing_module")) is str and name in authorized_modules}
        if published:
            issues.extend(_name_residuals(targets, published, authorized_modules))
    if short:
        issues.extend(_short_residuals(short, parsed_candidate, short_views, authorized_modules, scalars))
    residual_hits = sum(issue.severity == "fail" for issue in issues)
    output = list(_output_secret_issues(parsed_candidate.records, parsed_candidate.raw_text, decoded_secrets))
    new_high_risk_hits = sum(issue.severity == "fail" for issue in output)
    issues.extend(output)

    if has_unclosed_source and residual_hits == 0 and new_high_risk_hits == 0:
        issues.append(
            IssueRef(
                code="source_unclosed_high_risk_block",
                section="privacy",
                severity="review",
                category=FindingCategory.UNCLOSED_BLOCK,
            )
        )

    # A confirmed residual takes priority over missing evidence in the envelope.
    if residual_hits > 0 or new_high_risk_hits > 0:
        status = SectionStatus.FAIL
    elif parsed_candidate.status is SectionStatus.ERROR:
        status = SectionStatus.ERROR
        issues.append(
            IssueRef(code="candidate_unreadable", section="privacy", severity="error")
        )
    elif insufficient_evidence:
        status = SectionStatus.REVIEW
        issues.append(
            IssueRef(code="insufficient_privacy_evidence", section="privacy", severity="review")
        )
    elif issues:
        status = SectionStatus.REVIEW
    else:
        status = SectionStatus.PASS

    reason_codes = tuple(dict.fromkeys(i.code for i in issues)) if issues else ("zero_residuals",)
    section = SectionResult(
        name="privacy",
        status=status,
        reason_codes=reason_codes,
        checked_count=len(targets) + len(parsed_candidate.records),
        issue_count=len(issues),
    )
    return PrivacyVerificationResult(
        section=section,
        issues=tuple(issues),
        checked_targets=len(targets),
        residual_hits=residual_hits,
        new_high_risk_hits=new_high_risk_hits,
    )
