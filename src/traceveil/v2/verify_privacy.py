"""Independent final-candidate privacy residual verifier (V2-03-06).

Design invariants:
- Constructs the sensitive check set strictly from original ``Source`` inputs
  and explicit ``ManualAnnotation``s without ever reading generator mapping
  tables or intermediate renderer conclusions.
- Scans BOTH raw decoded candidate text (including extra prose, titles, and
  third-party plain text) AND JSON-decoded field values (catching Unicode/JSON
  escapes and values hidden inside newly added fields).
- Applies category-appropriate matching strategies:
  * High-risk secrets & credentials: substring + inner PEM body lines.
  * Usernames, emails, request IDs (len >= 3): catches bare and affixed forms
    (e.g. ``masked_demo_user``) without false positives.
  * IPv4/IPv6 addresses: strict complete address boundaries so ``10.88.0.12``
    never falsely matches ``10.88.0.123``.
  * Low-information short values (short numbers / 1-2 char tokens): compared
    strictly against non-diagnostic structured fields so normal ``line=42`` or
    ``status=504`` are never falsely blocked.
- Re-runs high-risk secret detection on the candidate output to catch newly
  introduced secrets.
- Confirmed residuals emit ``SectionStatus.FAIL`` (which dominates ordinary
  envelope ``REVIEW``); reports contain zero original values or matched strings.
"""

from __future__ import annotations

from collections import deque
from dataclasses import dataclass, field
from bisect import bisect_right
import json
import re
from typing import Any, Collection, Mapping, Sequence

from .candidate_parser import ParsedExternalCandidate
from .contracts import (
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
    DEFAULT_REQUEST_FIELDS,
    DEFAULT_USER_FIELDS,
    _is_placeholder_value,
    detect_entities_in_record,
    detect_entities_in_text,
)
from .detect_secrets import (
    ALL_HIGH_RISK_KEYS,
    _ASCII_SECRET_HINTS,
    _category_for_key,
    _normalize_key,
    _is_safe_placeholder,
    detect_high_risk_in_record,
    detect_high_risk_in_text,
    has_unclosed_high_risk_block,
)
from .policy import HIGH_RISK_CATEGORIES, ManualAnnotation

_DIAGNOSTIC_SAFE_FIELDS: frozenset[str] = frozenset(
    {"status", "line", "chain_index", "frame_index"}
)

_USER_SEGMENT_RE = re.compile(
    r"(?:/(?:home|Users)/|[A-Za-z]:(?:\\\\|\\)Users(?:\\\\|\\))([^/\\\s\"'<>|]+)"
)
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
    return value.translate(_ASCII_LOWER_TABLE)


@dataclass(frozen=True, slots=True)
class _SensitiveTarget:
    """In-memory check target (redacted from repr; never serialized to reports)."""

    value: str = field(repr=False)
    category: FindingCategory
    strategy: str  # "substring" | "domain" | "ipv4" | "ipv6" | "short_structured"
    source: int
    record: int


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


def _iter_json_object_nodes(
    node: _JsonScanNode,
    base_offset: int,
) -> list[tuple[_JsonScanNode, int]]:
    objects: list[tuple[_JsonScanNode, int]] = []
    if isinstance(node.value, dict):
        objects.append((node, base_offset))
    for _key, _key_span, child in node.members:
        objects.extend(_iter_json_object_nodes(child, base_offset))
    for child in node.items:
        objects.extend(_iter_json_object_nodes(child, base_offset))
    return objects


def _external_candidate_mask_spans(
    parsed_candidate: ParsedExternalCandidate,
    raw_text: str,
    authorized_modules: Collection[str],
) -> set[tuple[int, int]]:
    """Return exact spans for only recognized third-party mapping syntax.

    Values remain visible except a locally authorized missing-module value on a
    recognized exception record. Unknown keys and nested extra content are never
    masked, even when a sibling field was mapped successfully.
    """
    if not parsed_candidate.external_mapped:
        return set()
    candidates: list[tuple[_JsonScanNode, int, int | None]] = []
    lines = raw_text.split("\n")
    offset = 0
    for line_number, raw_line in enumerate(lines, start=1):
        line = raw_line[:-1] if raw_line.endswith("\r") else raw_line
        try:
            node, end = _scan_json_node(line)
            if _skip_json_space(line, end) == len(line):
                candidates.extend((item, offset, line_number) for item, _base in _iter_json_object_nodes(node, offset))
        except (ValueError, TypeError, RecursionError):
            pass
        offset += len(raw_line) + (1 if line_number < len(lines) else 0)

    # Bundle mappings may be one enclosing JSON document whose individual rows
    # are nested. Add a full-document walk and deduplicate spans from JSONL lines.
    root_span: tuple[int, int] | None = None
    try:
        root, end = _scan_json_node(raw_text)
        if _skip_json_space(raw_text, end) == len(raw_text):
            root_span = (root.start, root.end)
            candidates.extend((item, 0, None) for item, _base in _iter_json_object_nodes(root, 0))
    except (ValueError, TypeError, RecursionError):
        pass
    unique: dict[tuple[int, int], tuple[_JsonScanNode, int, int | None]] = {}
    for node, base, line_number in candidates:
        unique.setdefault((base + node.start, base + node.end), (node, base, line_number))

    spans: set[tuple[int, int]] = set()
    used_nodes: set[tuple[int, int]] = set()
    mapping_version = parsed_candidate.mapping_version
    # Mask only recognized top-level bundle envelope and group labels.
    if mapping_version == "external-bundle-v1":
        for (start, end), (node, base, _line_number) in unique.items():
            if not isinstance(node.value, dict):
                continue
            members = {key: (key_span, child) for key, key_span, child in node.members}
            if root_span == (start, end):
                marker = node.value.get("mapping_version", node.value.get("format"))
                if marker == "external-bundle-v1":
                    for key in ("mapping_version", "format", "sources", "records"):
                        member = members.get(key)
                        if member is not None:
                            key_span, child = member
                            if key in {"mapping_version", "format"}:
                                if child.value == "external-bundle-v1":
                                    spans.add((base + key_span[0], base + key_span[1]))
                                    if child.string_span is not None:
                                        spans.add((base + child.string_span[0], base + child.string_span[1]))
                            elif isinstance(child.value, list):
                                spans.add((base + key_span[0], base + key_span[1]))
            group_source = node.value.get("source")
            group_records = node.value.get("records")
            if (
                type(group_source) is int
                and any(rec.source == group_source for rec in parsed_candidate.records)
                and isinstance(group_records, list)
            ):
                for key in ("source", "records"):
                    member = members.get(key)
                    if member is not None:
                        spans.add((base + member[0][0], base + member[0][1]))

    # Match each parsed mapped record back to exactly one raw JSON object. For
    # JSONL, physical line matching is also required. Bundle rows are identified
    # by their original serialized object and consumed once, so duplicate rows
    # cannot cause broad text-based masking.
    for record in parsed_candidate.records:
        try:
            raw_object = json.loads(record.raw_line)
        except (ValueError, TypeError, RecursionError):
            continue
        if not isinstance(raw_object, dict):
            continue
        match_key: tuple[int, int] | None = None
        for key, (node, base, line_number) in unique.items():
            if key in used_nodes or node.value != raw_object:
                continue
            if mapping_version == "external-jsonl-v1" and line_number != record.line_number:
                continue
            match_key = key
            break
        if match_key is None:
            continue
        used_nodes.add(match_key)
        node, base, _line_number = unique[match_key]
        members = {key: (key_span, child) for key, key_span, child in node.members}

        # Position keys are trusted only when their strict integer coordinates
        # equal the parser's mapped record coordinates.
        for key, expected in (("source", record.source), ("record", record.record)):
            member = members.get(key)
            if member is not None and type(member[1].value) is int and member[1].value == expected:
                spans.add((base + member[0][0], base + member[0][1]))

        kind_value = record.kind
        selector_names = ("kind", "type", "record_type")
        recognized_tags = {
            "traceback_frame": {"traceback_frame", "frame"},
            "traceback_exception": {"traceback_exception", "exception"},
        }.get(kind_value, set())
        for key in selector_names:
            member = members.get(key)
            if member is not None and member[1].value in recognized_tags:
                spans.add((base + member[0][0], base + member[0][1]))
                if member[1].string_span is not None:
                    spans.add((base + member[1].string_span[0], base + member[1].string_span[1]))

        if kind_value == str(RecordKind.TRACEBACK_FRAME):
            allowed_keys = {"chain_index", "frame_index", "file", "file_id", "line", "function", "code"}
        elif kind_value == str(RecordKind.TRACEBACK_EXCEPTION):
            allowed_keys = {"chain_index", "relation", "exception_type", "message", "missing_module"}
        elif kind_value in {str(RecordKind.REQUEST_GATEWAY), str(RecordKind.REQUEST_APP), str(RecordKind.REQUEST_RECORD)}:
            allowed_keys = {
                "request_id", "req", "request", "status", "event", "line", "file", "file_id",
                "authorization", "host", "user", "email", "ip", "message",
            }
        else:
            allowed_keys = set()
        for key in allowed_keys:
            member = members.get(key)
            if member is not None:
                spans.add((base + member[0][0], base + member[0][1]))

        if kind_value == str(RecordKind.TRACEBACK_EXCEPTION):
            typ = raw_object.get("exception_type")
            module = raw_object.get("missing_module")
            module_member = members.get("missing_module")
            if (
                typ in {"ModuleNotFoundError", "builtins.ModuleNotFoundError"}
                and type(module) is str
                and module in authorized_modules
                and module_member is not None
                and module_member[1].string_span is not None
                and module_member[1].value == module
            ):
                spans.add((base + module_member[1].string_span[0], base + module_member[1].string_span[1]))
    return spans


def _skip_json_space(text: str, offset: int) -> int:
    while offset < len(text) and text[offset] in " \t\r\n":
        offset += 1
    return offset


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
            if offset < length and text[offset] in " \t\r\n":
                offset = _skip_json_space(text, offset)
            if offset >= length or text[offset] != '"':
                raise ValueError("invalid JSON object key")
            key_start = offset
            key, key_end = json.decoder.scanstring(text, offset + 1, True)
            offset = key_end
            if offset < length and text[offset] in " \t\r\n":
                offset = _skip_json_space(text, offset)
            if offset >= length or text[offset] != ":":
                raise ValueError("invalid JSON object member")
            child, offset = _scan_json_node(text, offset + 1)
            members.append((key, (key_start, key_end), child))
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


def _scan_flat_json_scalar(
    text: str,
    offset: int,
) -> tuple[Any, int, tuple[int, int] | None]:
    if offset < len(text) and text[offset] in " \t\r\n":
        offset = _skip_json_space(text, offset)
    if offset >= len(text) or text[offset] in "[{":
        raise ValueError("nested_json_value")
    if text[offset] == '"':
        value, end = json.decoder.scanstring(text, offset + 1, True)
        return value, end, (offset, end)
    if "0" <= text[offset] <= "9":
        start = offset
        offset += 1
        while offset < len(text) and "0" <= text[offset] <= "9":
            offset += 1
        if not (text[start] == "0" and offset - start > 1):
            if offset == len(text) or text[offset] in " \t\r\n,}]":
                return int(text[start:offset]), offset, None
        offset = start
    value, end = _JSON_RAW_DECODE(text, offset)
    if type(value) in (dict, list):
        raise ValueError("nested_json_value")
    return value, end, None


def _scan_flat_json_fields(
    text: str,
    offset: int,
    line_offset: int,
    allowed_fields: Collection[str],
    authorized_modules: Collection[str],
    traceback_record: bool,
) -> tuple[list[tuple[int, int]], int]:
    """Scan one flat fields object and return ordered protocol mask spans."""
    if offset < len(text) and text[offset] in " \t\r\n":
        offset = _skip_json_space(text, offset)
    if offset >= len(text) or text[offset] != "{":
        raise ValueError("expected_flat_object")
    offset += 1
    seen_keys: list[str] = []
    masks: list[tuple[int, int]] = []
    if offset < len(text) and text[offset] in " \t\r\n":
        offset = _skip_json_space(text, offset)
    if offset < len(text) and text[offset] == "}":
        return masks, offset + 1
    while offset < len(text):
        if text[offset] != '"':
            raise ValueError("invalid_flat_object_key")
        key_start = offset
        key, key_end = json.decoder.scanstring(text, offset + 1, True)
        if key in seen_keys:
            raise ValueError("duplicate_flat_object_key")
        seen_keys.append(key)
        offset = key_end
        if offset < len(text) and text[offset] in " \t\r\n":
            offset = _skip_json_space(text, offset)
        if offset >= len(text) or text[offset] != ":":
            raise ValueError("invalid_flat_object_member")
        if key in allowed_fields:
            masks.append((line_offset + key_start, line_offset + key_end))
        value, value_end, value_span = _scan_flat_json_scalar(text, offset + 1)
        if (
            traceback_record
            and key == "missing_module"
            and type(value) is str
            and value in authorized_modules
            and value_span is not None
        ):
            masks.append((line_offset + value_span[0], line_offset + value_span[1]))
        offset = value_end
        if offset < len(text) and text[offset] in " \t\r\n":
            offset = _skip_json_space(text, offset)
        if offset < len(text) and text[offset] == ",":
            offset += 1
            if offset < len(text) and text[offset] in " \t\r\n":
                offset = _skip_json_space(text, offset)
            continue
        if offset < len(text) and text[offset] == "}":
            return masks, offset + 1
        raise ValueError("invalid_flat_object_delimiter")
    raise ValueError("unterminated_flat_object")


def _fast_native_jsonl_record_masks(
    raw_line: str,
    line_offset: int,
    record: Any,
    authorized_modules: Collection[str],
) -> list[tuple[int, int]] | None:
    """Return exact masks for a compact flat native record, or request fallback parsing."""
    try:
        if raw_line and raw_line[0] in " \t\r\n":
            offset = _skip_json_space(raw_line, 0)
        else:
            offset = 0
        if offset >= len(raw_line) or raw_line[offset] != "{":
            return None
        offset += 1
        seen_source = False
        seen_record = False
        seen_kind = False
        seen_fields = False
        kind_value: Any = None
        masks: list[tuple[int, int]] = []
        if not isinstance(record.kind, str) or record.kind not in _RECORD_KIND_VALUES:
            return None
        allowed_fields = _ALLOWED_RECORD_FIELDS_BY_KIND[record.kind]
        if offset < len(raw_line) and raw_line[offset] in " \t\r\n":
            offset = _skip_json_space(raw_line, offset)
        if offset < len(raw_line) and raw_line[offset] == "}":
            return None
        while offset < len(raw_line):
            if raw_line[offset] != '"':
                return None
            key_start = offset
            key, key_end = json.decoder.scanstring(raw_line, offset + 1, True)
            if key not in _RECORD_PROTOCOL_KEYS:
                return None
            if (
                (key == "source" and seen_source)
                or (key == "record" and seen_record)
                or (key == "kind" and seen_kind)
                or (key == "fields" and seen_fields)
            ):
                return None
            offset = key_end
            if offset < len(raw_line) and raw_line[offset] in " \t\r\n":
                offset = _skip_json_space(raw_line, offset)
            if offset >= len(raw_line) or raw_line[offset] != ":":
                return None
            masks.append((line_offset + key_start, line_offset + key_end))
            if key == "fields":
                fields_masks, offset = _scan_flat_json_fields(
                    raw_line,
                    offset + 1,
                    line_offset,
                    allowed_fields,
                    authorized_modules,
                    record.kind == str(RecordKind.TRACEBACK_EXCEPTION),
                )
                masks.extend(fields_masks)
                seen_fields = True
            else:
                value, offset, value_span = _scan_flat_json_scalar(raw_line, offset + 1)
                if key == "kind":
                    seen_kind = True
                    kind_value = value
                    if value_span is not None and value in _RECORD_KIND_VALUES:
                        masks.append((line_offset + value_span[0], line_offset + value_span[1]))
                elif key == "source":
                    seen_source = True
                    if type(value) is not int or value != record.source:
                        return None
                else:
                    seen_record = True
                    if type(value) is not int or value != record.record:
                        return None
            if offset < len(raw_line) and raw_line[offset] in " \t\r\n":
                offset = _skip_json_space(raw_line, offset)
            if offset < len(raw_line) and raw_line[offset] == ",":
                offset += 1
                if offset < len(raw_line) and raw_line[offset] in " \t\r\n":
                    offset = _skip_json_space(raw_line, offset)
                continue
            if offset < len(raw_line) and raw_line[offset] == "}":
                offset += 1
                break
            return None
        if offset < len(raw_line) and raw_line[offset] in " \t\r\n":
            offset = _skip_json_space(raw_line, offset)
        if offset != len(raw_line):
            return None
    except (ValueError, TypeError, RecursionError):
        return None

    if not (seen_source and seen_record and seen_kind and seen_fields):
        return None
    if type(kind_value) is not str or kind_value != record.kind:
        return None
    masks.sort()
    return masks


def _fast_canonical_flat_record_masks(
    raw_line: str,
    line_offset: int,
    record: Any,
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
    kind_json = json.dumps(record.kind, ensure_ascii=False, separators=(",", ":"))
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
    for key in allowed_fields:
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
        header.get("format") in {SHARE_FORMAT, SHARE_FORMAT_V2}
        and type(header.get("version")) is int
        and header.get("version") == (1 if header.get("format") == SHARE_FORMAT else 2)
        and header.get("profile") in SUPPORTED_PROFILES
        and type(header.get("question")) is str
    )


def _collect_json_strings(
    node: _JsonScanNode,
    *,
    masked_spans: set[tuple[int, int]],
    decoded_for_short_checks: list[str] | None,
    role: str,
    include_short_views: bool = True,
    path: tuple[str, ...] = (),
) -> None:
    if node.string_span is not None:
        if node.string_span not in masked_spans and include_short_views and decoded_for_short_checks is not None:
            decoded_for_short_checks.append(str(node.value))

    if node.members:
        is_root = not path
        for key, key_span, child in node.members:
            if key_span not in masked_spans and include_short_views and decoded_for_short_checks is not None:
                decoded_for_short_checks.append(key)

            is_fixed_root_key = is_root and (
                (role == "header" and key in _HEADER_PROTOCOL_KEYS)
                or (role == "record" and key in _RECORD_PROTOCOL_KEYS)
            )
            if (
                not is_fixed_root_key
                and not isinstance(child.value, (dict, list))
                and child.string_span not in masked_spans
            ):
                # Pairing a dynamic key with its value supplies context for a short
                # request ID stored under an unfamiliar key, while diagnostic pairs
                # such as line=42 are filtered by _short_match_disposition.
                if include_short_views and decoded_for_short_checks is not None:
                    decoded_for_short_checks.append(f"{key}={child.value}")

            _collect_json_strings(
                child,
                masked_spans=masked_spans,
                decoded_for_short_checks=decoded_for_short_checks,
                role=role,
                include_short_views=include_short_views,
                path=path + (key,),
            )
    for item in node.items:
        _collect_json_strings(
            item,
            masked_spans=masked_spans,
            decoded_for_short_checks=decoded_for_short_checks,
            role=role,
            include_short_views=include_short_views,
            path=path,
        )


def _candidate_scan_views(
    parsed_candidate: ParsedExternalCandidate,
    raw_text: str,
    authorized_modules: Collection[str] = (),
    *,
    include_short_views: bool = True,
) -> tuple[str, list[str], list[str], list[str]]:
    """Mask only schema key/enum tokens in recognized envelopes and expose decoded data."""

    decoded_short: list[str] = []
    if parsed_candidate.external_mapped:
        if parsed_candidate.status is SectionStatus.ERROR:
            return _full_candidate_scan_views(raw_text, set(), include_short_views=include_short_views)
        return _full_candidate_scan_views(
            raw_text,
            _external_candidate_mask_spans(parsed_candidate, raw_text, authorized_modules),
            include_short_views=include_short_views,
        )

    if (
        parsed_candidate.status is SectionStatus.ERROR
        or parsed_candidate.envelope_format is None
        or not _valid_share_header(parsed_candidate.header)
    ):
        return _full_candidate_scan_views(raw_text, set(), include_short_views=include_short_views)

    if parsed_candidate.envelope_format is EnvelopeFormat.JSONL:
        header_line_number = 1
    else:
        header_line_number = _markdown_header_line_number(raw_text, parsed_candidate.header or {})
    if header_line_number is None:
        return _full_candidate_scan_views(raw_text, set(), include_short_views=include_short_views)

    global_masked_spans: list[tuple[int, int]] = []
    global_spans_disjoint_ordered = True
    records_by_line = {record.line_number: record for record in parsed_candidate.records}
    offset = 0
    raw_lines = raw_text.split("\n")
    for line_number, raw_line in enumerate(raw_lines, start=1):
        line_length = len(raw_line)
        if raw_line.endswith("\r"):
            raw_line = raw_line[:-1]
        line_offset = offset
        offset += line_length + (1 if line_number < len(raw_lines) else 0)
        if line_number == header_line_number:
            role = "header"
            record = None
        else:
            record = records_by_line.get(line_number)
            if record is None:
                continue
            role = "record"
        if (
            role == "record"
            and parsed_candidate.envelope_format is EnvelopeFormat.JSONL
            and not include_short_views
        ):
            fast_masks = _fast_canonical_flat_record_masks(
                raw_line,
                line_offset,
                record,
                authorized_modules,
            )
            if fast_masks is None:
                fast_masks = _fast_native_jsonl_record_masks(
                raw_line,
                line_offset,
                record,
                authorized_modules,
                )
            if fast_masks is not None:
                if global_masked_spans and fast_masks and fast_masks[0][0] < global_masked_spans[-1][1]:
                    global_spans_disjoint_ordered = False
                global_masked_spans.extend(fast_masks)
                continue
        try:
            node, end = _scan_json_node(raw_line)
            if _skip_json_space(raw_line, end) != len(raw_line) or not isinstance(node.value, dict):
                continue
        except (ValueError, TypeError, RecursionError):
            continue

        if role == "header":
            if node.value != dict(parsed_candidate.header or {}):
                continue
        else:
            kind = record.kind
            if not isinstance(kind, str) or kind not in _RECORD_KIND_VALUES:
                continue
            if (
                node.value.get("source") != record.source
                or node.value.get("record") != record.record
                or node.value.get("kind") != record.kind
                or not isinstance(node.value.get("fields"), dict)
            ):
                continue

        masked_spans: set[tuple[int, int]] = set()
        members = {key: (key_span, child) for key, key_span, child in node.members}
        if role == "header":
            for key in _HEADER_PROTOCOL_KEYS:
                if key in members:
                    masked_spans.add(members[key][0])
            for enum_key, allowed in (
                ("format", {SHARE_FORMAT, SHARE_FORMAT_V2}),
                ("profile", set(SUPPORTED_PROFILES)),
            ):
                entry = members.get(enum_key)
                if entry is not None:
                    child = entry[1]
                    if child.string_span is not None and child.value in allowed:
                        masked_spans.add(child.string_span)
        else:
            for key in _RECORD_PROTOCOL_KEYS:
                if key in members:
                    masked_spans.add(members[key][0])
            kind_entry = members.get("kind")
            if kind_entry is not None and kind_entry[1].string_span is not None:
                if kind_entry[1].value in _RECORD_KIND_VALUES:
                    masked_spans.add(kind_entry[1].string_span)
            fields_entry = members.get("fields")
            if fields_entry is not None:
                fields_node = fields_entry[1]
                if fields_node.members:
                    allowed_fields = _ALLOWED_RECORD_FIELDS_BY_KIND[kind]
                    for key, key_span, child in fields_node.members:
                        if key in allowed_fields:
                            masked_spans.add(key_span)
                    if role == "record" and record.kind == str(RecordKind.TRACEBACK_EXCEPTION):
                        for field_key, _field_key_span, field_value in fields_node.members:
                            if (
                                field_key == "missing_module"
                                and field_value.string_span is not None
                                and type(field_value.value) is str
                                and field_value.value in authorized_modules
                            ):
                                masked_spans.add(field_value.string_span)

        for start, end_span in sorted(masked_spans):
            global_start = line_offset + start
            global_end = line_offset + end_span
            if global_masked_spans and global_start < global_masked_spans[-1][1]:
                global_spans_disjoint_ordered = False
            global_masked_spans.append((global_start, global_end))

        if include_short_views:
            _collect_json_strings(
                node,
                masked_spans=masked_spans,
                decoded_for_short_checks=decoded_short,
                role=role,
                include_short_views=True,
            )

    extra_short_views = list(decoded_short)
    if parsed_candidate.extra_prose_lines:
        extra_short_views.extend(parsed_candidate.extra_prose_lines)
    return _full_candidate_scan_views(
        raw_text,
        set(global_masked_spans),
        extra_short_views=extra_short_views if include_short_views else (),
        include_short_views=include_short_views,
        presorted_spans=global_masked_spans if global_spans_disjoint_ordered else None,
    )


def _short_match_disposition(target: _SensitiveTarget, text: str) -> str | None:
    """Return fail for contextual IDs, review for ambiguous matches, or None."""

    if target.value.isdigit():
        return None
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
    if len(value) <= 2:
        return True
    if value.isdigit() and len(value) <= 4:
        return True
    return False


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


def _add_target(
    targets: list[_SensitiveTarget],
    seen: set[tuple[str, str]],
    *,
    value: str,
    category: FindingCategory,
    source: int,
    record: int,
    strategy_override: str | None = None,
) -> None:
    cleaned = value.strip()
    if not cleaned:
        return
    if cleaned.lower() in {"[removed]", "[redacted]", "null", "none"}:
        return
    if category in HIGH_RISK_CATEGORIES and not any(char.isalnum() for char in cleaned):
        return
    strategy = strategy_override or _strategy_for(category, cleaned)
    key = (cleaned, strategy)
    if key in seen:
        return
    seen.add(key)
    targets.append(
        _SensitiveTarget(
            value=cleaned,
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
    seen: set[tuple[str, str]],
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
        if not _SENSITIVE_COOKIE_KEY_RE.search(_normalize_key(match.group(1))):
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
    seen: set[tuple[str, str]],
) -> bool:
    """Collect a protected value and its bounded scalar members.

    Returns False when a container exceeds the traversal budget so callers can
    mark privacy evidence as incomplete instead of granting export.
    """
    cookie_container = _normalize_key(key) in {"cookie", "set_cookie"}
    stack: list[tuple[Any, int]] = [(value, 0)]
    visited = 0
    while stack:
        current, depth = stack.pop()
        visited += 1
        if visited > _MAX_CREDENTIAL_NODES or depth > _MAX_CREDENTIAL_DEPTH:
            return False
        if type(current) is str:
            if not _is_safe_placeholder(current):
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
        elif type(current) is int:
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
                normalized = _normalize_key(child_key) if type(child_key) is str else ""
                if cookie_container and not _SENSITIVE_COOKIE_KEY_RE.search(normalized):
                    continue
                stack.append((child, depth + 1))
    return True


def _extract_targets_from_sources(
    sources: Sequence[Source],
    *,
    manual_annotations: Sequence[ManualAnnotation] = (),
    request_fields: Collection[str] = DEFAULT_REQUEST_FIELDS,
    allowed_basenames: Collection[str] = (),
    request_adapted: Mapping[int, Any] | None = None,
) -> tuple[list[_SensitiveTarget], bool]:
    """Independently derive check targets from raw sources and manual annotations.

    Returns (targets, has_unclosed_source_block).
    """
    targets: list[_SensitiveTarget] = []
    seen: set[tuple[str, str]] = set()
    has_unclosed = False
    source_map = {src.source_id: src for src in sources}

    for src in sources:
        text = src.raw_text
        if not text:
            continue
        builtin_exc_types: set[str] = set()
        if src.declared_kind is InputKind.PYTHON_TRACEBACK:
            from .verify_traceback import _scan_original_traceback_independently
            scan = _scan_original_traceback_independently(src)
            for exc in scan.exceptions:
                if exc.exception_type.startswith("builtins."):
                    builtin_exc_types.add(exc.exception_type)
                if exc.exception_type not in {"ModuleNotFoundError", "builtins.ModuleNotFoundError"}:
                    continue
                raw_message = (exc.message or "").strip()
                if raw_message:
                    _add_target(
                        targets,
                        seen,
                        value=raw_message,
                        category=FindingCategory.UNKNOWN,
                        source=src.source_id,
                        record=1,
                        strategy_override="substring",
                    )
                match = re.fullmatch(r'''No module named (?:'([^']*)'|"([^"]*)")''', raw_message)
                name = match.group(1) if match and match.group(1) is not None else match.group(2) if match else None
                if name:
                    _add_target(targets, seen, value=name, category=FindingCategory.UNKNOWN, source=src.source_id, record=1, strategy_override=("short_structured" if len(name) <= 2 else "substring"))
        # Run record-level detection on JSONL sources so explicit request_id/req fields are caught.
        used_jsonl = False
        if src.declared_kind is InputKind.REQUEST_JSONL:
            parsed_lines: list[tuple[int, str, Mapping[str, Any]]] = []
            all_dict = True
            adapted = request_adapted.get(src.source_id) if request_adapted is not None else None
            if adapted is not None and adapted.records:
                parsed_lines = [
                    (rec.location.line or rec.location.record, rec.raw_text, rec.raw_fields)
                    for rec in adapted.records
                ]
                # Dotted request bindings are resolved by the adapter into a
                # private typed view.  Add those values as privacy targets while
                # retaining raw top-level scanning for all other fields.
                for rec in adapted.records:
                    resolved = getattr(rec, "resolved_fields", {})
                    value = resolved.get("request") if isinstance(resolved, Mapping) else None
                    if type(value) in (str, int) and not _is_placeholder_value(value):
                        _add_target(
                            targets,
                            seen,
                            value=str(value),
                            category=FindingCategory.REQUEST_ID,
                            source=src.source_id,
                            record=rec.location.record,
                            strategy_override=("short_structured" if type(value) is int else None),
                        )
            else:
                all_dict = True
                for line_no, line in enumerate(text.splitlines(), 1):
                    if not line.strip():
                        continue
                    try:
                        obj = json.loads(line)
                    except ValueError:
                        all_dict = False
                        break
                    if type(obj) is not dict:
                        all_dict = False
                        break
                    parsed_lines.append((line_no, line, obj))
                if not all_dict:
                    parsed_lines = []
            if all_dict and parsed_lines:
                used_jsonl = True
                # Detector spans are rebased to physical JSONL lines and logical
                # records, while structured fields are extracted directly from
                # the already parsed objects. PEM-containing sources retain the
                # per-line path below because an unclosed block is line-sensitive.
                has_pem = "-----BEGIN " in text
                structured_keys = set(request_fields) | {
                    "status", "event", "line", "file",
                    "authorization", "proxy_authorization", "x_api_key", "x_auth_token",
                    "auth_header", "auth_token", "password", "passwd", "pwd", "passphrase",
                    "cookie", "session_id", "session_token", "access_token", "refresh_token",
                    "id_token", "csrf_token", "token", "jwt", "secret", "api_key", "apikey",
                    "private_key", "signing_key", "client_secret",
                }
                structured_only_source = all(
                    type(key) is str
                    and key.lower().replace("-", "_") in structured_keys
                    and type(value) not in (dict, list, tuple)
                    for _line_no, _line, obj in parsed_lines
                    for key, value in obj.items()
                )
                structured_text_trigger = any(
                    type(value) is str
                    and key.lower().replace("-", "_") != "file"
                    and (
                        not value.isascii()
                        or any(marker in value.lower() for marker in _ASCII_SECRET_HINTS)
                        or any(char in value for char in ("/", "\\", "@", ".", ":"))
                    )
                    for _line_no, _line, obj in parsed_lines
                    for key, value in obj.items()
                    if type(key) is str and type(value) is str
                    and (
                        key.lower().replace("-", "_") not in ALL_HIGH_RISK_KEYS
                        or any(char in value for char in ("/", "\\", "@", ".", ":"))
                    )
                )
                if not has_pem and (not structured_only_source or structured_text_trigger):
                    raw_lines = text.splitlines(keepends=True)
                    line_starts = [0]
                    for raw_line in raw_lines:
                        line_starts.append(line_starts[-1] + len(raw_line))
                    record_by_line = {
                        line_no: rec_idx
                        for rec_idx, (line_no, _line, _obj) in enumerate(parsed_lines, 1)
                    }

                    # Bounded batches keep regex work proportional to a small
                    # source slice while preserving exact span rebasing.
                    chunk_size = 16
                    def _source_batches():
                        for chunk_start in range(0, len(raw_lines), chunk_size):
                            yield (
                                line_starts[chunk_start],
                                "".join(raw_lines[chunk_start : min(len(raw_lines), chunk_start + chunk_size)]),
                                chunk_start + 1,
                            )

                    # Run both detector families over the same bounded chunk.
                    # This preserves absolute span rebasing while avoiding a
                    # second join/materialization pass over every JSONL slice.
                    for chunk_offset, chunk_text, chunk_start_line in _source_batches():
                        sec_hits = detect_high_risk_in_text(
                            chunk_text,
                            source=src.source_id,
                            record=1,
                            base_line=chunk_start_line,
                        )
                        if has_unclosed_high_risk_block(sec_hits):
                            has_unclosed = True
                        for hit in sec_hits:
                            span = hit.location.span
                            absolute_span = (
                                (chunk_offset + span.start, chunk_offset + span.end)
                                if span is not None else None
                            )
                            physical_line = (
                                bisect_right(line_starts, absolute_span[0])
                                if absolute_span is not None else chunk_start_line
                            )
                            rec_idx = record_by_line.get(physical_line, 1)
                            if (
                                hit.category is FindingCategory.HOST
                                and absolute_span is not None
                                and text[absolute_span[0]:absolute_span[1]] in builtin_exc_types
                            ):
                                continue
                            _collect_finding_targets(
                                hit, text, targets, seen,
                                span_offset=chunk_offset,
                                record_override=rec_idx,
                            )
                        ent_hits = detect_entities_in_text(
                            chunk_text,
                            source=src.source_id,
                            record=1,
                            base_line=chunk_start_line,
                            allowed_basenames=allowed_basenames,
                        )
                        for hit in ent_hits:
                            span = hit.location.span
                            absolute_span = (
                                (chunk_offset + span.start, chunk_offset + span.end)
                                if span is not None else None
                            )
                            physical_line = (
                                bisect_right(line_starts, absolute_span[0])
                                if absolute_span is not None else chunk_start_line
                            )
                            rec_idx = record_by_line.get(physical_line, 1)
                            if (
                                hit.category is FindingCategory.HOST
                                and absolute_span is not None
                                and text[absolute_span[0]:absolute_span[1]] in builtin_exc_types
                            ):
                                continue
                            _collect_finding_targets(
                                hit, text, targets, seen,
                                span_offset=chunk_offset,
                                record_override=rec_idx,
                            )

                for rec_idx, (line_no, line, obj) in enumerate(parsed_lines, 1):
                    if has_pem:
                        sec_hits = detect_high_risk_in_record(
                            obj, line, source=src.source_id, record=rec_idx, line=line_no
                        )
                        if has_unclosed_high_risk_block(sec_hits):
                            has_unclosed = True
                        ent_hits = detect_entities_in_record(
                            obj,
                            line,
                            source=src.source_id,
                            record=rec_idx,
                            line=line_no,
                            request_fields=request_fields,
                            allowed_basenames=allowed_basenames,
                        )
                        for hit in sec_hits + ent_hits:
                            if (
                                hit.category is FindingCategory.HOST
                                and hit.location.span is not None
                                and line[hit.location.span.start:hit.location.span.end] in builtin_exc_types
                            ):
                                continue
                            _collect_finding_targets(hit, line, targets, seen)

                    # Pull structured values directly from the parsed object. This
                    # preserves request/user/host and restricted-secret semantics
                    # without recreating detector Finding/Location objects per key.
                    for key, val in obj.items():
                        if type(key) is not str:
                            continue
                        if key in request_fields and type(val) in (str, int):
                            if _is_placeholder_value(val):
                                continue
                            _add_target(
                                targets,
                                seen,
                                value=str(val),
                                category=FindingCategory.REQUEST_ID,
                                source=src.source_id,
                                record=rec_idx,
                                strategy_override=("short_structured" if type(val) is int else None),
                            )
                        elif key.lower() in DEFAULT_USER_FIELDS and type(val) is str:
                            if not _is_placeholder_value(val):
                                _add_target(
                                    targets,
                                    seen,
                                    value=val,
                                    category=FindingCategory.USER_IDENTITY,
                                    source=src.source_id,
                                    record=rec_idx,
                                )
                        elif key.lower() in DEFAULT_EMAIL_FIELDS and type(val) is str:
                            if not _is_placeholder_value(val):
                                _add_target(
                                    targets,
                                    seen,
                                    value=val,
                                    category=FindingCategory.EMAIL,
                                    source=src.source_id,
                                    record=rec_idx,
                                )
                        elif key.lower() in DEFAULT_HOST_FIELDS and type(val) is str:
                            if not _is_placeholder_value(val):
                                _add_target(
                                    targets,
                                    seen,
                                    value=val,
                                    category=FindingCategory.HOST,
                                    source=src.source_id,
                                    record=rec_idx,
                                )

                        norm_key = _normalize_key(key)
                        if norm_key in ALL_HIGH_RISK_KEYS and val is not None and type(val) is not bool:
                            if not _add_high_risk_value_targets(
                                val,
                                key=norm_key,
                                category=_category_for_key(norm_key),
                                source=src.source_id,
                                record=rec_idx,
                                targets=targets,
                                seen=seen,
                            ):
                                has_unclosed = True

                        if norm_key == "file" and type(val) is str and val.strip():
                            for user_match in _USER_SEGMENT_RE.finditer(val):
                                _add_target(
                                    targets,
                                    seen,
                                    value=user_match.group(1),
                                    category=FindingCategory.USER_IDENTITY,
                                    source=src.source_id,
                                    record=rec_idx,
                                )
                            separator = max(val.rfind("/"), val.rfind("\\"))
                            basename = val[separator + 1 :]
                            canonical = val.replace("\\\\", "/").replace("\\", "/")
                            if basename in allowed_basenames:
                                split_at = max(val.rfind("/"), val.rfind("\\")) + 1
                                prefix = val[:split_at]
                                if prefix:
                                    _add_target(
                                        targets,
                                        seen,
                                        value=prefix,
                                        category=FindingCategory.PATH_PREFIX,
                                        source=src.source_id,
                                        record=rec_idx,
                                    )
                            else:
                                _add_target(
                                    targets,
                                    seen,
                                    value=canonical,
                                    category=FindingCategory.FILENAME,
                                    source=src.source_id,
                                    record=rec_idx,
                                )
                                if basename and basename != canonical:
                                    _add_target(
                                        targets,
                                        seen,
                                        value=basename,
                                        category=FindingCategory.FILENAME,
                                        source=src.source_id,
                                        record=rec_idx,
                                    )

        if not used_jsonl:
            sec_hits = detect_high_risk_in_text(text, source=src.source_id, record=1)
            if has_unclosed_high_risk_block(sec_hits):
                has_unclosed = True
            ent_hits = detect_entities_in_text(
                text,
                source=src.source_id,
                record=1,
                allowed_basenames=allowed_basenames,
            )
            for hit in sec_hits + ent_hits:
                if hit.category is FindingCategory.HOST and hit.location.span is not None and text[hit.location.span.start:hit.location.span.end] in builtin_exc_types:
                    continue
                _collect_finding_targets(hit, text, targets, seen)

    # Add explicit manual annotations marked REMOVE or ALIAS.
    for ann in manual_annotations:
        if ann.action not in (PolicyAction.REMOVE, PolicyAction.ALIAS):
            continue
        src_obj = source_map.get(ann.location.source)
        if src_obj is None or ann.location.span is None:
            continue
        s, e = ann.location.span.start, ann.location.span.end
        if 0 <= s < e <= len(src_obj.raw_text):
            snippet = src_obj.raw_text[s:e]
            _add_target(
                targets,
                seen,
                value=snippet,
                category=ann.category,
                source=ann.location.source,
                record=ann.location.record,
            )

    return targets, has_unclosed


def _collect_finding_targets(
    hit: Any,
    backing_text: str,
    targets: list[_SensitiveTarget],
    seen: set[tuple[str, str]],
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
        # Extract username component from local OS path prefixes (e.g. /home/demo_user/ -> demo_user).
        if hit.category is FindingCategory.PATH_PREFIX:
            for m in _USER_SEGMENT_RE.finditer(variant):
                username = m.group(1)
                if len(username) >= 3:
                    _add_target(
                        targets,
                        seen,
                        value=username,
                        category=FindingCategory.USER_IDENTITY,
                        source=hit.location.source,
                        record=record,
                        strategy_override="substring",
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
    """Exact multi-pattern prefilter with a C-level common-prefix fast path."""

    __slots__ = ("_edges", "_fail", "_out", "_targets", "_anchor_groups")

    def __init__(self, targets: Sequence[_SensitiveTarget]) -> None:
        self._targets = tuple(targets)
        anchor_groups: dict[str, dict[int, dict[str, list[int]]]] = {}
        anchorable = True
        for idx, target in enumerate(self._targets):
            value = target.value
            if len(value) < 4:
                anchorable = False
                break
            by_length = anchor_groups.setdefault(value[:4], {})
            by_value = by_length.setdefault(len(value), {})
            by_value.setdefault(value, []).append(idx)

        # Common prefixes let str.find perform the full text scan in C. When
        # the prefix set is small, exact length-bucket lookups retain every
        # overlapping match while avoiding the per-character Python automaton.
        if anchorable and len(anchor_groups) <= 64:
            self._edges = None
            self._fail = None
            self._out = None
            self._anchor_groups = anchor_groups
            return

        self._anchor_groups = None
        edges: list[dict[str, int]] = [{}]
        fail: list[int] = [0]
        out: list[list[int]] = [[]]

        for idx, target in enumerate(self._targets):
            state = 0
            for ch in target.value:
                nxt = edges[state].get(ch)
                if nxt is None:
                    nxt = len(edges)
                    edges[state][ch] = nxt
                    edges.append({})
                    fail.append(0)
                    out.append([])
                state = nxt
            out[state].append(idx)

        queue: deque[int] = deque()
        for nxt in edges[0].values():
            queue.append(nxt)

        while queue:
            cur = queue.popleft()
            for ch, nxt in edges[cur].items():
                queue.append(nxt)
                fb = fail[cur]
                while fb and ch not in edges[fb]:
                    fb = fail[fb]
                fail[nxt] = edges[fb].get(ch, 0)
                if out[fail[nxt]]:
                    out[nxt].extend(out[fail[nxt]])

        self._edges = edges
        self._fail = fail
        self._out = out

    def match_indices(self, text: str) -> list[int]:
        if not text or not self._targets:
            return []
        anchor_groups = self._anchor_groups
        if anchor_groups is not None:
            raw_hits: set[int] = set()
            for anchor, by_length in anchor_groups.items():
                position = 0
                while True:
                    position = text.find(anchor, position)
                    if position < 0:
                        break
                    for length, by_value in by_length.items():
                        end = position + length
                        if end <= len(text):
                            raw_hits.update(by_value.get(text[position:end], ()))
                    # Advance one code point so overlapping anchor occurrences
                    # receive the same complete coverage as the automaton.
                    position += 1
            matched = {
                idx
                for idx in sorted(raw_hits)
                if self._targets[idx].strategy == "substring"
                or _matches_in_text(self._targets[idx], text)
            }
            for idx, target in enumerate(self._targets):
                if target.category in (FindingCategory.EMAIL, FindingCategory.HOST) and _matches_in_text(target, text):
                    matched.add(idx)
            return sorted(matched)

        edges = self._edges
        edges0 = edges[0]
        fail = self._fail
        out = self._out
        state = 0
        raw_hits: set[int] = set()
        for ch in text:
            if state == 0:
                state = edges0.get(ch, 0)
                if out[state]:
                    raw_hits.update(out[state])
                continue
            while state and ch not in edges[state]:
                state = fail[state]
            state = edges[state].get(ch, 0)
            if out[state]:
                raw_hits.update(out[state])
        if not raw_hits:
            raw_hits = set()
        # Verify exact boundary rules (ipv4/ipv6/domain) only on automaton hits.
        confirmed: set[int] = set()
        for idx in sorted(raw_hits):
            target = self._targets[idx]
            if target.strategy == "substring" or _matches_in_text(target, text):
                confirmed.add(idx)
        for idx, target in enumerate(self._targets):
            if target.category in (FindingCategory.EMAIL, FindingCategory.HOST) and _matches_in_text(target, text):
                confirmed.add(idx)
        return sorted(confirmed)


def _matches_in_text(target: _SensitiveTarget, text: str) -> bool:
    if not text:
        return False
    val = target.value
    if target.category in (FindingCategory.EMAIL, FindingCategory.HOST):
        val = _ascii_lower_view(val)
        text = _ascii_lower_view(text)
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


def _iter_non_diagnostic_field_values(fields: Mapping[str, Any]) -> list[tuple[str, Any]]:
    pairs: list[tuple[str, Any]] = []
    for k, v in fields.items():
        if k in _DIAGNOSTIC_SAFE_FIELDS:
            continue
        pairs.append((k, v))
    return pairs


def verify_privacy_residuals(
    sources: Sequence[Source],
    parsed_candidate: ParsedExternalCandidate,
    *,
    manual_annotations: Sequence[ManualAnnotation] = (),
    request_fields: Collection[str] = DEFAULT_REQUEST_FIELDS,
    allowed_basenames: Collection[str] = (),
    extra_targets: Sequence[tuple[str, FindingCategory]] = (),
    allowed_missing_modules: Collection[str] = (),
    request_adapted: Mapping[int, Any] | None = None,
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
        )
    seen = {(t.value, t.strategy) for t in targets}
    for raw_val, cat in extra_targets:
        _add_target(targets, seen, value=raw_val, category=cat, source=1, record=1)

    authorized_modules = frozenset(allowed_missing_modules)
    issues: list[IssueRef] = []
    residual_hits = 0
    new_high_risk_hits = 0
    raw_text = parsed_candidate.raw_text

    text_targets = [t for t in targets if t.strategy != "short_structured"]
    short_target_map: dict[str, list[_SensitiveTarget]] = {}
    short_targets: list[_SensitiveTarget] = []
    for t in targets:
        if t.strategy == "short_structured":
            short_targets.append(t)
            short_target_map.setdefault(t.value, []).append(t)

    masked_raw_text, decoded_residual_values, short_text_views, decoded_secret_values = (
        _candidate_scan_views(
            parsed_candidate,
            raw_text,
            authorized_modules,
            include_short_views=bool(short_targets),
        )
    )

    automaton = _TargetAutomaton(text_targets)

    # 1. Scan final bytes. Only schema-approved fixed key/enum tokens are masked
    # inside a validated TraceVeil envelope. Prose, unknown keys, and values stay visible.
    raw_matched_indices = set(automaton.match_indices(masked_raw_text))
    for idx in sorted(raw_matched_indices):
        target = text_targets[idx]
        residual_hits += 1
        issues.append(
            IssueRef(
                code="original_value_residual",
                section="privacy",
                severity="fail",
                source=target.source,
                record=target.record,
                category=target.category,
                rule_id=f"residual.{target.strategy}",
            )
        )

    # 2. Decode every JSON string token and scan it separately to catch escaped
    # values even when their raw representation differs from the original.
    if text_targets:
        decoded_joined = "\n".join(decoded_residual_values)
        for idx in automaton.match_indices(decoded_joined):
            if idx not in raw_matched_indices:
                target = text_targets[idx]
                residual_hits += 1
                issues.append(
                    IssueRef(
                        code="decoded_candidate_residual",
                        section="privacy",
                        severity="fail",
                        source=target.source,
                        record=target.record,
                        category=target.category,
                        rule_id=f"residual.{target.strategy}",
                    )
                )

    short_context_hits: set[int] = set()
    has_ambiguous_short = False
    for target in short_targets:
        target_disposition: str | None = None
        if (
            target.value in authorized_modules
            and parsed_candidate.question
            and re.search(
                rf"(?<![A-Za-z0-9_]){re.escape(target.value)}(?![A-Za-z0-9_])",
                parsed_candidate.question,
            )
        ):
            target_disposition = "fail"
        for view in short_text_views:
            if target_disposition == "fail":
                break
            disposition = _short_match_disposition(target, view)
            if disposition is None:
                continue
            if disposition == "fail":
                target_disposition = "fail"
                break
            target_disposition = "review"
        if target_disposition is None:
            continue
        confirmed = target_disposition == "fail"
        if confirmed:
            short_context_hits.add(id(target))
            residual_hits += 1
        else:
            has_ambiguous_short = True
        issues.append(
            IssueRef(
                code=("short_identifier_residual" if confirmed else "ambiguous_short_identifier_residual"),
                section="privacy",
                severity="fail" if confirmed else "review",
                source=target.source,
                record=target.record,
                category=target.category,
                rule_id="residual.short_context" if confirmed else "residual.short_ambiguous",
            )
        )

    for rec in parsed_candidate.records:
        if short_target_map:
            non_diag_pairs = _iter_non_diagnostic_field_values(rec.fields)
            hit_short: set[int] = set()
            for _fname, fval in non_diag_pairs:
                if rec.kind == str(RecordKind.TRACEBACK_EXCEPTION) and _fname == "missing_module" and type(fval) is str and fval in authorized_modules:
                    continue
                if fval is None or type(fval) is bool:
                    continue
                matched_list = short_target_map.get(str(fval))
                if matched_list:
                    for target in matched_list:
                        tid = id(target)
                        if tid in hit_short or tid in short_context_hits:
                            continue
                        hit_short.add(tid)
                        residual_hits += 1
                        issues.append(
                            IssueRef(
                                code="structured_short_residual",
                                section="privacy",
                                severity="fail",
                                source=rec.source,
                                record=rec.record,
                                line=rec.line_number,
                                category=target.category,
                                rule_id="residual.short_structured",
                            )
                        )
    # 3. Independently re-detect any high-risk secrets present in the final candidate output!
    output_secret_hits = list(detect_high_risk_in_text(raw_text, source=1, record=1))
    for decoded_text in decoded_secret_values:
        output_secret_hits.extend(detect_high_risk_in_text(decoded_text, source=1, record=1))
    for rec in parsed_candidate.records:
        # Direct authorization field value check in decoded record (catches non-[REMOVED] values).
        if "authorization" in rec.fields:
            auth_val = rec.fields["authorization"]
            if type(auth_val) is str and auth_val.strip().lower() not in {"[removed]", "[redacted]", ""}:
                new_high_risk_hits += 1
                issues.append(
                    IssueRef(
                        code="output_high_risk_detected",
                        section="privacy",
                        severity="fail",
                        source=rec.source,
                        record=rec.record,
                        line=rec.line_number,
                        category=FindingCategory.AUTH_HEADER,
                        rule_id="output.auth_field",
                    )
                )

    output_unclosed = False
    seen_out_hits: set[tuple[int, int, str, FindingCategory]] = set()
    for hit in output_secret_hits:
        if hit.suggested_action is PolicyAction.REVIEW or hit.category is FindingCategory.UNCLOSED_BLOCK:
            output_unclosed = True
            issues.append(
                IssueRef(
                    code="output_unclosed_high_risk_block",
                    section="privacy",
                    severity="review",
                    source=hit.location.source,
                    record=hit.location.record,
                    line=hit.location.line,
                    category=hit.category,
                    rule_id=hit.rule_id,
                )
            )
            continue
        sig = (hit.location.source, hit.location.record, hit.rule_id, hit.category)
        if sig in seen_out_hits:
            continue
        seen_out_hits.add(sig)
        new_high_risk_hits += 1
        issues.append(
            IssueRef(
                code="output_high_risk_detected",
                section="privacy",
                severity="fail",
                source=hit.location.source,
                record=hit.location.record,
                line=hit.location.line,
                category=hit.category,
                rule_id=hit.rule_id,
            )
        )

    if has_unclosed_source and residual_hits == 0 and new_high_risk_hits == 0:
        issues.append(
            IssueRef(
                code="source_unclosed_high_risk_block",
                section="privacy",
                severity="review",
                category=FindingCategory.UNCLOSED_BLOCK,
            )
        )

    # Determine final privacy verdict: confirmed residual/secret FAIL strictly beats REVIEW.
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
    elif output_unclosed or has_unclosed_source or has_ambiguous_short:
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
