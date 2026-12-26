"""Deterministic detector for OS paths, hosts, emails, IPs, and explicit request fields (V2-02-06).

Design invariants:
- Separates local path prefixes (``PATH_PREFIX``, action ``REMOVE``) from
  filenames (``FILENAME``, ``KEEP`` only when allowlisted, otherwise ``ALIAS``)
  while assigning distinct opaque per-call ``scope`` ids (``file_1``, ``file_2``)
  to distinct full paths that share the same basename.
- Parses IPv4 and IPv6 strictly on complete address boundaries using
  ``ipaddress`` validation so trailing octets like ``.12`` and ``.123`` are
  never confused and invalid quads are never matched.
- Short integers (status codes, line numbers, ports) are NEVER guessed as
  request identifiers in free text; request IDs are only recognized from
  explicitly configured structured request fields (default ``request_id``/``req``)
  and empty/nil placeholders are skipped.
- Emits both email and overlapping host spans deterministically so downstream
  conflict resolution (V2-03-01) can merge/decide cleanly.
- Never stores matched raw strings inside ``Finding`` (``matched_text=None``).
"""

from __future__ import annotations

import ipaddress
import json
import re
from collections.abc import Iterator
from typing import Any, Collection, Mapping
import uuid

from .contracts import (
    ConfidenceStatus,
    Finding,
    FindingCategory,
    Location,
    PolicyAction,
    Source,
    TextSpan,
)

DEFAULT_REQUEST_FIELDS: frozenset[str] = frozenset({"request_id", "req"})
DEFAULT_HOST_FIELDS: frozenset[str] = frozenset({"host", "hostname", "fqdn", "server", "computer"})
DEFAULT_USER_FIELDS: frozenset[str] = frozenset({"user", "username", "owner", "account"})
DEFAULT_EMAIL_FIELDS: frozenset[str] = frozenset({"email", "user_email", "mail"})
DEFAULT_IP_FIELDS: frozenset[str] = frozenset({"ip", "client_ip", "source_ip", "dest_ip", "src_ip", "dst_ip"})

_NON_HOST_EXTENSIONS: frozenset[str] = frozenset(
    {
        "py", "pyc", "pyi", "json", "jsonl", "txt", "md", "log", "yaml", "yml",
        "toml", "ini", "cfg", "csv", "tsv", "xml", "html", "htm", "js", "ts",
        "jsx", "tsx", "css", "sql", "sh", "ps1", "bat", "cmd", "exe", "dll",
        "so", "dylib", "whl", "zip", "tar", "gz", "png", "jpg", "jpeg", "svg",
        "pdf", "c", "h", "cpp", "hpp", "rs", "go", "java", "rb", "php",
    }
)

_EMPTY_PLACEHOLDERS: frozenset[str] = frozenset(
    {"", "-", "n/a", "null", "none", "[removed]", "[redacted]"}
)
# Windows path (quoted with spaces or unquoted; supports single or JSON-escaped double backslashes & Unicode).
_WIN_PATH_QUOTED_RE = re.compile(
    r'(?P<q>["\'])(?P<path>[A-Za-z]:(?:\\\\|\\)[^"\'\r\n<>|*?:]+)(?P=q)'
)
_WIN_PATH_BARE_RE = re.compile(
    r"(?<![A-Za-z0-9_])(?P<path>[A-Za-z]:(?:\\\\|\\)[^\s\"'<>|*?:,;)}\]]+)"
)

# Require a server and share, with consistent literal or JSON-escaped
# separators. A doubled backslash on its own is often just an escape.
_UNC_HOST = r"[\w-]+(?:\.[\w-]+)*"
_UNC_ROOT = (
    rf"(?:\\{{2}}(?:\?\\(?i:UNC)\\)?{_UNC_HOST}\\|"
    rf"\\{{4}}(?:\?\\{{2}}(?i:UNC)\\{{2}})?{_UNC_HOST}\\{{2}})"
    r"""(?=[^\\/\s"'<>|*?:,;)}\]])"""
)
_UNC_PATH_QUOTED_RE = re.compile(
    rf'''(?P<q>["'])(?P<path>{_UNC_ROOT}[^"'\r\n<>|*?:]+)(?P=q)'''
)
_UNC_PATH_BARE_RE = re.compile(
    rf'''(?<![\w\\])(?P<path>{_UNC_ROOT}[^\s"'<>|*?:,;)}}\]]+)'''
)
_USER_SEGMENT_RE = re.compile(
    r"(?:/(?:home|Users)/|[A-Za-z]:(?:\\\\|\\)Users(?:\\\\|\\))([^/\\\s\"'<>|]+)"
)

# POSIX path (quoted with spaces or bare starting at known root segments).
_POSIX_ROOTS = (
    "home|Users|root|var|opt|srv|etc|tmp|mnt|media|workspace|workspaces|app|apps|src|data|private"
)
_POSIX_PATH_QUOTED_RE = re.compile(
    rf'(?P<q>["\'])(?P<path>/(?:{_POSIX_ROOTS})/[^"\'\r\n<>|]+)(?P=q)'
)
_POSIX_PATH_BARE_RE = re.compile(
    rf"(?<![A-Za-z0-9_:/])(?P<path>/(?:{_POSIX_ROOTS})/[^\s\"'<>|:,;)\]]+)"
)


def _compile_path_scanner() -> re.Pattern[str]:
    patterns = (
        _WIN_PATH_QUOTED_RE,
        _POSIX_PATH_QUOTED_RE,
        _UNC_PATH_QUOTED_RE,
        _WIN_PATH_BARE_RE,
        _POSIX_PATH_BARE_RE,
        _UNC_PATH_BARE_RE,
    )
    branches = []
    for index, pattern in enumerate(patterns):
        branch = pattern.pattern.replace("(?P<q>", f"(?P<quote_{index}>")
        branch = branch.replace("(?P<path>", f"(?P<path_{index}>")
        branch = branch.replace("(?P=q)", f"(?P=quote_{index})")
        branches.append(f"(?:{branch})")
    return re.compile("|".join(branches))


_PATH_SCAN_RE = _compile_path_scanner()

# Email address (complete boundary).
_EMAIL_RE = re.compile(
    r"(?<![A-Za-z0-9._%+-])"
    r"[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+"
    r"(?![A-Za-z0-9.-])"
)

# Hostname / FQDN (at least two labels, final label alphabetic >= 2 chars).
_HOST_RE = re.compile(
    r"(?<![A-Za-z0-9_-])"
    r"(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+"
    r"[A-Za-z]{2,24}"
    r"(?![A-Za-z0-9_.-])"
)

# IPv4 candidate with strict boundary (cannot match prefix of longer octet like .12 inside .123).
_IPV4_RE = re.compile(
    r"(?<![0-9A-Za-z.])"
    r"(?:\d{1,3}\.){3}\d{1,3}"
    r"(?![0-9A-Za-z.])"
)

# IPv6 candidate (at least two colons, hex/colon/dot for IPv4-mapped IPv6).
_IPV6_RE = re.compile(
    r"(?<![0-9A-Fa-f:])"
    r"(?:[0-9A-Fa-f]{0,4}:){2,7}[0-9A-Fa-f.]{0,15}"
    r"(?![0-9A-Fa-f:])"
)


def _line_number_at(text: str, offset: int) -> int:
    return text.count("\n", 0, offset) + 1


def is_placeholder_value(value: Any, ignore_values: Collection[Any] = ()) -> bool:
    if value is None or type(value) is bool:
        return True
    if ignore_values and any(type(value) is type(ign) and value == ign for ign in ignore_values):
        return True
    if type(value) is str:
        stripped = value.strip().lower()
        if not stripped or stripped in _EMPTY_PLACEHOLDERS:
            return True
        # uuid.UUID handles braces and URN wrappers, none of which contain a zero.
        if len(stripped) >= 32 and stripped.count("0") == 32:
            try:
                if uuid.UUID(stripped).int == 0:
                    return True
            except ValueError:
                pass
    return False


def is_request_identifier(value: Any) -> bool:
    """Only exact integers and non-placeholder strings can link two records.

    Never normalize real identifiers. Whitespace and case matter for equality,
    and the integer 0 must stay distinct from the string "0" and from False.
    """
    return type(value) is int or (type(value) is str and not is_placeholder_value(value))


def canonical_file_path(path_text: str) -> str:
    """Keep the UNC root distinct from a single-root POSIX path."""
    if path_text.startswith("\\\\"):
        tail = path_text.lstrip("\\").replace("\\\\", "/").replace("\\", "/")
        if tail[:6].lower() == "?/unc/":
            tail = tail[6:]
        return "//" + tail
    return path_text.replace("\\\\", "/").replace("\\", "/")


def path_identities(path: str) -> Iterator[tuple[str, FindingCategory]]:
    """Extract identities still meaningful when copied without their path."""
    if path.startswith("\\\\"):
        host, _, rest = canonical_file_path(path)[2:].partition("/")
        if re.fullmatch(_UNC_HOST, host):
            yield host, FindingCategory.HOST
        # The Users directory can be the share itself, or below the share.
        folders = rest.split("/")[:-1]
        for index, name in enumerate(folders[:-1]):
            if name.lower() in {"users", "home"} and folders[index + 1]:
                yield folders[index + 1], FindingCategory.USER_IDENTITY
        return
    for match in _USER_SEGMENT_RE.finditer(path):
        yield match[1], FindingCategory.USER_IDENTITY


def split_path_components(path_text: str) -> tuple[int, str, str]:
    """Return (split_offset_within_path_text, canonical_key, basename).

    Handles forward slash, single backslash, and JSON-escaped double backslash.
    """
    last_fwd = path_text.rfind("/")
    last_bwd = path_text.rfind("\\")
    sep_idx = max(last_fwd, last_bwd)
    if sep_idx == -1:
        return 0, path_text, path_text
    split_at = sep_idx + 1
    basename = path_text[split_at:]
    canonical = canonical_file_path(path_text)
    if path_text.startswith("\\\\") and canonical.count("/") == 3:
        # The share itself is never a filename, even if allowlisted.
        return len(path_text), canonical, ""
    return split_at, canonical, basename


class _FileIdentityRegistry:
    """Assigns opaque per-call file ids distinguishing distinct paths with the same basename."""

    def __init__(self) -> None:
        self._map: dict[str, str] = {}

    def scope_for(self, canonical_path: str) -> str:
        existing = self._map.get(canonical_path)
        if existing is not None:
            return existing
        token = f"file_{len(self._map) + 1}"
        self._map[canonical_path] = token
        return token


_EntityHit = tuple[int, int, FindingCategory, str, PolicyAction, str | None]


def _path_hits(
    text: str,
    allowed_basenames: Collection[str],
    file_registry: _FileIdentityRegistry | None,
    *,
    offset: int = 0,
) -> tuple[list[_EntityHit], list[tuple[int, int]]]:
    """Split each path once, keeping offsets in the original text for policy checks."""
    hits: list[_EntityHit] = []
    spans: list[tuple[int, int]] = []
    if not any(marker in text for marker in ("/", ":\\", "\\\\")):
        return hits, spans
    registry = file_registry if file_registry is not None else _FileIdentityRegistry()
    allowed = allowed_basenames if isinstance(allowed_basenames, (set, frozenset)) else set(allowed_basenames)
    # The combined expression tries quoted paths first. finditer already yields
    # ordered, disjoint matches, and trimming can only shorten them.
    for match in _PATH_SCAN_RE.finditer(text):
        group = match.lastgroup
        if group is None:
            continue
        path = match.group(group).rstrip(".,;)]}")
        start = offset + match.start(group)
        end = start + len(path)
        spans.append((start, end))
        prefix, canonical, basename = split_path_components(path)
        scope = registry.scope_for(canonical)
        split = start + prefix
        if prefix:
            hits.append((start, split, FindingCategory.PATH_PREFIX, "entity.path_prefix", PolicyAction.REMOVE, scope))
        if basename:
            action = PolicyAction.KEEP if basename in allowed else PolicyAction.ALIAS
            hits.append((split, end, FindingCategory.FILENAME, "entity.filename", action, scope))
    return hits, spans


def _entity_findings(
    hits: list[_EntityHit], text: str, source: int, record: int, base_line: int | None
) -> list[Finding]:
    findings: list[Finding] = []
    for idx, (start, end, category, rule, action, scope) in enumerate(hits, 1):
        line = base_line if base_line is not None else _line_number_at(text, start)
        findings.append(
            Finding(
                finding_id=f"EN-{source}-{record}-{idx:04d}",
                location=Location(source, record, line, TextSpan(start, end)),
                category=category,
                rule_id=rule,
                confidence=ConfidenceStatus.CONFIRMED,
                suggested_action=action,
                scope=scope,
            )
        )
    return findings


def _inside_any(start: int, end: int, spans: list[tuple[int, int]]) -> bool:
    return any(s <= start and end <= e for s, e in spans)


def _contains_char_outside_spans(
    text: str,
    char: str,
    spans: list[tuple[int, int]],
) -> bool:
    """Find a scan trigger outside already identified path spans."""
    position = text.find(char)
    span_index = 0
    while position >= 0:
        while span_index < len(spans) and spans[span_index][1] <= position:
            span_index += 1
        if span_index >= len(spans) or spans[span_index][0] > position:
            return True
        position = text.find(char, position + 1)
    return False


def _is_valid_ipv4(candidate: str) -> bool:
    try:
        ipaddress.IPv4Address(candidate)
        return True
    except ValueError:
        return False


def _is_valid_ipv6(candidate: str) -> bool:
    if ":" not in candidate or candidate.count(":") < 2:
        return False
    # Reject bare "::" or ":" edge tokens without actual address structure unless loopback "::1".
    if candidate == "::":
        return False
    try:
        ipaddress.IPv6Address(candidate)
        return True
    except ValueError:
        return False


def detect_entities_in_text(
    text: str,
    *,
    source: int = 1,
    record: int = 1,
    base_line: int | None = None,
    allowed_basenames: Collection[str] = (),
    file_registry: _FileIdentityRegistry | None = None,
) -> tuple[Finding, ...]:
    """Detect paths (prefix + filename), emails, hosts, and IPv4/IPv6 in text.

    Short standalone numbers (status codes, line numbers) are intentionally NOT
    matched as request identifiers.
    """
    if not text:
        return ()
    # Paths, e-mail addresses, hostnames, and IPs all require one of these
    # structural characters. Explicit request/user/host fields are handled by
    # detect_entities_in_record after this raw-text scan, so this guard cannot
    # suppress structured-field findings.
    if not any(char in text for char in ("/", "@", ".", ":", "\\\\")):
        return ()

    raw_hits, path_spans = _path_hits(text, allowed_basenames, file_registry)

    # Email addresses (may intentionally overlap HOST on the domain part).
    for match in (_EMAIL_RE.finditer(text) if "@" in text else ()):
        s, e = match.span()
        if _inside_any(s, e, path_spans):
            continue
        raw_hits.append((s, e, FindingCategory.EMAIL, "entity.email", PolicyAction.ALIAS, "email"))

    # Dots wholly inside paths cannot produce usable IP or host findings.
    has_scannable_dot = "." in text and (
        not path_spans or _contains_char_outside_spans(text, ".", path_spans)
    )

    # IPv4 addresses (strict complete boundary).
    ip_spans: list[tuple[int, int]] = []
    for match in (_IPV4_RE.finditer(text) if has_scannable_dot else ()):
        token = match.group(0)
        if not _is_valid_ipv4(token):
            continue
        s, e = match.span()
        if _inside_any(s, e, path_spans):
            continue
        ip_spans.append((s, e))
        raw_hits.append((s, e, FindingCategory.IP_ADDRESS, "entity.ipv4", PolicyAction.ALIAS, "ip"))

    # IPv6 addresses (strict complete boundary).
    for match in (_IPV6_RE.finditer(text) if ":" in text else ()):
        token = match.group(0)
        if not _is_valid_ipv6(token):
            continue
        s, e = match.span()
        if _inside_any(s, e, path_spans) or _inside_any(s, e, ip_spans):
            continue
        ip_spans.append((s, e))
        raw_hits.append((s, e, FindingCategory.IP_ADDRESS, "entity.ipv6", PolicyAction.ALIAS, "ip"))

    # Hostnames / FQDNs (excluding file extensions, path interiors, and IPv4s).
    for match in (_HOST_RE.finditer(text) if has_scannable_dot else ()):
        s, e = match.span()
        if _inside_any(s, e, path_spans) or _inside_any(s, e, ip_spans):
            continue
        token = match.group(0)
        suffix = token.rsplit(".", 1)[-1].lower()
        if suffix in _NON_HOST_EXTENSIONS:
            continue
        raw_hits.append((s, e, FindingCategory.HOST, "entity.host", PolicyAction.ALIAS, "host"))

    raw_hits.sort(key=lambda hit: (hit[0], hit[1], hit[3]))
    return tuple(_entity_findings(raw_hits, text, source, record, base_line))


def _is_simple_ascii_json_string(item: Any) -> bool:
    return (
        type(item) is str
        and item.isascii()
        and item.isprintable()
        and '"' not in item
        and "\\" not in item
    )


def _locate_json_field_value_span(raw_line: str, key: str, value: Any) -> tuple[int, int] | None:
    """Locate the Unicode code-point span of a JSON field's value inside raw_line."""
    key_patterns = (
        [f'"{key}"']
        if _is_simple_ascii_json_string(key)
        else [json.dumps(key, ensure_ascii=False), json.dumps(key, ensure_ascii=True)]
    )
    value_patterns = (
        [f'"{value}"']
        if _is_simple_ascii_json_string(value)
        else [json.dumps(value, ensure_ascii=False), json.dumps(value, ensure_ascii=True)]
    )
    for kp in key_patterns:
        key_pos = raw_line.find(kp)
        if key_pos == -1:
            continue
        colon_pos = raw_line.find(":", key_pos + len(kp))
        if colon_pos == -1:
            continue
        for vp in value_patterns:
            val_pos = raw_line.find(vp, colon_pos + 1)
            if val_pos == -1:
                continue
            start, end = val_pos, val_pos + len(vp)
            if type(value) is str and end - start >= 2 and raw_line[start] == '"' and raw_line[end - 1] == '"':
                start += 1
                end -= 1
            if end > start:
                return start, end
    return None


# Only these structured fields can omit the raw scan. Unknown keys may themselves
# contain entities, and complex values can hide text outside a scalar field.
_STRUCTURED_SECRET_FIELDS = frozenset({
    "authorization", "proxy_authorization", "x_api_key", "x_auth_token", "auth_header",
    "auth_token", "password", "passwd", "pwd", "passphrase", "cookie", "session_id",
    "session_token", "access_token", "refresh_token", "id_token", "csrf_token", "token",
    "jwt", "secret", "api_key", "apikey", "private_key", "signing_key", "client_secret",
})


def _requires_entity_scan(fields: Mapping[str, Any], request_fields: Collection[str]) -> bool:
    for key, value in fields.items():
        if type(key) is not str:
            return True
        if key not in request_fields and key not in {"status", "event", "line", "file"}:
            if key.lower().replace("-", "_") not in _STRUCTURED_SECRET_FIELDS:
                return True
        if type(value) is not str:
            if type(value) not in (int, float, bool, type(None)):
                return True
            continue
        if key.lower() == "file":
            continue
        if not value.isascii() or "/" in value or "\\" in value or "@" in value or "." in value or ":" in value:
            return True
    return False


def detect_entities_in_record(
    record_obj: Mapping[str, Any],
    raw_line: str,
    *,
    source: int = 1,
    record: int = 1,
    line: int | None = None,
    request_fields: Collection[str] = DEFAULT_REQUEST_FIELDS,
    request_scope: str = "request",
    allowed_basenames: Collection[str] = (),
    ignore_values: Collection[Any] = (),
    file_registry: _FileIdentityRegistry | None = None,
) -> tuple[Finding, ...]:
    """Detect paths, hosts, emails, IPs, and explicitly configured request fields in a JSONL record.

    Short numeric values (like status=504 or line=42) are ignored unless their
    key is explicitly configured in ``request_fields``.
    """
    req_set = request_fields if type(request_fields) in (set, frozenset) else set(request_fields)
    if not _requires_entity_scan(record_obj, req_set):
        text_findings = []
        file_value = record_obj.get("file")
        if type(file_value) is str and file_value:
            file_span = _locate_json_field_value_span(raw_line, "file", file_value)
            if file_span is not None:
                # Positions refer to the raw JSON, including escape sequences.
                start, end = file_span
                paths, _ = _path_hits(
                    raw_line[start - 1:end + 1], allowed_basenames, file_registry, offset=start - 1,
                )
                text_findings = _entity_findings(paths, raw_line, source, record, line or 1)
    else:
        text_findings = list(
            detect_entities_in_text(
                raw_line,
                source=source,
                record=record,
                base_line=line,
                allowed_basenames=allowed_basenames,
                file_registry=file_registry,
            )
        )
    existing_spans = {
        (f.location.span.start, f.location.span.end, f.category)
        for f in text_findings
        if f.location.span is not None
    }

    for key, value in record_obj.items():
        if type(key) is not str:
            continue
        if key in req_set and type(value) in (str, int):
            target_cat = FindingCategory.REQUEST_ID
            target_rule = "entity.request_id"
            target_scope = request_scope
        elif type(value) is str and key.lower() in DEFAULT_USER_FIELDS:
            target_cat = FindingCategory.USER_IDENTITY
            target_rule = "entity.user_field"
            target_scope = "user"
        elif type(value) is str and key.lower() in DEFAULT_HOST_FIELDS:
            target_cat = FindingCategory.HOST
            target_rule = "entity.host_field"
            target_scope = "host"
        else:
            continue

        if is_placeholder_value(value, ignore_values=ignore_values):
            continue

        span_pair = _locate_json_field_value_span(raw_line, key, value)
        if span_pair is None:
            continue
        s, e = span_pair
        if (s, e, target_cat) in existing_spans:
            continue
        existing_spans.add((s, e, target_cat))
        text_findings.append(
            Finding(
                finding_id=f"EN-{source}-{record}-{len(text_findings) + 1:04d}",
                location=Location(
                    source=source,
                    record=record,
                    line=line or 1,
                    span=TextSpan(start=s, end=e),
                ),
                category=target_cat,
                rule_id=target_rule,
                confidence=ConfidenceStatus.CONFIRMED,
                suggested_action=PolicyAction.ALIAS,
                scope=target_scope,
            )
        )

    text_findings.sort(
        key=lambda f: (
            f.location.span.start if f.location.span else 0,
            f.location.span.end if f.location.span else 0,
            f.rule_id,
        )
    )
    return tuple(text_findings)


def detect_entities_in_source(
    source_obj: Source,
    *,
    allowed_basenames: Collection[str] = (),
) -> tuple[Finding, ...]:
    """Run text-level path/email/host/IP entity detection across an in-memory Source."""
    return detect_entities_in_text(
        source_obj.raw_text,
        source=source_obj.source_id,
        record=1,
        allowed_basenames=allowed_basenames,
    )
