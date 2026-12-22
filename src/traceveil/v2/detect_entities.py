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
        _WIN_PATH_BARE_RE,
        _POSIX_PATH_BARE_RE,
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


def _is_placeholder_value(value: Any, ignore_values: Collection[Any] = ()) -> bool:
    if value is None or type(value) is bool:
        return True
    if any(type(value) is type(ign) and value == ign for ign in ignore_values):
        return True
    if type(value) is str:
        stripped = value.strip().lower()
        if not stripped or stripped in _EMPTY_PLACEHOLDERS:
            return True
        # uuid.UUID only strips these wrappers, none of which contain a zero.
        # Every accepted nil UUID therefore contains exactly 32 zero digits.
        if len(stripped) >= 32 and stripped.count("0") == 32:
            try:
                if uuid.UUID(stripped).int == 0:
                    return True
            except ValueError:
                pass
    return False


def _split_path_prefix_and_basename(path_text: str) -> tuple[int, str, str]:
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
    canonical = path_text.replace("\\\\", "/").replace("\\", "/")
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


def _find_paths(
    text: str,
) -> list[tuple[int, int, str]]:
    """Find non-overlapping Windows and POSIX path spans in text."""
    candidates: list[tuple[int, int, str]] = []
    for match in _PATH_SCAN_RE.finditer(text):
        group_name = match.lastgroup
        if group_name is None:
            continue
        s, e = match.span(group_name)
        raw = match.group(group_name)
        # Trim accidental trailing punctuation on bare paths.
        while raw and raw[-1] in (".", ",", ";", ")", "]", "}"):
            raw = raw[:-1]
            e -= 1
        if e > s:
            candidates.append((s, e, raw))

    # Prefer longer enclosing matches (e.g. quoted path with spaces over bare prefix).
    candidates.sort(key=lambda item: (item[0], -(item[1] - item[0])))
    selected: list[tuple[int, int, str]] = []
    selected_end = -1
    for s, e, raw in candidates:
        # Candidates are ordered by start, then longest-first. Selected spans
        # are therefore disjoint and have monotonically increasing ends, so
        # overlap/containment is decided by the last selected end in O(1).
        if s < selected_end:
            continue
        selected.append((s, e, raw))
        selected_end = e
    return selected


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
    if not any(char in text for char in ("/", "@", ".", ":")):
        return ()

    registry = file_registry if file_registry is not None else _FileIdentityRegistry()
    allowed_set = (
        allowed_basenames
        if type(allowed_basenames) in (set, frozenset)
        else set(allowed_basenames)
    )

    raw_hits: list[
        tuple[int, int, FindingCategory, str, ConfidenceStatus, PolicyAction, str | None]
    ] = []
    path_spans: list[tuple[int, int]] = []

    # 1. OS paths -> PATH_PREFIX (REMOVE) + FILENAME (KEEP if allowlisted else ALIAS).
    for path_s, path_e, path_text in (_find_paths(text) if "/" in text or ":\\" in text else ()):
        path_spans.append((path_s, path_e))
        split_at, canonical, basename = _split_path_prefix_and_basename(path_text)
        file_scope = registry.scope_for(canonical)
        if split_at > 0:
            raw_hits.append(
                (
                    path_s,
                    path_s + split_at,
                    FindingCategory.PATH_PREFIX,
                    "entity.path_prefix",
                    ConfidenceStatus.CONFIRMED,
                    PolicyAction.REMOVE,
                    file_scope,
                )
            )
        if basename:
            fn_start = path_s + split_at
            fn_end = path_e
            if fn_end > fn_start:
                action = PolicyAction.KEEP if basename in allowed_set else PolicyAction.ALIAS
                raw_hits.append(
                    (
                        fn_start,
                        fn_end,
                        FindingCategory.FILENAME,
                        "entity.filename",
                        ConfidenceStatus.CONFIRMED,
                        action,
                        file_scope,
                    )
                )

    # 2. Email addresses (may intentionally overlap HOST on the domain part).
    for match in (_EMAIL_RE.finditer(text) if "@" in text else ()):
        s, e = match.span()
        if _inside_any(s, e, path_spans):
            continue
        raw_hits.append(
            (
                s,
                e,
                FindingCategory.EMAIL,
                "entity.email",
                ConfidenceStatus.CONFIRMED,
                PolicyAction.ALIAS,
                "email",
            )
        )

    # Dots wholly inside paths cannot produce usable IP or host findings.
    has_scannable_dot = "." in text and (
        not path_spans or _contains_char_outside_spans(text, ".", path_spans)
    )

    # 3. IPv4 addresses (strict complete boundary).
    ip_spans: list[tuple[int, int]] = []
    for match in (_IPV4_RE.finditer(text) if has_scannable_dot else ()):
        token = match.group(0)
        if not _is_valid_ipv4(token):
            continue
        s, e = match.span()
        if _inside_any(s, e, path_spans):
            continue
        ip_spans.append((s, e))
        raw_hits.append(
            (
                s,
                e,
                FindingCategory.IP_ADDRESS,
                "entity.ipv4",
                ConfidenceStatus.CONFIRMED,
                PolicyAction.ALIAS,
                "ip",
            )
        )

    # 4. IPv6 addresses (strict complete boundary).
    for match in (_IPV6_RE.finditer(text) if ":" in text else ()):
        token = match.group(0)
        if not _is_valid_ipv6(token):
            continue
        s, e = match.span()
        if _inside_any(s, e, path_spans) or _inside_any(s, e, ip_spans):
            continue
        ip_spans.append((s, e))
        raw_hits.append(
            (
                s,
                e,
                FindingCategory.IP_ADDRESS,
                "entity.ipv6",
                ConfidenceStatus.CONFIRMED,
                PolicyAction.ALIAS,
                "ip",
            )
        )

    # 5. Hostnames / FQDNs (excluding file extensions, path interiors, and IPv4s).
    for match in (_HOST_RE.finditer(text) if has_scannable_dot else ()):
        s, e = match.span()
        if _inside_any(s, e, path_spans) or _inside_any(s, e, ip_spans):
            continue
        token = match.group(0)
        suffix = token.rsplit(".", 1)[-1].lower()
        if suffix in _NON_HOST_EXTENSIONS:
            continue
        raw_hits.append(
            (
                s,
                e,
                FindingCategory.HOST,
                "entity.host",
                ConfidenceStatus.CONFIRMED,
                PolicyAction.ALIAS,
                "host",
            )
        )

    raw_hits.sort(key=lambda item: (item[0], item[1], item[3]))
    findings: list[Finding] = []
    for idx, (s, e, cat, rule_id, conf, action, scope) in enumerate(raw_hits, 1):
        line_no = base_line if base_line is not None else _line_number_at(text, s)
        findings.append(
            Finding(
                finding_id=f"EN-{source}-{record}-{idx:04d}",
                location=Location(
                    source=source,
                    record=record,
                    line=line_no,
                    span=TextSpan(start=s, end=e),
                ),
                category=cat,
                rule_id=rule_id,
                confidence=conf,
                suggested_action=action,
                scope=scope,
                matched_text=None,
                raw_field_name=None,
                internal_note=None,
            )
        )
    return tuple(findings)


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
    structured_keys = req_set | {"status", "event", "line", "file"}
    structured_only = all(
        type(key) is str and (key in structured_keys or key.lower().replace("-", "_") in {
            "authorization", "proxy_authorization", "x_api_key", "x_auth_token", "auth_header",
            "auth_token", "password", "passwd", "pwd", "passphrase", "cookie", "session_id",
            "session_token", "access_token", "refresh_token", "id_token", "csrf_token", "token",
            "jwt", "secret", "api_key", "apikey", "private_key", "signing_key", "client_secret",
        })
        for key in record_obj
    )
    scalar_text_values = tuple(
        value
        for key, value in record_obj.items()
        if type(value) is str
        and not (type(key) is str and key.lower().replace("-", "_") == "file")
    )
    needs_raw_text_scan = any(
        (not value.isascii()) or any(marker in value for marker in ("/", "\\", "@", ".", ":"))
        for value in scalar_text_values
    )
    if structured_only and not needs_raw_text_scan:
        text_findings = []
        file_value = record_obj.get("file")
        if type(file_value) is str and file_value:
            file_span = _locate_json_field_value_span(raw_line, "file", file_value)
            if file_span is not None:
                registry = file_registry if file_registry is not None else _FileIdentityRegistry()
                allowed_set = allowed_basenames if type(allowed_basenames) in (set, frozenset) else set(allowed_basenames)
                for path_start, path_end, path_text in _find_paths(file_value):
                    split_at, canonical, basename = _split_path_prefix_and_basename(path_text)
                    scope = registry.scope_for(canonical)
                    absolute_start = file_span[0] + path_start
                    if split_at > 0:
                        text_findings.append(
                            Finding(
                                finding_id=f"EN-{source}-{record}-{len(text_findings) + 1:04d}",
                                location=Location(source, record, line or 1, TextSpan(absolute_start, absolute_start + split_at)),
                                category=FindingCategory.PATH_PREFIX,
                                rule_id="entity.path_prefix",
                                confidence=ConfidenceStatus.CONFIRMED,
                                suggested_action=PolicyAction.REMOVE,
                                scope=scope,
                            )
                        )
                    if basename:
                        filename_start = absolute_start + split_at
                        action = PolicyAction.KEEP if basename in allowed_set else PolicyAction.ALIAS
                        text_findings.append(
                            Finding(
                                finding_id=f"EN-{source}-{record}-{len(text_findings) + 1:04d}",
                                location=Location(source, record, line or 1, TextSpan(filename_start, file_span[0] + path_end)),
                                category=FindingCategory.FILENAME,
                                rule_id="entity.filename",
                                confidence=ConfidenceStatus.CONFIRMED,
                                suggested_action=action,
                                scope=scope,
                            )
                        )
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
    next_idx = len(text_findings)

    for key, value in record_obj.items():
        if type(key) is not str:
            continue
        target_cat: FindingCategory | None = None
        target_rule: str | None = None
        target_scope: str | None = None
        lower_key = key.lower()

        if key in req_set and type(value) in (str, int):
            target_cat = FindingCategory.REQUEST_ID
            target_rule = "entity.request_id"
            target_scope = request_scope
        elif lower_key in DEFAULT_USER_FIELDS and type(value) is str:
            target_cat = FindingCategory.USER_IDENTITY
            target_rule = "entity.user_field"
            target_scope = "user"
        elif lower_key in DEFAULT_HOST_FIELDS and type(value) is str:
            target_cat = FindingCategory.HOST
            target_rule = "entity.host_field"
            target_scope = "host"
        else:
            continue

        if _is_placeholder_value(value, ignore_values=ignore_values):
            continue

        span_pair = _locate_json_field_value_span(raw_line, key, value)
        if span_pair is None:
            continue
        s, e = span_pair
        if (s, e, target_cat) in existing_spans:
            continue
        existing_spans.add((s, e, target_cat))
        next_idx += 1
        text_findings.append(
            Finding(
                finding_id=f"EN-{source}-{record}-{next_idx:04d}",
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
                matched_text=None,
                raw_field_name=None,
                internal_note=None,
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
