"""Deterministic high-risk secret, credential, and key-block detector (V2-02-05).

Design invariants:
- Pure local deterministic rules; zero network calls and zero external services.
- Never stores matched raw secret values inside emitted ``Finding`` objects
  (``matched_text`` is always ``None``); callers locate content strictly via
  Unicode code-point spans on in-memory source text.
- High-risk hits point to the complete deletion range. Unclosed multiline key
  blocks emit ``UNCLOSED_BLOCK`` with ``NEEDS_REVIEW`` / ``PolicyAction.REVIEW``
  so they cannot silently pass.
- Ordinary diagnostic fields (e.g., ``status=504``, ``line=42``, ``TimeoutError``)
  and prose describing rules never trigger false-positive credential findings.
"""

from __future__ import annotations

import json
import re
from typing import Any, Mapping, Sequence

from .contracts import (
    ConfidenceStatus,
    Finding,
    FindingCategory,
    Location,
    PolicyAction,
    Source,
    TextSpan,
)

# Normalized (lowercase, hyphen -> underscore) restricted high-risk key allowlist.
AUTH_HEADER_KEYS: frozenset[str] = frozenset(
    {
        "authorization",
        "proxy_authorization",
        "x_api_key",
        "x_auth_token",
        "auth_header",
        "auth_token",
    }
)
PASSWORD_KEYS: frozenset[str] = frozenset(
    {
        "password",
        "passwd",
        "pwd",
        "passphrase",
        "db_password",
        "user_password",
        "secret_password",
    }
)
SESSION_KEYS: frozenset[str] = frozenset(
    {
        "cookie",
        "set_cookie",
        "session_id",
        "session_token",
        "sessionid",
        "jsessionid",
        "csrf_token",
        "access_token",
        "refresh_token",
        "id_token",
    }
)
SECRET_KEYS: frozenset[str] = frozenset(
    {
        "api_key",
        "apikey",
        "secret",
        "secret_key",
        "client_secret",
        "private_key",
        "signing_key",
        "master_key",
        "token",
        "jwt",
    }
)

ALL_HIGH_RISK_KEYS: frozenset[str] = (
    AUTH_HEADER_KEYS | PASSWORD_KEYS | SESSION_KEYS | SECRET_KEYS
)
_ASCII_HIGH_RISK_KEY_VARIANTS = frozenset(
    ALL_HIGH_RISK_KEYS | {key.replace("_", "-") for key in ALL_HIGH_RISK_KEYS}
)

_SAFE_REMOVED_PLACEHOLDERS: frozenset[str] = frozenset(
    {
        "[removed]",
        "[redacted]",
        "<removed>",
        "<redacted>",
        "removed",
        "redacted",
        "null",
        "none",
        "true",
        "false",
    }
)

# PEM / multiline private key markers (physical newlines and JSON-escaped \n).
_PEM_BEGIN_RE = re.compile(
    r"-----BEGIN [A-Z0-9 ]{1,40}(?:PRIVATE KEY|ENCRYPTED PRIVATE KEY|RSA PRIVATE KEY|"
    r"EC PRIVATE KEY|OPENSSH PRIVATE KEY|PGP PRIVATE KEY BLOCK|SECRET KEY|KEY)-----"
)
_PEM_END_RE = re.compile(
    r"-----END [A-Z0-9 ]{1,40}(?:PRIVATE KEY|ENCRYPTED PRIVATE KEY|RSA PRIVATE KEY|"
    r"EC PRIVATE KEY|OPENSSH PRIVATE KEY|PGP PRIVATE KEY BLOCK|SECRET KEY|KEY)-----"
)

# Connection strings with embedded [user]:password@host (full URI deletion range).
_CONN_URI_RE = re.compile(
    r"\b(?:postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|redis|rediss|"
    r"amqp|amqps|mssql|sqlserver|http|https|ftp|sftp)://"
    r"[^\s\"'<>\\]*:[^\s\"'<>@\\]+@[^\s\"'<>\\]+"
)

# Semicolon-delimited database connection string containing Password/Pwd.
_CONN_KV_RE = re.compile(
    r"(?i)\b(?:server|host|data source)=[^;\r\n\"']+;[^;\r\n\"']*"
    r"(?:password|pwd)=[^;\r\n\"']+(?:;[^;\r\n\"']+)*"
)

# Explicit key-value patterns in JSON or text: "key": "value", key="value", key='value', key=value, key: value.
_KEY_ALTERNATION = "|".join(
    sorted(
        {k for k in ALL_HIGH_RISK_KEYS} | {k.replace("_", "-") for k in ALL_HIGH_RISK_KEYS},
        key=len,
        reverse=True,
    )
)

# Quoted JSON or assignment: ("key"|'key'|key) (:|=) ("..." | '...' | unquoted)
_KV_ASSIGN_RE = re.compile(
    rf"(?i)(?<![A-Za-z0-9_-])"
    rf"(?P<qkey>\"(?:{_KEY_ALTERNATION})\"|'(?:{_KEY_ALTERNATION})'|(?P<bare>{_KEY_ALTERNATION}))"
    rf"\s*(?P<sep>[:=])\s*"
    rf"(?P<val>"
    rf"\"(?:[^\"\\\r\n]|\\.)*\""
    rf"|'(?:[^'\\\r\n]|\\.)*'"
    rf"|\[(?:REMOVED|REDACTED)\]"
    rf"|<(?:REMOVED|REDACTED)>"
    rf"|(?:Bearer|Basic|Token|Digest)\s+[A-Za-z0-9._~+/=-]{{4,}}"
    rf"|[^\s,;}}\]\)\"']+"
    rf")"
)
_KV_ALLOWED_KEY_RE = re.compile(rf"(?i)(?:{_KEY_ALTERNATION})\Z")
_CANDIDATE_KV_KEY_RE = re.compile(
    r'(?i)(?<![A-Za-z0-9_-])'
    r'(?P<qkey>"[A-Za-z][A-Za-z0-9_-]{2,18}"|'
    r"'[A-Za-z][A-Za-z0-9_-]{2,18}'|"
    r'[A-Za-z][A-Za-z0-9_-]{2,18})\s*(?P<sep>[:=])\s*'
)
_KV_VAL_RE = re.compile(
    r'(?P<val>"(?:[^"\\\r\n]|\\.)*"|'
    r"'(?:[^'\\\r\n]|\\.)*'|"
    r'\[(?:REMOVED|REDACTED)\]|<(?:REMOVED|REDACTED)>|'
    r'(?:Bearer|Basic|Token|Digest)\s+[A-Za-z0-9._~+/=-]{4,}|'
    r'[^\s,;}}\]\)"\']+)',
    re.IGNORECASE,
)
_KV_ROOT_RE = re.compile(r"(?i)(?:auth|pass|pwd|cookie|session|token|key|secret|jwt)")
# Standalone auth schemes outside an explicit key.  Token/Digest use a
# conservative value predicate so ordinary prose such as ``token bucket`` does
# not become a credential finding.
_AUTH_SCHEME_RE = re.compile(
    r"(?i)(?<![A-Za-z0-9_])(?P<scheme>Bearer|Basic|Token|Digest)\s+"
    r"(?P<value>[A-Za-z0-9._~+/=-]{4,})(?![A-Za-z0-9._~+/=-])"
)
_AUTH_HINT_RE = re.compile(r"(?i)bearer|basic|token|digest")

# Every detector branch below has one of these literal triggers on the ASCII
# fast path. Unicode text deliberately bypasses this guard because the generic
# key scanner accepts non-ASCII key names and must retain full coverage.
_ASCII_SECRET_HINTS = (
    "-----begin ",
    "://",
    ";",
    "auth",
    "pass",
    "pwd",
    "cookie",
    "session",
    "token",
    "key",
    "secret",
    "jwt",
    "bearer",
    "basic",
    "digest",
    "eyj",
    "ghp_",
    "gho_",
    "ghu_",
    "ghs_",
    "ghr_",
    "akia",
    "sk-",
)

# High-confidence structured token shapes (JWT 3-part base64url, prefixed API tokens).
_STRUCTURED_TOKEN_RE = re.compile(
    r"(?<![A-Za-z0-9_.-])"
    r"(?:"
    r"eyJ[A-Za-z0-9_-]{4,}\.eyJ[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]{4,}"
    r"|gh[pousr]_[A-Za-z0-9]{16,}"
    r"|AKIA[0-9A-Z]{16}"
    r"|sk-[A-Za-z0-9_-]{16,}"
    r")"
    r"(?![A-Za-z0-9_.-])"
)


def _is_standalone_auth_scheme_match(match: re.Match[str]) -> bool:
    scheme = match.group("scheme").casefold()
    value = match.group("value")
    if scheme in {"bearer", "basic"}:
        return len(value) >= 4
    if len(value) < 8:
        return False
    if (
        value.startswith(("eyJ", "ghp_", "gho_", "ghu_", "ghs_", "ghr_", "AKIA", "sk-"))
    ):
        return False
    # Generic Token/Digest prose is commonly lowercase words.  Require a
    # credential-like shape, while allowing long lowercase opaque values.
    return (
        len(value) >= 12
        or any(char.isupper() or char.isdigit() or char in "._~+/=-" for char in value)
    )


def _normalize_key(raw_key: str) -> str:
    if (
        raw_key
        and raw_key[0] not in "\"'"
        and raw_key[-1] not in "\"'"
        and not raw_key[0].isspace()
        and not raw_key[-1].isspace()
    ):
        return raw_key.lower().replace("-", "_")
    return raw_key.strip("\"'").strip().lower().replace("-", "_")


def _category_for_key(norm_key: str) -> FindingCategory:
    if norm_key in AUTH_HEADER_KEYS:
        return FindingCategory.AUTH_HEADER
    if norm_key in PASSWORD_KEYS or norm_key in SESSION_KEYS:
        return FindingCategory.CREDENTIAL
    return FindingCategory.SECRET


def _is_safe_placeholder(raw_value: str) -> bool:
    unquoted = raw_value.strip()
    if len(unquoted) >= 2 and unquoted[0] == unquoted[-1] and unquoted[0] in ("'", '"'):
        unquoted = unquoted[1:-1]
    cleaned = unquoted.strip().lower()
    return not cleaned or cleaned in _SAFE_REMOVED_PLACEHOLDERS


def _line_number_at(text: str, offset: int) -> int:
    return text.count("\n", 0, offset) + 1


def _strip_quotes_span(text: str, start: int, end: int) -> tuple[int, int]:
    """Return inner value span when wrapped in matching quotes, else full span."""
    if end - start >= 2 and text[start] == text[end - 1] and text[start] in ("'", '"'):
        return start + 1, end - 1
    return start, end


def _is_enclosed(start: int, end: int, outer_spans: Sequence[tuple[int, int]]) -> bool:
    return any(o_start <= start and end <= o_end for o_start, o_end in outer_spans)


def _json_default(value: Any) -> Any:
    """Convert immutable JSON containers back to encoder-supported containers."""
    if isinstance(value, Mapping):
        return dict(value)
    if isinstance(value, tuple):
        return list(value)
    raise TypeError


def detect_high_risk_in_text(
    text: str,
    *,
    source: int = 1,
    record: int = 1,
    base_line: int | None = None,
) -> tuple[Finding, ...]:
    """Detect high-risk credentials, secrets, connection strings, and key blocks in text.

    Returns immutable ``Finding`` objects ordered deterministically by span with
    ``matched_text=None`` so raw secrets are never copied into findings.
    """
    if not text:
        return ()
    if text.isascii():
        lowered = text.lower()
        if not any(hint in lowered for hint in _ASCII_SECRET_HINTS):
            return ()

    raw_hits: list[
        tuple[int, int, FindingCategory, str, ConfidenceStatus, PolicyAction, str]
    ] = []
    enclosing_spans: list[tuple[int, int]] = []

    # 1. Multiline private key / PEM blocks (closed -> REMOVE, unclosed -> REVIEW).
    if "-----BEGIN " in text:
        search_pos = 0
        while True:
            begin_match = _PEM_BEGIN_RE.search(text, search_pos)
            if not begin_match:
                break
            end_match = _PEM_END_RE.search(text, begin_match.end())
            if end_match:
                span_start, span_end = begin_match.start(), end_match.end()
                enclosing_spans.append((span_start, span_end))
                raw_hits.append(
                    (
                        span_start,
                        span_end,
                        FindingCategory.PRIVATE_KEY,
                        "secret.pem_block",
                        ConfidenceStatus.CONFIRMED,
                        PolicyAction.REMOVE,
                        "private_key",
                    )
                )
                search_pos = end_match.end()
            else:
                # Unclosed multiline key blocks still require review.
                span_start, span_end = begin_match.start(), len(text)
                enclosing_spans.append((span_start, span_end))
                raw_hits.append(
                    (
                        span_start,
                        span_end,
                        FindingCategory.UNCLOSED_BLOCK,
                        "secret.unclosed_pem_block",
                        ConfidenceStatus.NEEDS_REVIEW,
                        PolicyAction.REVIEW,
                        "private_key",
                    )
                )
                break

    # 2. Connection strings with embedded credentials (whole URI/connection string).
    for pattern, rule_id in (
        (_CONN_URI_RE, "secret.connection_uri"),
        (_CONN_KV_RE, "secret.connection_kv"),
    ):
        if (pattern is _CONN_URI_RE and "://" not in text) or (pattern is _CONN_KV_RE and ";" not in text):
            continue
        for match in pattern.finditer(text):
            s, e = match.span()
            if _is_enclosed(s, e, enclosing_spans):
                continue
            enclosing_spans.append((s, e))
            raw_hits.append(
                (
                    s,
                    e,
                    FindingCategory.CONNECTION_STRING,
                    rule_id,
                    ConfidenceStatus.CONFIRMED,
                    PolicyAction.REMOVE,
                    "connection_string",
                )
            )

    # 3. Restricted high-risk key-value assignments (covers JSON, headers, and k=v text).
    kv_value_spans: list[tuple[int, int]] = []
    if not text.isascii() or _KV_ROOT_RE.search(text):
        position = 0
        text_length = len(text)
        while position < text_length:
            match = _CANDIDATE_KV_KEY_RE.search(text, position)
            if match is None:
                break
            raw_key = match.group("qkey").strip("\"'")
            if raw_key.isascii():
                if raw_key.lower() not in _ASCII_HIGH_RISK_KEY_VARIANTS:
                    position = match.end()
                    continue
                norm_key = _normalize_key(raw_key)
            else:
                if _KV_ALLOWED_KEY_RE.fullmatch(raw_key) is None:
                    position = match.end()
                    continue
                norm_key = _normalize_key(raw_key)
            value_match = _KV_VAL_RE.match(text, match.end())
            if value_match is None:
                position = match.end()
                continue
            full_s, full_e = match.start(), value_match.end()
            if _is_enclosed(full_s, full_e, enclosing_spans):
                position = value_match.end()
                continue
            raw_val = value_match.group("val")
            if _is_safe_placeholder(raw_val):
                position = value_match.end()
                continue
            val_s, val_e = value_match.span("val")
            inner_s, inner_e = _strip_quotes_span(text, val_s, val_e)
            if inner_e > inner_s:
                category = _category_for_key(norm_key)
                rule_id = (
                    "secret.auth_header"
                    if category is FindingCategory.AUTH_HEADER
                    else "secret.key_value"
                )
                kv_value_spans.append((inner_s, inner_e))
                raw_hits.append(
                    (
                        inner_s,
                        inner_e,
                        category,
                        rule_id,
                        ConfidenceStatus.CONFIRMED,
                        PolicyAction.REMOVE,
                        norm_key,
                    )
                )
            position = value_match.end()

    covered = enclosing_spans + kv_value_spans

    # 4. Standalone Bearer / Basic auth tokens outside already covered spans.
    auth_matches = _AUTH_SCHEME_RE.finditer(text) if _AUTH_HINT_RE.search(text) else ()
    for match in auth_matches:
        if not _is_standalone_auth_scheme_match(match):
            continue
        s, e = match.span()
        if _is_enclosed(s, e, covered):
            continue
        covered.append((s, e))
        raw_hits.append(
            (
                s,
                e,
                FindingCategory.AUTH_HEADER,
                "secret.auth_scheme",
                ConfidenceStatus.CONFIRMED,
                PolicyAction.REMOVE,
                "auth_scheme",
            )
        )

    # 5. Structured high-confidence tokens (JWT, prefixed API keys).
    if any(marker in text for marker in ("eyJ", "ghp_", "gho_", "ghu_", "ghs_", "ghr_", "AKIA", "sk-")):
        for match in _STRUCTURED_TOKEN_RE.finditer(text):
            s, e = match.span()
            if _is_enclosed(s, e, covered):
                continue
            covered.append((s, e))
            raw_hits.append(
                (
                    s,
                    e,
                    FindingCategory.SECRET,
                    "secret.token_pattern",
                    ConfidenceStatus.CONFIRMED,
                    PolicyAction.REMOVE,
                    "token",
                )
            )

    raw_hits.sort(key=lambda item: (item[0], item[1], item[3]))
    findings: list[Finding] = []
    for idx, (s, e, cat, rule_id, conf, action, scope) in enumerate(raw_hits, 1):
        line_no = base_line if base_line is not None else _line_number_at(text, s)
        findings.append(
            Finding(
                finding_id=f"HR-{source}-{record}-{idx:04d}",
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


def detect_high_risk_in_record(
    record_obj: Mapping[str, Any],
    raw_line: str,
    *,
    source: int = 1,
    record: int = 1,
    line: int | None = None,
) -> tuple[Finding, ...]:
    """Detect high-risk values inside a parsed JSONL record and its raw line.

    Also catches unclosed PEM markers hidden inside JSON string values and
    ensures every restricted key with a non-placeholder value is flagged.
    """
    # Flat diagnostic JSONL rows with no secret trigger can go directly through
    # the structured-key pass.  This avoids recompiling/scanning the full line
    # for every ordinary app row while retaining the text path for PEM, URI,
    # standalone scheme, and other free-text shapes.
    normalized_keys = {
        _normalize_key(key)
        for key in record_obj
        if type(key) is str
    }
    structured_secret_keys = {
        "request_id", "req", "status", "event", "line", "file",
        *ALL_HIGH_RISK_KEYS,
    }
    structured_only = (
        isinstance(record_obj, Mapping)
        and all(type(value) not in (dict, list, tuple) for value in record_obj.values())
        and normalized_keys.issubset(structured_secret_keys)
    )
    value_scan_required = False
    for key, value in record_obj.items():
        if type(key) is not str or type(value) is not str:
            continue
        if _normalize_key(key) in ALL_HIGH_RISK_KEYS:
            # The structured-key pass below scans the complete encoded value.
            continue
        lowered_value = value.casefold() if value.isascii() else value
        if (
            not value.isascii()
            or "\\" in value
            or any(marker in lowered_value for marker in _ASCII_SECRET_HINTS)
        ):
            value_scan_required = True
            break
    requires_text_scan = (
        not structured_only
        or "\\" in raw_line
        or value_scan_required
    )
    base_findings = list(
        detect_high_risk_in_text(raw_line, source=source, record=record, base_line=line)
        if requires_text_scan
        else ()
    )
    covered_spans = [
        (f.location.span.start, f.location.span.end)
        for f in base_findings
        if f.location.span is not None
    ]

    extra_idx = len(base_findings)
    for key, value in record_obj.items():
        if type(key) is not str:
            continue
        norm_key = _normalize_key(key)
        if norm_key not in ALL_HIGH_RISK_KEYS:
            continue
        if value is None or type(value) is bool:
            continue
        rendered_val = value if type(value) is str else str(value)
        if _is_safe_placeholder(rendered_val):
            continue
        # Locate raw JSON-encoded token for this value inside raw_line.
        simple_ascii_value = (
            type(value) is str
            and value.isascii()
            and value.isprintable()
            and '"' not in value
            and "\\" not in value
        )
        if simple_ascii_value:
            encoded = f'"{value}"'
        else:
            encoded = json.dumps(value, ensure_ascii=False, default=_json_default)
        pos = raw_line.find(encoded)
        if pos == -1:
            if simple_ascii_value:
                encoded = json.dumps(value, ensure_ascii=False, default=_json_default)
                pos = raw_line.find(encoded)
            if pos == -1:
                encoded_ascii = json.dumps(value, ensure_ascii=True, default=_json_default)
                pos = raw_line.find(encoded_ascii)
                if pos != -1:
                    encoded = encoded_ascii
        if pos == -1:
            continue
        val_s, val_e = _strip_quotes_span(raw_line, pos, pos + len(encoded))
        if val_e <= val_s or _is_enclosed(val_s, val_e, covered_spans):
            continue
        covered_spans.append((val_s, val_e))
        extra_idx += 1
        cat = _category_for_key(norm_key)
        base_findings.append(
            Finding(
                finding_id=f"HR-{source}-{record}-{extra_idx:04d}",
                location=Location(
                    source=source,
                    record=record,
                    line=line or 1,
                    span=TextSpan(start=val_s, end=val_e),
                ),
                category=cat,
                rule_id="secret.structured_key",
                confidence=ConfidenceStatus.CONFIRMED,
                suggested_action=PolicyAction.REMOVE,
                scope=norm_key,
                matched_text=None,
                raw_field_name=None,
                internal_note=None,
            )
        )

    base_findings.sort(
        key=lambda f: (
            f.location.span.start if f.location.span else 0,
            f.location.span.end if f.location.span else 0,
            f.rule_id,
        )
    )
    return tuple(base_findings)


def detect_high_risk_in_source(source_obj: Source) -> tuple[Finding, ...]:
    """Run high-risk detection across an entire in-memory Source."""
    return detect_high_risk_in_text(
        source_obj.raw_text,
        source=source_obj.source_id,
        record=1,
    )


def has_unclosed_high_risk_block(findings: Sequence[Finding]) -> bool:
    """Return True if any finding represents an unclosed high-risk block requiring review."""
    return any(
        f.category is FindingCategory.UNCLOSED_BLOCK
        or f.suggested_action is PolicyAction.REVIEW
        for f in findings
    )
