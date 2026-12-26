"""Immutable cross-module data contracts for TraceVeil V2.

Design invariants:
- Pure in-memory contracts with zero filesystem or network I/O.
- Strict separation between internal sensitive fields (raw text, raw bytes,
  origin hints, original values, alias replacements) and public-safe views
  (share candidates and local diagnostic reports).
- Redacted ``__repr__`` on every internal-bearing object so accidental logging
  or tracebacks cannot disclose raw source content, paths, or mappings.
- Strict JSON decoding (reject duplicate keys, non-finite floats, unknown
  versions, missing/extra keys, illegal spans, duplicate or unsorted positions).
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from enum import IntEnum, StrEnum
import json
import math
import re
from types import MappingProxyType
from typing import Any

from ..core import TraceVeilError
from .report_extensions import ExtensionValidationError, validate_report_extensions

# ---------------------------------------------------------------------------
# Version table and V2 hard boundaries (never alter 0.1.0 legacy limits)
# ---------------------------------------------------------------------------

CONTRACT_SCHEMA_VERSION = 1
SHARE_FORMAT = "traceveil-share-v1"
SHARE_FORMAT_V2 = "traceveil-share-v2"
REPORT_FORMAT = "traceveil-v2-report-v1"
REPORT_FORMAT_V2 = "traceveil-v2-report-v2"
LEGACY_AUDIT_FORMAT = "traceveil-audit-v1"

SUPPORTED_SHARE_FORMATS: frozenset[str] = frozenset({SHARE_FORMAT, SHARE_FORMAT_V2})
SUPPORTED_REPORT_FORMATS: frozenset[str] = frozenset({REPORT_FORMAT, REPORT_FORMAT_V2})
SUPPORTED_PROFILES: frozenset[str] = frozenset(
    {"request", "traceback", "terminal", "mixed", "demo_504"}
)
SUPPORTED_DIAGNOSTIC_QUERIES: frozenset[str] = frozenset({"request_504", "python_missing_module"})
DEFAULT_DIAGNOSTIC_QUERY = "request_504"

MAX_SOURCES = 5
MAX_TOTAL_INPUT_BYTES = 2 * 1024 * 1024  # 2 MiB
MAX_LINE_BYTES = 1 * 1024 * 1024  # 1 MiB
MAX_CANDIDATE_BYTES = 8 * 1024 * 1024  # 8 MiB

MARKDOWN_HEADING = f"# TraceVeil Share ({SHARE_FORMAT})"

VERSION_TABLE: Mapping[str, Mapping[str, Any]] = MappingProxyType(
    {
        "share": MappingProxyType(
            {
                "format": SHARE_FORMAT,
                "schema_version": CONTRACT_SCHEMA_VERSION,
                "supported_versions": (1,),
                "supported_versions_by_format": MappingProxyType({SHARE_FORMAT: (1,), SHARE_FORMAT_V2: (2,)}),
                "formats": (SHARE_FORMAT, SHARE_FORMAT_V2),
                "envelopes": ("markdown", "jsonl"),
                "status": "active",
            }
        ),
        "report": MappingProxyType(
            {
                "format": REPORT_FORMAT,
                "schema_version": CONTRACT_SCHEMA_VERSION,
                "supported_versions": (1,),
                "supported_versions_by_format": MappingProxyType({REPORT_FORMAT: (1,), REPORT_FORMAT_V2: (2,)}),
                "formats": (REPORT_FORMAT_V2,),
                "status": "active",
            }
        ),
        "legacy_audit": MappingProxyType(
            {
                "format": LEGACY_AUDIT_FORMAT,
                "schema_version": 1,
                "supported_versions": (1,),
                "status": "legacy_compat",
            }
        ),
    }
)

_SAFE_TOKEN_RE = re.compile(r"^[A-Za-z0-9._-]{1,64}$")
_SAFE_CODE_RE = re.compile(r"^[a-z][a-z0-9_]{0,63}$")
_SAFE_LABEL_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,31}$")
_FENCE_OPEN_RE = re.compile(r"^(`{3,})jsonl$")
_FENCE_CLOSE_RE = re.compile(r"^(`{3,})$")
_BACKTICK_RUN_RE = re.compile(r"`+")

PUBLIC_REPORT_MODES = frozenset({"scan", "prepare", "audit"})
ALLOWED_MODES = PUBLIC_REPORT_MODES | {"demo"}
REPORT_SECTION_NAMES = ("privacy", "utility", "coverage")
ALLOWED_SECTIONS = frozenset(REPORT_SECTION_NAMES)
ALLOWED_ISSUE_SECTIONS = ALLOWED_SECTIONS | {"system"}
ALLOWED_SEVERITIES: frozenset[str] = frozenset({"error", "fail", "review", "info"})


class ContractError(TraceVeilError):
    """Non-sensitive contract validation error carrying only fixed codes & positions."""

    def __init__(
        self,
        code: str,
        *,
        source: int | None = None,
        record_index: int | None = None,
    ) -> None:
        self.source = source
        super().__init__(code, record_index=record_index)


# ---------------------------------------------------------------------------
# Enumerations
# ---------------------------------------------------------------------------


class InputKind(StrEnum):
    REQUEST_JSONL = "request_jsonl"
    PYTHON_TRACEBACK = "python_traceback"
    TERMINAL_TEXT = "terminal_text"
    UNKNOWN = "unknown"


class SourceOrigin(StrEnum):
    FILE = "file"
    STDIN = "stdin"
    PASTE = "paste"
    SYNTHETIC_DEMO = "synthetic_demo"


class RecordKind(StrEnum):
    REQUEST_GATEWAY = "request_gateway"
    REQUEST_APP = "request_app"
    REQUEST_RECORD = "request_record"
    TRACEBACK_FRAME = "traceback_frame"
    TRACEBACK_EXCEPTION = "traceback_exception"
    TERMINAL_LINE = "terminal_line"
    UNCOVERED_SEGMENT = "uncovered_segment"


def request_record_kind(fields: Mapping[str, Any]) -> RecordKind:
    if "event" in fields or "line" in fields:
        return RecordKind.REQUEST_APP
    if "file" in fields or "file_id" in fields:
        return RecordKind.REQUEST_RECORD
    if "status" in fields:
        return RecordKind.REQUEST_GATEWAY
    return RecordKind.REQUEST_RECORD


class QueryKind(StrEnum):
    DEFAULT = "default"
    HTTP_STATUS = "http_status"
    MISSING_MODULE = "missing_module"


@dataclass(frozen=True, slots=True)
class LocalDiagnosticQuery:
    kind: QueryKind = QueryKind.DEFAULT
    status_filter: int | None = None
    allowed_modules: frozenset[str] = frozenset()

    def __post_init__(self) -> None:
        if not isinstance(self.kind, QueryKind):
            raise ContractError("unsupported_query")
        if not isinstance(self.allowed_modules, frozenset) or any(
            type(name) is not str or not name or any(not part.isidentifier() for part in name.split("."))
            for name in self.allowed_modules
        ):
            raise ContractError("invalid_allowed_modules")
        if self.kind is QueryKind.HTTP_STATUS:
            _require_strict_int(self.status_filter, minimum=100, maximum=599, code="invalid_status_filter")
            if self.allowed_modules:
                raise ContractError("incompatible_query_fields")
        elif self.kind is QueryKind.MISSING_MODULE:
            if self.status_filter is not None:
                raise ContractError("incompatible_query_fields")
        elif self.status_filter is not None or self.allowed_modules:
            raise ContractError("incompatible_query_fields")

    def to_public_summary(self) -> dict[str, Any]:
        if self.kind is QueryKind.HTTP_STATUS:
            return {"kind": self.kind.value, "status": self.status_filter}
        if self.kind is QueryKind.MISSING_MODULE:
            return {"kind": self.kind.value, "allowed_module_count": len(self.allowed_modules)}
        return {"kind": self.kind.value}


class FindingCategory(StrEnum):
    CREDENTIAL = "credential"
    SECRET = "secret"
    AUTH_HEADER = "auth_header"
    PRIVATE_KEY = "private_key"
    CONNECTION_STRING = "connection_string"
    PATH_PREFIX = "path_prefix"
    FILENAME = "filename"
    REQUEST_ID = "request_id"
    HOST = "host"
    EMAIL = "email"
    IP_ADDRESS = "ip_address"
    USER_IDENTITY = "user_identity"
    UNCOVERED_TEXT = "uncovered_text"
    UNCLOSED_BLOCK = "unclosed_block"
    UNKNOWN = "unknown"


class ConfidenceStatus(StrEnum):
    CONFIRMED = "confirmed"
    NEEDS_REVIEW = "needs_review"
    MANUAL = "manual"


class PolicyAction(StrEnum):
    REMOVE = "remove"
    ALIAS = "alias"
    KEEP = "keep"
    REVIEW = "review"


class EnvelopeFormat(StrEnum):
    MARKDOWN = "markdown"
    JSONL = "jsonl"


class SectionStatus(StrEnum):
    PASS = "pass"
    FAIL = "fail"
    REVIEW = "review"
    NA = "na"
    ERROR = "error"


class ExitCode(IntEnum):
    PASS = 0
    FAIL = 1
    ERROR = 2
    REVIEW = 3


# Finite allowlist of permitted projected fields per RecordKind.
ALLOWED_RECORD_FIELDS: Mapping[RecordKind, Mapping[str, tuple[type, ...]]] = MappingProxyType(
    {
        RecordKind.REQUEST_GATEWAY: MappingProxyType(
            {
                "request": (str, type(None)),
                "status": (int,),
                "authorization": (str,),
                "host": (str,),
                "user": (str,),
                "email": (str,),
                "ip": (str,),
                "message": (str,),
            }
        ),
        RecordKind.REQUEST_APP: MappingProxyType(
            {
                "request": (str, type(None)),
                "event": (str,),
                "line": (int,),
                "file": (str,),
                "file_id": (str,),
                "status": (int,),
                "authorization": (str,),
                "host": (str,),
                "user": (str,),
                "email": (str,),
                "ip": (str,),
                "message": (str,),
            }
        ),
        RecordKind.REQUEST_RECORD: MappingProxyType(
            {
                "request": (str, type(None)),
                "status": (int,),
                "event": (str,),
                "line": (int,),
                "file": (str,),
                "file_id": (str,),
                "authorization": (str,),
                "host": (str,),
                "user": (str,),
                "email": (str,),
                "ip": (str,),
                "message": (str,),
            }
        ),
        RecordKind.TRACEBACK_FRAME: MappingProxyType(
            {
                "chain_index": (int,),
                "frame_index": (int,),
                "file": (str,),
                "file_id": (str,),
                "line": (int, type(None)),
                "function": (str,),
                "code": (str,),
            }
        ),
        RecordKind.TRACEBACK_EXCEPTION: MappingProxyType(
            {
                "chain_index": (int,),
                "relation": (str,),
                "exception_type": (str,),
                "message": (str,),
                "missing_module": (str,),
            }
        ),
        RecordKind.TERMINAL_LINE: MappingProxyType(
            {
                "status": (int,),
                "error": (str,),
                "line": (int,),
                "text": (str,),
            }
        ),
        RecordKind.UNCOVERED_SEGMENT: MappingProxyType(
            {
                "status": (str,),
                "reason": (str,),
            }
        ),
    }
)

_ALLOWED_TRACEBACK_RELATIONS: frozenset[str] = frozenset({"primary", "cause", "context"})


# ---------------------------------------------------------------------------
# Low-level strict validators
# ---------------------------------------------------------------------------


def _require_strict_int(
    value: Any,
    *,
    minimum: int | None = None,
    maximum: int | None = None,
    code: str = "invalid_integer",
    source: int | None = None,
    record_index: int | None = None,
) -> int:
    if type(value) is not int:
        raise ContractError(code, source=source, record_index=record_index)
    if minimum is not None and value < minimum:
        raise ContractError(code, source=source, record_index=record_index)
    if maximum is not None and value > maximum:
        raise ContractError(code, source=source, record_index=record_index)
    return value


def _require_strict_bool(value: Any, *, code: str = "invalid_boolean") -> bool:
    if type(value) is not bool:
        raise ContractError(code)
    return value


def _require_utf8_str(value: Any, *, code: str = "invalid_string") -> str:
    if type(value) is not str:
        raise ContractError(code)
    if value.isascii():
        return value
    try:
        value.encode("utf-8")
    except UnicodeError:
        raise ContractError("invalid_unicode") from None
    return value


def _require_regex(value: Any, pattern: re.Pattern[str], *, code: str) -> str:
    # All token patterns allow only ASCII. Check Unicode separately on failure
    # to keep invalid Unicode distinct from an invalid token.
    if type(value) is str and pattern.fullmatch(value):
        return value
    _require_utf8_str(value, code=code)
    raise ContractError(code)


def _require_fields(
    data: Any,
    required: set[str] | frozenset[str],
    *,
    code: str,
    optional: set[str] | frozenset[str] = frozenset(),
) -> None:
    if type(data) is not dict:
        raise ContractError(code)
    if not required.issubset(data):
        raise ContractError("missing_required_field")
    if not data.keys() <= (required | optional):
        raise ContractError("unexpected_field")


def _is_mapping(value: Any) -> bool:
    # Record construction and serialization almost always see these two types.
    return type(value) is dict or type(value) is MappingProxyType or isinstance(value, Mapping)


def _freeze_json_value(value: Any) -> Any:
    if value is None or type(value) in (bool, int):
        return value
    if type(value) is str:
        return _require_utf8_str(value, code="invalid_field_value")
    if type(value) is float:
        if not math.isfinite(value):
            raise ContractError("nonfinite_json_number")
        return value
    # Use one stack frame per container, including on Python 3.11.
    try:
        if _is_mapping(value):
            frozen: dict[str, Any] = {}
            for key, item in value.items():
                key = _require_utf8_str(key, code="invalid_json_key")
                frozen[key] = _freeze_json_value(item)
            return MappingProxyType(frozen)
        if isinstance(value, (list, tuple)):
            items = []
            for item in value:
                items.append(_freeze_json_value(item))
            return tuple(items)
    except RecursionError:
        raise ContractError("input_too_deep") from None
    raise ContractError("invalid_field_value")


def thaw_json_value(value: Any) -> Any:
    if value is None or type(value) in (str, int, bool, float):
        return value
    if isinstance(value, tuple):
        return [thaw_json_value(v) for v in value]
    if _is_mapping(value):
        return {k: thaw_json_value(v) for k, v in value.items()}
    return value


def _unique_pairs(items: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for name, value in items:
        if name in result:
            raise ContractError("duplicate_json_key")
        result[name] = value
    return result


def _finite_number(token: str) -> float:
    # parse_constant handles NaN/Infinity, parse_float also covers 1e999.
    value = float(token)
    if not math.isfinite(value):
        raise ContractError("nonfinite_json_number")
    return value


def strict_json_loads(text: str) -> Any:
    """Decode JSON syntax only. Each caller checks its own schema and alignment."""
    try:
        text.encode("utf-8")
        value = json.loads(
            text, object_pairs_hook=_unique_pairs, parse_constant=_finite_number, parse_float=_finite_number,
        )
        # The decoder accepts lone surrogate escapes. Check keys and values,
        # including unrecognized metadata that never enters a frozen record.
        if "\\ud" in text or "\\uD" in text:
            json.dumps(value, ensure_ascii=False).encode("utf-8")
        return value
    except ContractError:
        raise
    except UnicodeError:
        raise ContractError("invalid_unicode") from None
    except RecursionError:
        raise ContractError("input_too_deep") from None
    except (ValueError, OverflowError):
        raise ContractError("invalid_json") from None


def parse_json_object(text: str) -> dict[str, Any]:
    value = strict_json_loads(text)
    if type(value) is not dict:
        raise ContractError("record_not_object")
    return value


def validate_version(area: str, fmt: str, version: int) -> None:
    """Validate format identifier and integer schema version against VERSION_TABLE."""
    spec = VERSION_TABLE.get(area) if type(area) is str else None
    if spec is None:
        raise ContractError("unknown_contract_area")
    if type(fmt) is not str or (fmt != spec["format"] and fmt not in spec.get("formats", ())):
        raise ContractError("unsupported_format")
    versions = spec.get("supported_versions_by_format", {}).get(fmt, spec["supported_versions"])
    if type(version) is not int or version not in versions:
        raise ContractError("unsupported_version")


def compute_exit_code(
    privacy: SectionStatus,
    utility: SectionStatus,
    coverage: SectionStatus,
    *,
    metrics: CoverageMetrics | None = None,
) -> ExitCode:
    """Compute canonical exit code with priority 2 error > 1 fail > 3 review > 0 pass.

    All-``na`` and reports with missing or incomplete evidence cannot pass.
    """
    statuses = (privacy, utility, coverage)
    for status in statuses:
        if not isinstance(status, SectionStatus):
            raise ContractError("invalid_section_status")
    if metrics is not None and not isinstance(metrics, CoverageMetrics):
        raise ContractError("invalid_coverage_metrics")
    if SectionStatus.ERROR in statuses:
        return ExitCode.ERROR
    if SectionStatus.FAIL in statuses:
        return ExitCode.FAIL
    if SectionStatus.REVIEW in statuses:
        return ExitCode.REVIEW
    if all(status is SectionStatus.NA for status in statuses):
        return ExitCode.REVIEW
    if metrics is not None and (
        metrics.uncovered_segments or not metrics.source_count or not metrics.parsed_records
    ):
        return ExitCode.REVIEW
    return ExitCode.PASS


# ---------------------------------------------------------------------------
# Coordinate & location value objects
# ---------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class TextSpan:
    """Half-open Unicode code-point span [start, end), with optional raw JSON span."""

    start: int
    end: int
    raw_start: int | None = None
    raw_end: int | None = None

    def __post_init__(self) -> None:
        if type(self.start) is not int or type(self.end) is not int or not 0 <= self.start < self.end:
            raise ContractError("invalid_span")
        if self.raw_start is not None or self.raw_end is not None:
            if (
                type(self.raw_start) is not int
                or type(self.raw_end) is not int
                or not 0 <= self.raw_start < self.raw_end
            ):
                raise ContractError("invalid_span")

    def to_public_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {"start": self.start, "end": self.end}
        if self.raw_start is not None and self.raw_end is not None:
            out["raw_start"] = self.raw_start
            out["raw_end"] = self.raw_end
        return out

    @classmethod
    def from_dict(cls, data: Any) -> TextSpan:
        if type(data) is not dict:
            raise ContractError("invalid_span")
        if data.keys() not in ({"start", "end"}, {"start", "end", "raw_start", "raw_end"}):
            raise ContractError("invalid_span")
        if "raw_start" in data and data["raw_start"] is None:
            raise ContractError("invalid_span")
        return cls(
            start=data["start"],
            end=data["end"],
            raw_start=data.get("raw_start"),
            raw_end=data.get("raw_end"),
        )


@dataclass(frozen=True, slots=True)
class Location:
    """1-based source and logical record coordinate derived strictly by the parser."""

    source: int
    record: int
    line: int | None = None
    span: TextSpan | None = None

    def __post_init__(self) -> None:
        if type(self.source) is not int or self.source < 1:
            raise ContractError("invalid_position")
        if type(self.record) is not int or self.record < 1:
            raise ContractError("invalid_position")
        if self.line is not None:
            if type(self.line) is not int or self.line < 1:
                raise ContractError(
                    "invalid_position", source=self.source, record_index=self.record
                )
        if self.span is not None and not isinstance(self.span, TextSpan):
            raise ContractError("invalid_span", source=self.source, record_index=self.record)

    @property
    def position_key(self) -> tuple[int, int]:
        return (self.source, self.record)

    def to_public_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {"source": self.source, "record": self.record}
        if self.line is not None:
            out["line"] = self.line
        if self.span is not None:
            out["span"] = self.span.to_public_dict()
        return out


# ---------------------------------------------------------------------------
# Internal pipeline objects (in-memory only; redacted repr; safe public views)
# ---------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class Source:
    """In-memory ingested source. Raw content and origin hints stay strictly internal."""

    source_id: int
    origin: SourceOrigin
    declared_kind: InputKind
    label: str
    raw_text: str = field(repr=False)
    raw_bytes: bytes = field(repr=False)
    line_count: int
    origin_hint: str | None = field(default=None, repr=False)

    def __post_init__(self) -> None:
        _require_strict_int(self.source_id, minimum=1, code="invalid_source_id")
        if self.source_id > MAX_SOURCES:
            raise ContractError("source_limit_exceeded", source=self.source_id)
        if not isinstance(self.origin, SourceOrigin):
            raise ContractError("invalid_source_origin", source=self.source_id)
        if not isinstance(self.declared_kind, InputKind):
            raise ContractError("invalid_input_kind", source=self.source_id)
        _require_regex(self.label, _SAFE_LABEL_RE, code="invalid_source_label")
        _require_utf8_str(self.raw_text, code="invalid_source_text")
        if type(self.raw_bytes) is not bytes:
            raise ContractError("invalid_source_bytes", source=self.source_id)
        if len(self.raw_bytes) > MAX_TOTAL_INPUT_BYTES:
            raise ContractError("input_limit_exceeded", source=self.source_id)
        _require_strict_int(self.line_count, minimum=0, code="invalid_line_count")
        if self.origin_hint is not None:
            _require_utf8_str(self.origin_hint, code="invalid_origin_hint")

    @property
    def byte_length(self) -> int:
        return len(self.raw_bytes)

    @property
    def char_length(self) -> int:
        return len(self.raw_text)

    def to_public_dict(self) -> dict[str, Any]:
        return {
            "source_id": self.source_id,
            "origin": str(self.origin),
            "declared_kind": str(self.declared_kind),
            "label": self.label,
            "byte_length": self.byte_length,
            "char_length": self.char_length,
            "line_count": self.line_count,
        }


_UNICODE_LINE_BREAK = re.compile(r'[\v\f\x1c-\x1e\x85\u2028\u2029]')


def physical_lines(text: str, *, keepends: bool = False) -> list[str]:
    """Use only LF, CRLF and CR, just like the byte counts in ingestion.

    U+0085, U+2028 and U+2029 are legal within JSON strings. The other
    separators recognized by str.splitlines are not physical boundaries
    either. Preserve them for the format parser to accept or reject.
    """
    if _UNICODE_LINE_BREAK.search(text) is None:
        return text.splitlines(keepends=keepends)
    return [line.decode('utf-8') for line in text.encode('utf-8').splitlines(keepends=keepends)]


def infer_source_profile(sources: Sequence[Source]) -> str:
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


def validate_source_batch(
    sources: Sequence[Source],
    *,
    question: str = "",
    title: str = "",
) -> tuple[Source, ...]:
    """Validate direct ``Source`` batches against the same limits as ingestion.

    ``read_sources`` already enforces these rules while constructing sources.
    Public APIs also accept pre-built ``Source`` objects, so they must apply the
    identical byte, line, ordering, and metadata checks before any set/dict
    conversion can hide duplicate or non-contiguous positions.
    """
    if not isinstance(sources, (list, tuple)):
        raise ContractError("invalid_sources")
    if len(sources) > MAX_SOURCES:
        raise ContractError("source_limit_exceeded")
    if type(question) is not str or type(title) is not str:
        raise ContractError("invalid_question")
    try:
        encoded_question = question.encode("utf-8")
        encoded_title = title.encode("utf-8")
    except UnicodeError:
        raise ContractError("invalid_utf8") from None
    if any(
        len(line) > MAX_LINE_BYTES
        for text in (encoded_question, encoded_title)
        for line in text.splitlines(keepends=True)
    ):
        raise ContractError("line_limit_exceeded")
    overhead = len(encoded_question) + len(encoded_title)
    if overhead > MAX_TOTAL_INPUT_BYTES:
        raise ContractError("input_limit_exceeded")
    total = overhead
    checked = tuple(sources)
    for expected_id, source in enumerate(checked, 1):
        if not isinstance(source, Source):
            raise ContractError("invalid_sources")
        if source.source_id != expected_id:
            raise ContractError("invalid_source_positions")
        if type(source.raw_text) is not str or type(source.raw_bytes) is not bytes:
            raise ContractError("invalid_source_bytes", source=source.source_id)
        try:
            encoded = source.raw_text.encode("utf-8")
        except UnicodeError:
            raise ContractError("invalid_utf8", source=source.source_id) from None
        if encoded != source.raw_bytes:
            raise ContractError("source_bytes_text_mismatch", source=source.source_id)
        lines = source.raw_bytes.splitlines(keepends=True)
        if any(len(line) > MAX_LINE_BYTES for line in lines):
            raise ContractError("line_limit_exceeded", source=source.source_id)
        if source.line_count != len(lines):
            raise ContractError("line_count_mismatch", source=source.source_id)
        total += len(source.raw_bytes)
        if total > MAX_TOTAL_INPUT_BYTES:
            raise ContractError("input_limit_exceeded", source=source.source_id)
    return checked


@dataclass(frozen=True, slots=True)
class Record:
    """In-memory parsed record carrying internal raw payloads and safe coordinate metadata."""

    location: Location
    kind: RecordKind
    raw_text: str = field(repr=False)
    raw_fields: Mapping[str, Any] = field(default_factory=lambda: MappingProxyType({}), repr=False)
    public_fields: Mapping[str, Any] = field(default_factory=lambda: MappingProxyType({}))
    resolved_fields: Mapping[str, Any] = field(default_factory=lambda: MappingProxyType({}), repr=False)

    def __post_init__(self) -> None:
        if not isinstance(self.location, Location):
            raise ContractError("invalid_position")
        if not isinstance(self.kind, RecordKind):
            raise ContractError(
                "invalid_record_kind",
                source=self.location.source,
                record_index=self.location.record,
            )
        _require_utf8_str(self.raw_text, code="invalid_record_text")
        if not _is_mapping(self.raw_fields):
            raise ContractError("invalid_raw_fields")
        object.__setattr__(self, "raw_fields", _freeze_json_value(self.raw_fields))
        if not _is_mapping(self.public_fields):
            raise ContractError("invalid_public_fields")
        validated = _validate_share_fields(
            self.kind,
            self.public_fields,
            source=self.location.source,
            record_index=self.location.record,
        )
        object.__setattr__(self, "public_fields", validated)
        if not _is_mapping(self.resolved_fields):
            raise ContractError("invalid_resolved_fields")
        object.__setattr__(self, "resolved_fields", _freeze_json_value(self.resolved_fields))

    def to_public_dict(self) -> dict[str, Any]:
        return {
            "source": self.location.source,
            "record": self.location.record,
            "kind": str(self.kind),
            "fields": thaw_json_value(self.public_fields),
        }


@dataclass(frozen=True, slots=True)
class Finding:
    """In-memory detection hit. Sensitive matched text and raw field names stay internal."""

    finding_id: str
    location: Location
    category: FindingCategory
    rule_id: str
    confidence: ConfidenceStatus
    suggested_action: PolicyAction
    scope: str | None = None
    matched_text: str | None = field(default=None, repr=False)
    raw_field_name: str | None = field(default=None, repr=False)
    internal_note: str | None = field(default=None, repr=False)

    def __post_init__(self) -> None:
        _require_regex(self.finding_id, _SAFE_TOKEN_RE, code="invalid_finding_id")
        if not isinstance(self.location, Location):
            raise ContractError("invalid_position")
        if not isinstance(self.category, FindingCategory):
            raise ContractError("invalid_finding_category")
        _require_regex(self.rule_id, _SAFE_TOKEN_RE, code="invalid_rule_id")
        if not isinstance(self.confidence, ConfidenceStatus):
            raise ContractError("invalid_confidence_status")
        if not isinstance(self.suggested_action, PolicyAction):
            raise ContractError("invalid_policy_action")
        if self.scope is not None:
            _require_regex(self.scope, _SAFE_TOKEN_RE, code="invalid_scope")
        if self.matched_text is not None:
            _require_utf8_str(self.matched_text, code="invalid_matched_text")
        if self.raw_field_name is not None:
            _require_utf8_str(self.raw_field_name, code="invalid_raw_field_name")
        if self.internal_note is not None:
            _require_utf8_str(self.internal_note, code="invalid_internal_note")

    def to_public_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {
            "finding_id": self.finding_id,
            "location": self.location.to_public_dict(),
            "category": str(self.category),
            "rule_id": self.rule_id,
            "confidence": str(self.confidence),
            "suggested_action": str(self.suggested_action),
        }
        if self.scope is not None:
            out["scope"] = self.scope
        return out


@dataclass(frozen=True, slots=True)
class Decision:
    """In-memory policy decision. Original values and alias targets never enter public output."""

    decision_id: str
    location: Location
    action: PolicyAction
    category: FindingCategory
    rule_ids: tuple[str, ...]
    reason_code: str
    manual: bool = False
    original_value: Any = field(default=None, repr=False)
    replacement_value: str | None = field(default=None, repr=False)

    def __post_init__(self) -> None:
        _require_regex(self.decision_id, _SAFE_TOKEN_RE, code="invalid_decision_id")
        if not isinstance(self.location, Location):
            raise ContractError("invalid_position")
        if not isinstance(self.action, PolicyAction):
            raise ContractError("invalid_policy_action")
        if not isinstance(self.category, FindingCategory):
            raise ContractError("invalid_finding_category")
        if not isinstance(self.rule_ids, tuple) or not self.rule_ids:
            raise ContractError("invalid_rule_ids")
        for rule_id in self.rule_ids:
            _require_regex(rule_id, _SAFE_TOKEN_RE, code="invalid_rule_id")
        _require_regex(self.reason_code, _SAFE_CODE_RE, code="invalid_reason_code")
        _require_strict_bool(self.manual, code="invalid_manual_flag")
        if self.original_value is not None:
            object.__setattr__(self, "original_value", _freeze_json_value(self.original_value))
        if self.replacement_value is not None:
            _require_utf8_str(self.replacement_value, code="invalid_replacement_value")

    def to_public_dict(self) -> dict[str, Any]:
        return {
            "decision_id": self.decision_id,
            "location": self.location.to_public_dict(),
            "action": str(self.action),
            "category": str(self.category),
            "rule_ids": list(self.rule_ids),
            "reason_code": self.reason_code,
            "manual": self.manual,
        }


# ---------------------------------------------------------------------------
# Public exchange contract: traceveil-share-v1
# ---------------------------------------------------------------------------


def _validate_share_fields(
    kind: RecordKind,
    fields: Mapping[str, Any],
    *,
    source: int | None = None,
    record_index: int | None = None,
) -> Mapping[str, Any]:
    allowed_spec = ALLOWED_RECORD_FIELDS[kind]
    frozen: dict[str, Any] = {}
    for key, value in fields.items():
        if type(key) is not str or key not in allowed_spec:
            raise ContractError("disallowed_field", source=source, record_index=record_index)
        expected_types = allowed_spec[key]
        if type(value) not in expected_types:
            raise ContractError("invalid_field_type", source=source, record_index=record_index)
        if type(value) is str:
            _require_utf8_str(value, code="invalid_field_value")
        if key == "authorization" and value != "[REMOVED]":
            raise ContractError("unsafe_credential_field", source=source, record_index=record_index)
        if key == "relation" and value not in _ALLOWED_TRACEBACK_RELATIONS:
            raise ContractError("invalid_field_value", source=source, record_index=record_index)
        if key == "missing_module" and (
            not value or any(not part.isidentifier() for part in value.split("."))
        ):
            raise ContractError("invalid_field_value", source=source, record_index=record_index)
        if key in {"line", "status", "chain_index", "frame_index"} and type(value) is int:
            if key == "chain_index" and value < 0:
                raise ContractError("invalid_field_value", source=source, record_index=record_index)
            if key in {"line", "frame_index", "status"} and value < 1:
                raise ContractError("invalid_field_value", source=source, record_index=record_index)
        frozen[key] = value
    return MappingProxyType(frozen)


@dataclass(frozen=True, slots=True)
class ShareHeader:
    """First JSONL line in a traceveil-share-v1 candidate."""

    format: str = SHARE_FORMAT
    version: int = CONTRACT_SCHEMA_VERSION
    profile: str = "request"
    question: str = ""
    synthetic_demo: bool = False

    def __post_init__(self) -> None:
        validate_version("share", self.format, self.version)
        if type(self.profile) is not str or self.profile not in SUPPORTED_PROFILES:
            raise ContractError("unsupported_profile")
        _require_utf8_str(self.question, code="invalid_question")
        _require_strict_bool(self.synthetic_demo, code="invalid_synthetic_flag")

    def to_dict(self) -> dict[str, Any]:
        result = {
            "format": self.format,
            "version": self.version,
            "profile": self.profile,
            "question": self.question,
            "synthetic_demo": self.synthetic_demo,
        }
        return result

    @classmethod
    def from_dict(cls, data: Any) -> ShareHeader:
        _require_fields(
            data, {"format", "version", "profile", "question"},
            optional={"synthetic_demo"}, code="invalid_share_header",
        )
        return cls(
            format=data["format"],
            version=data["version"],
            profile=data["profile"],
            question=data["question"],
            synthetic_demo=data.get("synthetic_demo", False),
        )


@dataclass(frozen=True, slots=True)
class ShareRecord:
    """One projected record line in a traceveil-share-v1 candidate."""

    source: int
    record: int
    kind: RecordKind
    fields: Mapping[str, Any]

    def __post_init__(self) -> None:
        if type(self.source) is not int or self.source < 1:
            raise ContractError("invalid_position")
        if self.source > MAX_SOURCES:
            raise ContractError("source_limit_exceeded", source=self.source)
        if type(self.record) is not int or self.record < 1:
            raise ContractError("invalid_position", source=self.source)
        if not isinstance(self.kind, RecordKind):
            raise ContractError(
                "invalid_record_kind",
                source=self.source,
                record_index=self.record,
            )
        if not _is_mapping(self.fields):
            raise ContractError("invalid_record_fields", source=self.source, record_index=self.record)
        validated = _validate_share_fields(
            self.kind,
            self.fields,
            source=self.source,
            record_index=self.record,
        )
        if not validated:
            raise ContractError(
                "empty_record_fields",
                source=self.source,
                record_index=self.record,
            )
        object.__setattr__(self, "fields", validated)

    @property
    def position_key(self) -> tuple[int, int]:
        return (self.source, self.record)

    def to_dict(self) -> dict[str, Any]:
        return {
            "source": self.source,
            "record": self.record,
            "kind": str(self.kind),
            "fields": thaw_json_value(self.fields),
        }

    @classmethod
    def from_dict(cls, data: Any) -> ShareRecord:
        _require_fields(data, {"source", "record", "kind", "fields"}, code="invalid_share_record")
        raw_kind = data["kind"]
        if type(raw_kind) is not str:
            raise ContractError("invalid_record_kind")
        try:
            kind = RecordKind(raw_kind)
        except ValueError:
            raise ContractError("invalid_record_kind") from None
        return cls(
            source=data["source"],
            record=data["record"],
            kind=kind,
            fields=data["fields"],
        )


def _validate_record_sequence(records: Sequence[ShareRecord]) -> tuple[ShareRecord, ...]:
    if not isinstance(records, (list, tuple)) or not records:
        raise ContractError("empty_candidate_records")
    checked: list[ShareRecord] = []
    seen: set[tuple[int, int]] = set()
    previous: tuple[int, int] | None = None
    for item in records:
        if not isinstance(item, ShareRecord):
            raise ContractError("invalid_share_record")
        key = item.position_key
        if key in seen:
            raise ContractError(
                "duplicate_position",
                source=item.source,
                record_index=item.record,
            )
        if previous is not None and key < previous:
            raise ContractError(
                "unsorted_records",
                source=item.source,
                record_index=item.record,
            )
        seen.add(key)
        previous = key
        checked.append(item)
    return tuple(checked)


@dataclass(frozen=True, slots=True)
class Candidate:
    """Immutable final share artifact (bounded UTF-8 bytes + parsed contract view)."""

    envelope_format: EnvelopeFormat
    header: ShareHeader
    records: tuple[ShareRecord, ...]
    payload_bytes: bytes
    revision: int | None = None

    def __post_init__(self) -> None:
        if not isinstance(self.envelope_format, EnvelopeFormat):
            raise ContractError("invalid_envelope_format")
        if not isinstance(self.header, ShareHeader):
            raise ContractError("invalid_share_header")
        checked = _validate_record_sequence(self.records)
        object.__setattr__(self, "records", checked)
        if type(self.payload_bytes) is not bytes or not self.payload_bytes:
            raise ContractError("invalid_candidate_bytes")
        if len(self.payload_bytes) > MAX_CANDIDATE_BYTES:
            raise ContractError("candidate_too_large")
        try:
            self.payload_bytes.decode("utf-8")
        except UnicodeError:
            raise ContractError("invalid_utf8") from None
        if self.revision is not None:
            _require_strict_int(self.revision, minimum=1, code="invalid_revision")

    @property
    def byte_length(self) -> int:
        return len(self.payload_bytes)

    def to_public_dict(self) -> dict[str, Any]:
        return {
            "envelope_format": str(self.envelope_format),
            "header": self.header.to_dict(),
            "record_count": len(self.records),
            "byte_length": self.byte_length,
            "revision": self.revision,
        }


def _choose_markdown_fence(jsonl_text: str) -> str:
    longest = 0
    for match in _BACKTICK_RUN_RE.finditer(jsonl_text):
        run = len(match.group(0))
        if run > longest:
            longest = run
    return "`" * max(3, longest + 1)


def serialize_candidate(
    header: ShareHeader,
    records: Sequence[ShareRecord],
    *,
    envelope_format: EnvelopeFormat = EnvelopeFormat.MARKDOWN,
    revision: int | None = None,
) -> Candidate:
    """Deterministically serialize ShareHeader + ShareRecords to bounded UTF-8 LF bytes."""
    if not isinstance(header, ShareHeader):
        raise ContractError("invalid_share_header")
    if not isinstance(envelope_format, EnvelopeFormat):
        raise ContractError("invalid_envelope_format")
    checked = _validate_record_sequence(records)
    lines = [
        json.dumps(header.to_dict(), ensure_ascii=False, separators=(",", ":")),
        *(
            json.dumps(record.to_dict(), ensure_ascii=False, separators=(",", ":"))
            for record in checked
        ),
    ]
    jsonl_body = "\n".join(lines) + "\n"
    if envelope_format is EnvelopeFormat.JSONL:
        rendered = jsonl_body
    else:
        fence = _choose_markdown_fence(jsonl_body)
        rendered = f"# TraceVeil Share ({header.format})\n\n{fence}jsonl\n{jsonl_body}{fence}\n"
    payload = rendered.encode("utf-8")
    if len(payload) > MAX_CANDIDATE_BYTES:
        raise ContractError("candidate_too_large")
    return Candidate(
        envelope_format=envelope_format,
        header=header,
        records=checked,
        payload_bytes=payload,
        revision=revision,
    )


def _extract_markdown_jsonl(text: str) -> tuple[str, list[str]]:
    if "\r" in text:
        # Normalize CRLF only for envelope scanning while preserving strict structure.
        lines = text.replace("\r\n", "\n").split("\n")
    else:
        lines = text.split("\n")
    if lines and lines[-1] == "":
        lines = lines[:-1]
    if len(lines) < 5:
        raise ContractError("invalid_envelope")
    if lines[0] not in {f"# TraceVeil Share ({SHARE_FORMAT})", f"# TraceVeil Share ({SHARE_FORMAT_V2})"}:
        raise ContractError("invalid_envelope")
    if lines[1] != "":
        raise ContractError("unexpected_envelope_prose")
    open_match = _FENCE_OPEN_RE.fullmatch(lines[2])
    if not open_match:
        raise ContractError("invalid_envelope")
    fence = open_match.group(1)
    close_index: int | None = None
    for idx in range(3, len(lines)):
        close_match = _FENCE_CLOSE_RE.fullmatch(lines[idx])
        if close_match and close_match.group(1) == fence:
            close_index = idx
            break
    if close_index is None:
        raise ContractError("unclosed_envelope_fence")
    if close_index != len(lines) - 1:
        raise ContractError("unexpected_envelope_prose")
    inner = lines[3:close_index]
    if len(inner) < 2:
        raise ContractError("empty_candidate_records")
    return lines[0], inner


def parse_candidate_bytes(
    raw: bytes,
    *,
    expected_format: EnvelopeFormat | None = None,
) -> Candidate:
    """Strictly parse traceveil-share-v1 Markdown or pure JSONL candidate bytes."""
    if type(raw) is not bytes or not raw:
        raise ContractError("invalid_candidate_bytes")
    if len(raw) > MAX_CANDIDATE_BYTES:
        raise ContractError("candidate_too_large")
    try:
        text = raw.decode("utf-8")
    except UnicodeError:
        raise ContractError("invalid_utf8") from None

    if expected_format is None:
        detected = (
            EnvelopeFormat.MARKDOWN
            if text.startswith("# ")
            else EnvelopeFormat.JSONL
        )
    else:
        if not isinstance(expected_format, EnvelopeFormat):
            raise ContractError("invalid_envelope_format")
        detected = expected_format

    title = None
    if detected is EnvelopeFormat.MARKDOWN:
        title, json_lines = _extract_markdown_jsonl(text)
    else:
        normalized = text.replace("\r\n", "\n")
        json_lines = normalized.split("\n")
        if json_lines and json_lines[-1] == "":
            json_lines = json_lines[:-1]
        if len(json_lines) < 2:
            raise ContractError("empty_candidate_records")

    header_obj = strict_json_loads(json_lines[0])
    header = ShareHeader.from_dict(header_obj)
    if title is not None and title != f"# TraceVeil Share ({header.format})":
        raise ContractError("format_title_mismatch")
    parsed_records: list[ShareRecord] = []
    for line in json_lines[1:]:
        if not line:
            raise ContractError("invalid_json")
        record_obj = strict_json_loads(line)
        parsed_records.append(ShareRecord.from_dict(record_obj))

    return Candidate(
        envelope_format=detected,
        header=header,
        records=tuple(parsed_records),
        payload_bytes=raw,
    )


# ---------------------------------------------------------------------------
# Public local diagnostic report contracts
# ---------------------------------------------------------------------------

REQUIRED_REPORT_KEYS = frozenset({
    "format", "version", "mode", "profile", "exit_code", "sections", "metrics",
    "issue_count", "limited", "issues", "synthetic_demo",
})
OPTIONAL_REPORT_KEYS = frozenset({"extensions"})
REQUIRED_SECTION_KEYS = frozenset({"name", "status", "reason_codes", "checked_count", "issue_count"})
REQUIRED_ISSUE_KEYS = frozenset({"code", "section", "severity"})
OPTIONAL_ISSUE_KEYS = frozenset({"source", "record", "line", "span", "category", "rule_id"})
METRIC_NAMES = (
    "source_count", "parsed_records", "effective_entities", "comparable_links",
    "uncovered_segments", "applicable_queries",
)
REQUIRED_METRIC_KEYS = frozenset(METRIC_NAMES)


@dataclass(frozen=True, slots=True)
class IssueRef:
    """Public diagnostic issue containing strictly fixed codes and coordinates."""

    code: str
    section: str
    severity: str
    source: int | None = None
    record: int | None = None
    line: int | None = None
    span: TextSpan | None = None
    category: FindingCategory | None = None
    rule_id: str | None = None
    # A JSON null and an omitted optional key both read as None in Python.
    _null_fields: tuple[str, ...] = field(default=(), init=False, repr=False, compare=False)

    def __post_init__(self) -> None:
        _require_regex(self.code, _SAFE_CODE_RE, code="invalid_issue_code")
        if type(self.section) is not str or self.section not in ALLOWED_ISSUE_SECTIONS:
            raise ContractError("invalid_issue_section")
        if type(self.severity) is not str or self.severity not in ALLOWED_SEVERITIES:
            raise ContractError("invalid_issue_severity")
        for coordinate in (self.source, self.record, self.line):
            if coordinate is not None:
                _require_strict_int(coordinate, minimum=1, code="invalid_position")
        if self.span is not None and not isinstance(self.span, TextSpan):
            raise ContractError("invalid_span")
        if self.category is not None and not isinstance(self.category, FindingCategory):
            raise ContractError("invalid_finding_category")
        if self.rule_id is not None:
            _require_regex(self.rule_id, _SAFE_TOKEN_RE, code="invalid_rule_id")

    def to_public_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {
            "code": self.code,
            "section": self.section,
            "severity": self.severity,
        }
        if self.source is not None:
            out["source"] = self.source
        if self.record is not None:
            out["record"] = self.record
        if self.line is not None:
            out["line"] = self.line
        if self.span is not None:
            out["span"] = self.span.to_public_dict()
        if self.category is not None:
            out["category"] = str(self.category)
        if self.rule_id is not None:
            out["rule_id"] = self.rule_id
        for key in self._null_fields:
            out[key] = None
        return out

    @classmethod
    def from_dict(cls, data: Any) -> IssueRef:
        _require_fields(data, REQUIRED_ISSUE_KEYS, optional=OPTIONAL_ISSUE_KEYS, code="invalid_issue")
        span = TextSpan.from_dict(data["span"]) if data.get("span") is not None else None
        category = None
        raw_cat = data.get("category")
        if raw_cat is not None:
            if type(raw_cat) is not str:
                raise ContractError("invalid_finding_category")
            try:
                category = FindingCategory(raw_cat)
            except ValueError:
                raise ContractError("invalid_finding_category") from None
        issue = cls(
            code=data["code"],
            section=data["section"],
            severity=data["severity"],
            source=data.get("source"),
            record=data.get("record"),
            line=data.get("line"),
            span=span,
            category=category,
            rule_id=data.get("rule_id"),
        )
        null_fields = tuple(key for key, value in data.items() if value is None)
        if null_fields:
            object.__setattr__(issue, "_null_fields", null_fields)
        return issue


@dataclass(frozen=True, slots=True)
class SectionResult:
    """Independent verdict for one of privacy / utility / coverage."""

    name: str
    status: SectionStatus
    reason_codes: tuple[str, ...] = ()
    checked_count: int = 0
    issue_count: int = 0

    def __post_init__(self) -> None:
        if type(self.name) is not str or self.name not in ALLOWED_SECTIONS:
            raise ContractError("invalid_section_name")
        if not isinstance(self.status, SectionStatus):
            raise ContractError("invalid_section_status")
        if not isinstance(self.reason_codes, tuple):
            raise ContractError("invalid_reason_codes")
        for code in self.reason_codes:
            _require_regex(code, _SAFE_CODE_RE, code="invalid_reason_code")
        _require_strict_int(self.checked_count, minimum=0, code="invalid_count")
        _require_strict_int(self.issue_count, minimum=0, code="invalid_count")

    def to_public_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "status": str(self.status),
            "reason_codes": list(self.reason_codes),
            "checked_count": self.checked_count,
            "issue_count": self.issue_count,
        }

    @classmethod
    def from_dict(cls, data: Any, *, expected_name: str | None = None) -> SectionResult:
        _require_fields(data, REQUIRED_SECTION_KEYS, code="invalid_section_result")
        if expected_name is not None and data["name"] != expected_name:
            raise ContractError("invalid_section_name")
        raw_status = data["status"]
        if type(raw_status) is not str:
            raise ContractError("invalid_section_status")
        try:
            status = SectionStatus(raw_status)
        except ValueError:
            raise ContractError("invalid_section_status") from None
        raw_codes = data["reason_codes"]
        if type(raw_codes) is not list:
            raise ContractError("invalid_reason_codes")
        return cls(
            name=data["name"],
            status=status,
            reason_codes=tuple(raw_codes),
            checked_count=data["checked_count"],
            issue_count=data["issue_count"],
        )


@dataclass(frozen=True, slots=True)
class CoverageMetrics:
    """Explicit evidence coverage counts required by TraceVeil V2."""

    source_count: int
    parsed_records: int
    effective_entities: int
    comparable_links: int
    uncovered_segments: int
    applicable_queries: int

    def __post_init__(self) -> None:
        for name in METRIC_NAMES:
            _require_strict_int(getattr(self, name), minimum=0, code="invalid_count")

    def to_public_dict(self) -> dict[str, int]:
        return {name: getattr(self, name) for name in METRIC_NAMES}

    @classmethod
    def from_dict(cls, data: Any) -> CoverageMetrics:
        _require_fields(data, REQUIRED_METRIC_KEYS, code="invalid_coverage_metrics")
        return cls(**data)


_QUERY_COUNTS = frozenset({"matched_count", "missing_match_count", "extra_match_count"})
# Preserve the distinction between a missing extensions key and an explicit {}.
_NO_EXTENSIONS: Mapping[str, str | int | bool] = MappingProxyType({})


def validate_query_summary(summary: Any) -> None:
    """Validate the public query fields and optional, all-or-none match counts."""
    if type(summary) is not dict or type(summary.get("kind")) is not str:
        raise ContractError("invalid_query_summary")
    kind = summary["kind"]
    if kind == QueryKind.DEFAULT:
        if summary.keys() != {"kind"}:
            raise ContractError("invalid_query_summary")
        return
    if kind == QueryKind.HTTP_STATUS:
        required = {"kind", "status"}
        _require_strict_int(summary.get("status"), minimum=100, maximum=599, code="invalid_query_summary")
    elif kind == QueryKind.MISSING_MODULE:
        required = {"kind", "allowed_module_count"}
        _require_strict_int(summary.get("allowed_module_count"), minimum=0, code="invalid_query_summary")
    else:
        raise ContractError("invalid_query_summary")
    if summary.keys() == required:
        return
    if summary.keys() != required | _QUERY_COUNTS:
        raise ContractError("invalid_query_summary")
    for key in _QUERY_COUNTS:
        _require_strict_int(summary[key], minimum=0, code="invalid_query_summary")


@dataclass(frozen=True, slots=True)
class AuditReport:
    """Public-safe local check report containing only allowlisted codes, positions & counts."""

    mode: str
    profile: str
    privacy: SectionResult
    utility: SectionResult
    coverage: SectionResult
    metrics: CoverageMetrics
    issues: tuple[IssueRef, ...] = ()
    issue_count: int = 0
    limited: bool = False
    synthetic_demo: bool = False
    query_summary: Mapping[str, Any] | None = None
    format: str = REPORT_FORMAT
    version: int = CONTRACT_SCHEMA_VERSION
    extensions: Mapping[str, str | int | bool] = field(default_factory=lambda: _NO_EXTENSIONS)
    exit_code: ExitCode = field(init=False)

    def __post_init__(self) -> None:
        validate_version("report", self.format, self.version)
        if type(self.mode) is not str or self.mode not in ALLOWED_MODES:
            raise ContractError("invalid_mode")
        if type(self.profile) is not str or self.profile not in SUPPORTED_PROFILES:
            raise ContractError("unsupported_profile")
        for name in REPORT_SECTION_NAMES:
            section = getattr(self, name)
            if not isinstance(section, SectionResult) or section.name != name:
                raise ContractError("invalid_section_result")
        if not isinstance(self.metrics, CoverageMetrics):
            raise ContractError("invalid_coverage_metrics")
        if not isinstance(self.issues, tuple) or any(
            not isinstance(item, IssueRef) for item in self.issues
        ):
            raise ContractError("invalid_issue")
        _require_strict_int(self.issue_count, minimum=len(self.issues), code="invalid_count")
        _require_strict_bool(self.limited, code="invalid_limited_flag")
        if self.limited != (self.issue_count > len(self.issues)):
            raise ContractError("inconsistent_limited_flag")
        _require_strict_bool(self.synthetic_demo, code="invalid_synthetic_flag")
        if self.extensions is not _NO_EXTENSIONS:
            if not _is_mapping(self.extensions):
                raise ContractError("invalid_extensions")
            raw_extensions = self.extensions if type(self.extensions) is dict else dict(self.extensions)
            try:
                extensions = validate_report_extensions(raw_extensions)
            except ExtensionValidationError as exc:
                raise ContractError(exc.code) from None
            object.__setattr__(self, "extensions", MappingProxyType(extensions))
        if self.format == REPORT_FORMAT_V2 and self.query_summary is None:
            raise ContractError("missing_required_field")
        if self.query_summary is not None:
            if self.format != REPORT_FORMAT_V2:
                raise ContractError("unexpected_field")
            if not isinstance(self.query_summary, Mapping):
                raise ContractError("invalid_query_summary")
            summary = dict(self.query_summary)
            validate_query_summary(summary)
            object.__setattr__(self, "query_summary", MappingProxyType(summary))
        computed = compute_exit_code(
            self.privacy.status, self.utility.status, self.coverage.status, metrics=self.metrics,
        )
        object.__setattr__(self, "exit_code", computed)

    def to_public_dict(self) -> dict[str, Any]:
        result = {
            "format": self.format,
            "version": self.version,
            "mode": self.mode,
            "profile": self.profile,
            "exit_code": int(self.exit_code),
            "sections": {
                "privacy": self.privacy.to_public_dict(),
                "utility": self.utility.to_public_dict(),
                "coverage": self.coverage.to_public_dict(),
            },
            "metrics": self.metrics.to_public_dict(),
            "issue_count": self.issue_count,
            "limited": self.limited,
            "issues": [issue.to_public_dict() for issue in self.issues],
            "synthetic_demo": self.synthetic_demo,
        }
        if self.query_summary is not None:
            result["query_summary"] = dict(self.query_summary)
        if self.extensions is not _NO_EXTENSIONS:
            result["extensions"] = dict(self.extensions)
        return result

    def to_public_json(self, *, indent: int | None = 2) -> str:
        return json.dumps(self.to_public_dict(), ensure_ascii=True, indent=indent) + "\n"


def report_from_dict(data: Any) -> AuditReport:
    """Validate and reconstruct a public AuditReport from a JSON-decoded dict."""
    _require_fields(
        data, REQUIRED_REPORT_KEYS, optional=OPTIONAL_REPORT_KEYS | {"query_summary"}, code="invalid_report",
    )
    if data["format"] == REPORT_FORMAT and "query_summary" in data:
        raise ContractError("unexpected_field")
    if "query_summary" in data and type(data["query_summary"]) is not dict:
        raise ContractError("invalid_query_summary")
    if "extensions" in data and type(data["extensions"]) is not dict:
        raise ContractError("invalid_extensions")
    sections = data["sections"]
    if type(sections) is not dict or set(sections) != ALLOWED_SECTIONS:
        raise ContractError("invalid_section_result")
    raw_issues = data["issues"]
    if type(raw_issues) is not list:
        raise ContractError("invalid_issue")
    report = AuditReport(
        format=data["format"],
        version=data["version"],
        mode=data["mode"],
        profile=data["profile"],
        privacy=SectionResult.from_dict(sections["privacy"], expected_name="privacy"),
        utility=SectionResult.from_dict(sections["utility"], expected_name="utility"),
        coverage=SectionResult.from_dict(sections["coverage"], expected_name="coverage"),
        metrics=CoverageMetrics.from_dict(data["metrics"]),
        issues=tuple(IssueRef.from_dict(item) for item in raw_issues),
        issue_count=data["issue_count"],
        limited=data["limited"],
        synthetic_demo=data["synthetic_demo"],
        query_summary=data.get("query_summary"),
        extensions=data.get("extensions", _NO_EXTENSIONS),
    )
    _require_strict_int(data["exit_code"], minimum=0, maximum=3, code="invalid_exit_code")
    if data["exit_code"] != int(report.exit_code):
        raise ContractError("inconsistent_exit_code")
    return report


# ---------------------------------------------------------------------------
# Canonical public contract examples (shared by parser, renderer, verifier)
# ---------------------------------------------------------------------------


def _public_example(
    profile: str,
    question: str,
    records: tuple[ShareRecord, ...],
    *,
    utility_code: str,
    coverage_code: str,
) -> Mapping[str, Any]:
    header = ShareHeader(profile=profile, question=question, synthetic_demo=True)
    count = len(records)
    report = AuditReport(
        mode="audit",
        profile=profile,
        privacy=SectionResult("privacy", SectionStatus.PASS, ("zero_residuals",), checked_count=count),
        utility=SectionResult("utility", SectionStatus.PASS, (utility_code,), checked_count=1),
        coverage=SectionResult("coverage", SectionStatus.PASS, (coverage_code,), checked_count=count),
        metrics=CoverageMetrics(
            source_count=1,
            parsed_records=count,
            effective_entities=1,
            comparable_links=0,
            uncovered_segments=0,
            applicable_queries=1,
        ),
        synthetic_demo=True,
    )
    return MappingProxyType({
        "header": header,
        "records": records,
        "candidate_markdown": serialize_candidate(header, records, envelope_format=EnvelopeFormat.MARKDOWN),
        "candidate_jsonl": serialize_candidate(header, records, envelope_format=EnvelopeFormat.JSONL),
        "report": report,
    })


def public_contract_examples() -> Mapping[str, Mapping[str, Any]]:
    """Return synthetic request and traceback examples with no raw values or mappings."""
    request_records = (
        ShareRecord(
            source=1,
            record=1,
            kind=RecordKind.REQUEST_RECORD,
            fields={
                "request": "REQ_EX_01",
                "status": 504,
                "event": "TimeoutError",
                "line": 42,
                "authorization": "[REMOVED]",
            },
        ),
    )
    traceback_records = (
        ShareRecord(
            source=1,
            record=1,
            kind=RecordKind.TRACEBACK_FRAME,
            fields={
                "chain_index": 0,
                "frame_index": 1,
                "file": "client.py",
                "file_id": "FILE_01",
                "line": 42,
                "function": "fetch_order",
            },
        ),
        ShareRecord(
            source=1,
            record=2,
            kind=RecordKind.TRACEBACK_EXCEPTION,
            fields={
                "chain_index": 0,
                "relation": "primary",
                "exception_type": "TimeoutError",
                "message": "[REMOVED]",
            },
        ),
    )
    return MappingProxyType({
        "single_request": _public_example(
            "request",
            "Which application event matches status 504?",
            request_records,
            utility_code="diagnostic_fields_preserved",
            coverage_code="full_coverage",
        ),
        "single_traceback": _public_example(
            "traceback",
            "Why did the terminal exception occur on this call chain?",
            traceback_records,
            utility_code="traceback_chain_preserved",
            coverage_code="cross_file_not_applicable",
        ),
    })
