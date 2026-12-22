"""Offline third-party comparison adapter and independent scorer (V2-06-08).

Design invariants:
- Never downloads packages, installs external tools, or makes network requests.
- Evaluates third-party candidates (either adapted structured JSONL or raw
  plain-text outputs) strictly through TraceVeil's independent ``audit_candidate``
  verification path without touching generators or mapping tables.
- Separates comparable candidates from unsupported/unalignable candidates.
- Strictly segregates ``stub_fixture`` / ``handwritten_synthetic`` /
  ``user_supplied_candidate`` results from ``measured_local_tool`` results;
  never declares external comparison completed when no real licensed local
  tool run exists.
"""

from __future__ import annotations

from dataclasses import dataclass, replace
import hashlib
import importlib.metadata
import importlib.util
import json
import os
from pathlib import Path, PureWindowsPath
import re
import shutil
import stat
from typing import Any, Mapping, Sequence
from types import MappingProxyType

from .contracts import (
    SHARE_FORMAT,
    EnvelopeFormat,
    InputKind,
    QueryKind,
    ContractError,
    RecordKind,
    LocalDiagnosticQuery,
    ShareHeader,
    ShareRecord,
    Source,
    validate_source_batch,
    serialize_candidate,
)
from .service import audit_candidate

ALLOWED_EVIDENCE_SOURCES: frozenset[str] = frozenset(
    {
        "stub_fixture",
        "handwritten_synthetic",
        "user_supplied_candidate",
        "measured_local_tool",
    }
)


class ThirdPartyAdapterError(ValueError):
    """Fixed-code error for third-party comparison adapter."""

    def __init__(self, code: str) -> None:
        self.code = code
        super().__init__(code)


@dataclass(frozen=True, slots=True)
class ExternalCandidateEntry:
    """One external tool output paired with original synthetic sources."""

    candidate_id: str
    sources: tuple[Source, ...]
    profile: str
    raw_candidate_bytes: bytes
    comparable_format: bool
    allowed_basenames: tuple[str, ...] = ()
    source_scopes: Mapping[int, str] | None = None
    query: LocalDiagnosticQuery | None = None
    external_mapping: str = "auto"


def probe_local_tool(executable_name: str) -> dict[str, Any]:
    """Read-only check whether a licensed local CLI tool exists on PATH."""
    found = shutil.which(executable_name)
    return {
        "tool_name": executable_name,
        "available_locally": found is not None,
        "status": "available" if found is not None else "missing_local_tool",
    }


def adapt_jsonl_outputs_to_share_bytes(
    source_outputs: Sequence[str],
    *,
    profile: str = "request",
    question: str = "",
) -> bytes:
    """Adapt third-party redacted JSONL source texts into traceveil-share-v1 JSONL bytes."""
    records: list[ShareRecord] = []
    for src_idx, raw_src in enumerate(source_outputs, 1):
        for rec_idx, line in enumerate(raw_src.splitlines(), 1):
            if not line.strip():
                continue
            obj = json.loads(line)
            if type(obj) is not dict:
                raise ThirdPartyAdapterError("external_record_not_object")
            fields: dict[str, Any] = {}
            for rk in ("request_id", "req", "request"):
                if rk in obj and obj[rk] not in ("", None):
                    fields["request"] = obj[rk]
                    break
            if "status" in obj:
                fields["status"] = obj["status"]
            if "event" in obj:
                fields["event"] = obj["event"]
            if "line" in obj:
                fields["line"] = obj["line"]
            if "authorization" in obj:
                val = obj["authorization"]
                fields["authorization"] = "[REMOVED]" if str(val).strip().lower() in {"[removed]", "[redacted]", "<redacted>", "***"} else str(val)
            if "file" in obj and type(obj["file"]) is str:
                fields["file"] = obj["file"]
                fields["file_id"] = obj.get("file_id", obj["file"])
            kind = (
                RecordKind.REQUEST_GATEWAY
                if "status" in fields and "event" not in fields
                else RecordKind.REQUEST_APP
            )
            records.append(ShareRecord(source=src_idx, record=rec_idx, kind=kind, fields=fields))
    if not records:
        raise ThirdPartyAdapterError("empty_adapted_records")
    header = ShareHeader(format=SHARE_FORMAT, version=1, profile=profile, question=question)
    return serialize_candidate(header, tuple(records), envelope_format=EnvelopeFormat.JSONL).payload_bytes


def score_third_party_candidates(
    entries: Sequence[ExternalCandidateEntry],
    *,
    tool_name: str,
    tool_version: str | None,
    tool_settings: Mapping[str, Any] | None = None,
    evidence_source: str = "stub_fixture",
) -> dict[str, Any]:
    """Independently score external candidates, keeping comparable vs unsupported and stub vs real isolated."""
    if evidence_source not in ALLOWED_EVIDENCE_SOURCES:
        raise ThirdPartyAdapterError("invalid_evidence_source")
    if evidence_source == "measured_local_tool" and (not tool_version or not str(tool_version).strip()):
        raise ThirdPartyAdapterError("missing_measured_tool_version")

    comparable_count = 0
    unsupported_count = 0
    comparable_exits = {"0": 0, "1": 0, "2": 0, "3": 0}
    unsupported_exits = {"0": 0, "1": 0, "2": 0, "3": 0}
    item_summaries: list[dict[str, Any]] = []

    for entry in entries:
        outcome = audit_candidate(
            entry.sources,
            entry.raw_candidate_bytes,
            profile=entry.profile,
            allowed_basenames=entry.allowed_basenames,
            source_scopes=entry.source_scopes,
            query=entry.query,
            external_mapping=entry.external_mapping,
            evidence_source=evidence_source,
        )
        code = int(outcome.exit_code)
        if entry.comparable_format:
            comparable_count += 1
            comparable_exits[str(code)] = comparable_exits.get(str(code), 0) + 1
        else:
            unsupported_count += 1
            unsupported_exits[str(code)] = unsupported_exits.get(str(code), 0) + 1
        item_summaries.append(
            {
                "candidate_id": entry.candidate_id,
                "comparable_format": entry.comparable_format,
                "exit_code": code,
                "privacy_status": str(outcome.report.privacy.status),
                "utility_status": str(outcome.report.utility.status),
                "coverage_status": str(outcome.report.coverage.status),
                "parser_metadata": outcome.parsed_candidate.to_public_dict(),
                "raw_candidate_sha256": outcome.parsed_candidate.raw_sha256,
                "mapping_version": outcome.parsed_candidate.mapping_version,
                "mapped_candidate_sha256": outcome.parsed_candidate.mapped_sha256,
                "external_mapped": outcome.parsed_candidate.external_mapped,
            }
        )

    # Only a real local tool run with comparable output is measured evidence.
    # Handwritten fixtures stay pending even when their parser and audit results
    # are otherwise clean.
    is_measured = evidence_source == "measured_local_tool" and comparable_count > 0
    return {
        "format": "traceveil-v2-third-party-v1",
        "version": 1,
        "tool_name": tool_name,
        "tool_version": tool_version if tool_version else "unverified",
        "tool_settings": dict(tool_settings or {}),
        "evidence_source": evidence_source,
        "external_comparison_completed": is_measured,
        "status": "measured_complete" if is_measured else "pending_real_tool_run",
        "total_candidates": len(entries),
        "comparable_count": comparable_count,
        "unsupported_count": unsupported_count,
        "comparable_exits": comparable_exits,
        "unsupported_exits": unsupported_exits,
        "items": item_summaries,
    }


# These declarations describe an offline configuration. They do not assert that
# Presidio, a language model, or any third-party program has been executed.
DEFAULT_OFFLINE_RULE_SETTINGS = MappingProxyType({
    "configuration": "offline_rule_based_v1",
    "network_enabled": False,
    "model_downloads": False,
    "rules": ("email", "ip_address", "credential_key_value"),
})
_CAPABILITY_DIFFERENCES = (
    ("single_text_entity_and_secret_masking", "available_with_configured_rules"),
    ("cross_file_deterministic_scoped_aliases", "not_provided_by_generic_masking"),
    ("traceveil_share_envelope", "requires_external_format_mapping"),
    ("python_exception_chain_and_authorized_missing_modules", "not_provided_by_generic_masking"),
    ("independent_final_byte_bijection_verification", "provided_by_comparison_auditor"),
)
_JUDGING_RULES = (
    "same_original_bytes_for_all_streams",
    "confirmed_privacy_failure_overrides_review",
    "audit_original_bytes_before_mapping",
    "audit_serialized_mapped_bytes_independently",
    "unsupported_excluded_from_tool_failure_count",
    "empty_output_denied_zero_residual_credit",
    "query_and_coverage_required_for_usable_output",
    "simulations_are_not_real_tool_measurements",
)
_KNOWN_PYTHON_TOOLS = {
    "microsoft_presidio": ("presidio_analyzer", "presidio-analyzer"),
    "presidio_anonymizer": ("presidio_anonymizer", "presidio-anonymizer"),
}
_SHA256_RE = re.compile(r"[0-9a-f]{64}")
_VERSION_RE = re.compile(r"[0-9]+(?:\.[0-9]+){0,5}(?:(?:a|b|rc|post|dev)[0-9]+)?")
MAX_COMPARISON_FILE_BYTES = 8 * 1024 * 1024


def _canonical_bytes(value: Any) -> bytes:
    encoded = None
    try:
        encoded = json.dumps(
            value, ensure_ascii=True, sort_keys=True, separators=(",", ":"), allow_nan=False
        ).encode("ascii")
    except (TypeError, ValueError, RecursionError, UnicodeError):
        pass
    if encoded is None:
        raise ThirdPartyAdapterError("invalid_comparison_metadata")
    return encoded


def _require_offline_settings(value: Any) -> None:
    if isinstance(value, Mapping):
        for key, item in value.items():
            key_text = str(key).lower()
            if any(token in key_text for token in ("network", "internet", "download", "install")):
                if item not in (False, None, "disabled", "none"):
                    raise ThirdPartyAdapterError("offline_settings_required")
            _require_offline_settings(item)
    elif type(value) in (list, tuple):
        for item in value:
            _require_offline_settings(item)


def _digest(value: bytes) -> str:
    return hashlib.sha256(value).hexdigest()


def _safe_tool_name(name: str) -> str:
    return name if name in _KNOWN_PYTHON_TOOLS else "external_local_tool"


def probe_local_python_tool(tool_name: str) -> dict[str, Any]:
    """Inspect installation metadata without importing or executing a tool."""
    if type(tool_name) is not str or not re.fullmatch(r"[A-Za-z][A-Za-z0-9_-]{0,63}", tool_name):
        raise ThirdPartyAdapterError("invalid_tool_name")
    names = _KNOWN_PYTHON_TOOLS.get(tool_name)
    available = False
    version = "not_installed"
    if names is not None:
        module_name, distribution = names
        try:
            found = importlib.util.find_spec(module_name) is not None
            detected = importlib.metadata.version(distribution)
            available = found and _VERSION_RE.fullmatch(detected) is not None
            if available:
                version = detected
        except (ImportError, ValueError, AttributeError, OSError):
            pass
    else:
        # which() is a read-only existence probe. Its path never enters a report.
        try:
            available = shutil.which(tool_name) is not None
        except (OSError, ValueError):
            pass
        version = "untested" if available else "not_installed"
    return {
        "tool_name": _safe_tool_name(tool_name),
        "available_locally": available,
        "tool_version": version,
        "real_result_status": "untested",
        "execution_verified": False,
        "configuration": "offline_rule_based_v1",
        "network_used": False,
        "packages_installed": False,
    }


def probe_presidio_offline() -> dict[str, Any]:
    return probe_local_python_tool("microsoft_presidio")


def read_local_comparison_file(
    path: str | Path, *, max_bytes: int = MAX_COMPARISON_FILE_BYTES
) -> bytes:
    """Read an explicitly selected regular local file, rejecting redirected paths."""
    if not isinstance(path, (str, Path)) or not str(path):
        raise ThirdPartyAdapterError("invalid_local_input_path")
    if type(max_bytes) is not int or not 0 < max_bytes <= MAX_COMPARISON_FILE_BYTES:
        raise ThirdPartyAdapterError("invalid_comparison_file_limit")
    raw_path = str(path)
    if raw_path.startswith(("\\\\", "//")) or PureWindowsPath(raw_path).drive.startswith("\\\\"):
        raise ThirdPartyAdapterError("nonlocal_input_forbidden")
    result = None
    error = "local_input_unreadable"
    try:
        selected = Path(path).absolute()
        if os.name == "nt":
            import ctypes

            if ctypes.windll.kernel32.GetDriveTypeW(str(selected.anchor)) == 4:
                raise ThirdPartyAdapterError("nonlocal_input_forbidden")
        for component in (selected, *selected.parents):
            info = component.lstat()
            if stat.S_ISLNK(info.st_mode) or getattr(info, "st_file_attributes", 0) & 0x400:
                raise ThirdPartyAdapterError("symlink_input_forbidden")
        before = selected.stat()
        if not stat.S_ISREG(before.st_mode):
            raise ThirdPartyAdapterError("local_input_not_regular_file")
        if before.st_size > max_bytes:
            raise ThirdPartyAdapterError("comparison_file_too_large")
        with selected.open("rb") as stream:
            opened = os.fstat(stream.fileno())
            if (opened.st_dev, opened.st_ino) != (before.st_dev, before.st_ino):
                raise ThirdPartyAdapterError("local_input_changed")
            result = stream.read(max_bytes + 1)
        if len(result) > max_bytes:
            raise ThirdPartyAdapterError("comparison_file_too_large")
        after = selected.lstat()
        if (after.st_dev, after.st_ino, after.st_size, after.st_mtime_ns) != (
            before.st_dev, before.st_ino, before.st_size, before.st_mtime_ns
        ):
            raise ThirdPartyAdapterError("local_input_changed")
    except ThirdPartyAdapterError:
        raise
    except (OSError, ValueError, TypeError):
        result = None
    if result is None:
        raise ThirdPartyAdapterError(error)
    return result


def load_comparison_sources(paths: Sequence[str | Path], *, kind: InputKind) -> tuple[Source, ...]:
    from .contracts import MAX_SOURCES, MAX_TOTAL_INPUT_BYTES, SourceOrigin, MAX_LINE_BYTES

    selected = tuple(paths)
    if not selected or len(selected) > MAX_SOURCES or not isinstance(kind, InputKind):
        raise ThirdPartyAdapterError("invalid_comparison_sources")
    sources = []
    total = 0
    for index, path in enumerate(selected, 1):
        raw = read_local_comparison_file(path)
        total += len(raw)
        if total > MAX_TOTAL_INPUT_BYTES:
            raise ThirdPartyAdapterError("comparison_file_too_large")
        text = None
        try:
            text = raw.decode("utf-8")
        except UnicodeError:
            pass
        if text is None:
            raise ThirdPartyAdapterError("invalid_comparison_utf8")
        lines = raw.splitlines(keepends=True)
        if any(len(line) > MAX_LINE_BYTES for line in lines):
            raise ThirdPartyAdapterError("comparison_line_too_large")
        sources.append(Source(index, SourceOrigin.FILE, kind, f"source-{index}", text, raw, len(lines)))
    return tuple(sources)


def load_public_case504_sources() -> tuple[Source, ...]:
    directory = Path(__file__).with_name("data") / "case504"
    return load_comparison_sources(
        (directory / "gateway.jsonl", directory / "app.jsonl"), kind=InputKind.REQUEST_JSONL
    )


def _input_digests(sources: Sequence[Source]) -> tuple[str, ...]:
    from .contracts import MAX_SOURCES, MAX_TOTAL_INPUT_BYTES

    if type(sources) not in (tuple, list) or not sources or len(sources) > MAX_SOURCES:
        raise ThirdPartyAdapterError("invalid_comparison_sources")
    for index, source in enumerate(sources, 1):
        if not isinstance(source, Source) or source.source_id != index:
            raise ThirdPartyAdapterError("invalid_comparison_sources")
        if source.raw_text.encode("utf-8") != source.raw_bytes:
            raise ThirdPartyAdapterError("comparison_input_mismatch")
    if sum(len(source.raw_bytes) for source in sources) > MAX_TOTAL_INPUT_BYTES:
        raise ThirdPartyAdapterError("comparison_file_too_large")
    return tuple(_digest(source.raw_bytes) for source in sources)


def _normalize_comparison_sources(sources: Sequence[Source]) -> tuple[Source, ...]:
    """Rebuild derived line counts for the comparison-only input boundary.

    Third-party comparison accepts caller-constructed ``Source`` objects and
    historically treated ``line_count`` as derived metadata.  Keep the strict
    public prepare/audit boundary intact while deriving this one field from the
    already-bound raw bytes before the comparison path invokes it.  Byte/text
    coherence, positions, size, and line-length limits still go through the
    shared validator below.
    """
    if type(sources) not in (tuple, list):
        raise ThirdPartyAdapterError("invalid_comparison_sources")
    normalized: list[Source] = []
    for index, source in enumerate(sources, 1):
        if not isinstance(source, Source) or source.source_id != index:
            raise ThirdPartyAdapterError("invalid_comparison_sources")
        try:
            if source.raw_text.encode("utf-8") != source.raw_bytes:
                raise ThirdPartyAdapterError("comparison_input_mismatch")
            line_count = len(source.raw_bytes.splitlines(keepends=True))
            normalized.append(replace(source, line_count=line_count))
        except UnicodeError:
            raise ThirdPartyAdapterError("comparison_input_mismatch") from None
    try:
        return validate_source_batch(tuple(normalized))
    except ContractError as exc:
        raise ThirdPartyAdapterError(str(exc)) from None


def _query_for_sources(sources: Sequence[Source], query: LocalDiagnosticQuery | None) -> LocalDiagnosticQuery:
    if query is not None:
        if not isinstance(query, LocalDiagnosticQuery):
            raise ThirdPartyAdapterError("invalid_comparison_query")
        return query
    if all(source.declared_kind is InputKind.REQUEST_JSONL for source in sources):
        return LocalDiagnosticQuery(QueryKind.HTTP_STATUS, status_filter=504)
    return LocalDiagnosticQuery()


def _profile_for_sources(sources: Sequence[Source]) -> str:
    kinds = {source.declared_kind for source in sources}
    if kinds == {InputKind.REQUEST_JSONL}:
        return "request"
    if kinds == {InputKind.PYTHON_TRACEBACK}:
        return "traceback"
    if kinds and kinds <= {InputKind.TERMINAL_TEXT, InputKind.UNKNOWN}:
        return "terminal"
    raise ThirdPartyAdapterError("unsupported_comparison_profile")


@dataclass(frozen=True, slots=True)
class ThirdPartyComparisonProtocol:
    """Immutable preregistration of input identity, offline settings and judging rules."""

    input_sha256s: tuple[str, ...]
    input_kinds: tuple[str, ...]
    split: str
    tool_name: str
    tool_version: str
    tool_settings_sha256: str
    query_sha256: str
    query_kind: str
    status_filter: int | None
    allowed_module_count: int
    scope_settings_sha256: str
    settings_profile: str = "offline_rule_based_v1"

    def __post_init__(self) -> None:
        if self.split == "frozen":
            raise ThirdPartyAdapterError("frozen_split_forbidden")
        if self.split not in {"dev", "validation"}:
            raise ThirdPartyAdapterError("invalid_comparison_split")
        hashes = (*self.input_sha256s, self.tool_settings_sha256, self.query_sha256, self.scope_settings_sha256)
        if not self.input_sha256s or len(self.input_sha256s) != len(self.input_kinds) or any(
            type(value) is not str or _SHA256_RE.fullmatch(value) is None for value in hashes
        ):
            raise ThirdPartyAdapterError("invalid_comparison_protocol")
        if (
            any(kind not in {str(item) for item in InputKind} for kind in self.input_kinds)
            or type(self.tool_name) is not str
            or not re.fullmatch(r"[A-Za-z][A-Za-z0-9_-]{0,63}", self.tool_name)
            or type(self.tool_version) is not str
            or (self.tool_version != "untested" and _VERSION_RE.fullmatch(self.tool_version) is None)
            or self.query_kind not in {"default", "http_status", "missing_module"}
            or (self.status_filter is not None and type(self.status_filter) is not int)
            or type(self.allowed_module_count) is not int
            or self.allowed_module_count < 0
            or self.settings_profile not in {"offline_rule_based_v1", "caller_supplied_offline_settings"}
        ):
            raise ThirdPartyAdapterError("invalid_comparison_protocol")

    def _identity(self) -> dict[str, Any]:
        return {
            "input_sha256s": list(self.input_sha256s),
            "input_kinds": list(self.input_kinds),
            "split": self.split,
            "tool_name": self.tool_name,
            "tool_version": self.tool_version,
            "tool_settings_sha256": self.tool_settings_sha256,
            "settings_profile": self.settings_profile,
            "query_sha256": self.query_sha256,
            "scope_settings_sha256": self.scope_settings_sha256,
            "judging_rules": list(_JUDGING_RULES),
        }

    @property
    def protocol_sha256(self) -> str:
        return _digest(_canonical_bytes(self._identity()))

    def to_public_dict(self) -> dict[str, Any]:
        return {
            **self._identity(),
            "format": "traceveil-third-party-protocol-v1",
            "version": 1,
            "protocol_sha256": self.protocol_sha256,
            "tool_name": _safe_tool_name(self.tool_name),
            "tool_version": self.tool_version if _VERSION_RE.fullmatch(self.tool_version) else "untested",
            "configuration": "offline_rule_based_v1",
            "configuration_executed": False,
            "offline_configuration": (
                {"network_enabled": False, "model_downloads": False, "rules": ["email", "ip_address", "credential_key_value"]}
                if self.settings_profile == "offline_rule_based_v1"
                else {"network_enabled": False, "model_downloads": False, "settings_sha256": self.tool_settings_sha256}
            ),
            "query": {
                "kind": self.query_kind,
                "status": self.status_filter,
                "allowed_module_count": self.allowed_module_count,
            },
            "capability_differences": dict(_CAPABILITY_DIFFERENCES),
        }


def register_comparison_protocol(
    sources: Sequence[Source], *, split: str = "dev", tool_name: str = "microsoft_presidio",
    tool_version: str | None = None, tool_settings: Mapping[str, Any] | None = None,
    query: LocalDiagnosticQuery | None = None, source_scopes: Mapping[int, str] | None = None,
    allowed_basenames: Sequence[str] = (), evidence_source: str = "stub_fixture",
    local_tool_metadata: Mapping[str, Any] | None = None,
) -> ThirdPartyComparisonProtocol:
    if type(sources) not in (tuple, list):
        raise ThirdPartyAdapterError("invalid_comparison_sources")
    if split == "frozen":
        raise ThirdPartyAdapterError("frozen_split_forbidden")
    if split not in {"dev", "validation"}:
        raise ThirdPartyAdapterError("invalid_comparison_split")
    if type(tool_name) is not str or not re.fullmatch(r"[A-Za-z][A-Za-z0-9_-]{0,63}", tool_name):
        raise ThirdPartyAdapterError("invalid_tool_name")
    if tool_version is not None and (type(tool_version) is not str or not tool_version.strip()):
        raise ThirdPartyAdapterError("invalid_tool_version")
    if tool_settings is not None and not isinstance(tool_settings, Mapping):
        raise ThirdPartyAdapterError("invalid_tool_settings")
    if source_scopes is not None and not isinstance(source_scopes, Mapping):
        raise ThirdPartyAdapterError("invalid_comparison_scope")
    if source_scopes is not None and any(
        type(key) is not int or type(value) is not str or not value for key, value in source_scopes.items()
    ):
        raise ThirdPartyAdapterError("invalid_comparison_scope")
    if type(allowed_basenames) not in (tuple, list) or any(type(item) is not str for item in allowed_basenames):
        raise ThirdPartyAdapterError("invalid_allowed_basenames")
    if evidence_source not in ALLOWED_EVIDENCE_SOURCES:
        raise ThirdPartyAdapterError("invalid_evidence_source")
    settings_obj = dict(tool_settings) if tool_settings is not None else dict(DEFAULT_OFFLINE_RULE_SETTINGS)
    _require_offline_settings(settings_obj)
    chosen_query = _query_for_sources(sources, query)
    query_data = {**chosen_query.to_public_summary(), "modules": sorted(chosen_query.allowed_modules)}
    chosen_scopes = source_scopes or {index: "shared" for index in range(1, len(sources) + 1)}
    scopes = [[key, value] for key, value in sorted(chosen_scopes.items())]
    protocol_tool_version = "untested"
    if evidence_source == "measured_local_tool":
        _measured_metadata(
            tool_name=tool_name, tool_version=tool_version, tool_settings=tool_settings,
            local_tool_metadata=local_tool_metadata,
        )
        protocol_tool_version = str(tool_version)
    return ThirdPartyComparisonProtocol(
        _input_digests(sources), tuple(str(source.declared_kind) for source in sources), split,
        tool_name, protocol_tool_version,
        _digest(_canonical_bytes(settings_obj)),
        _digest(_canonical_bytes(query_data)), str(chosen_query.kind), chosen_query.status_filter,
        len(chosen_query.allowed_modules),
        _digest(_canonical_bytes({"source_scopes": scopes, "allowed_basenames": sorted(allowed_basenames)})),
        "offline_rule_based_v1" if tool_settings is None else "caller_supplied_offline_settings",
    )


def _privacy_summary(section: Any) -> dict[str, Any]:
    status = str(section.status).upper()
    return {"status": "REVIEW" if status in {"ERROR", "NA"} else status, "reason_codes": list(section.reason_codes)}

def _empty_external_output(raw: bytes, parsed: Any) -> bool:
    if not raw.strip():
        return True
    if parsed.header is not None and not parsed.records:
        return True
    obj = None
    try:
        obj = json.loads(raw)
    except (ValueError, UnicodeError, RecursionError):
        pass
    if obj == [] or obj == {}:
        return True
    if type(obj) is dict:
        if "records" in obj and obj["records"] == []:
            return True
        if type(obj.get("sources")) is list:
            return all(
                type(source) is dict and source.get("records") == []
                for source in obj["sources"]
            )
    return False


def _mapped_payload(parsed: Any, profile: str) -> bytes | None:
    if not parsed.records:
        return None
    payload = None
    try:
        records = tuple(
            ShareRecord(source=record.source, record=record.record, kind=RecordKind(record.kind), fields=record.fields)
            for record in parsed.records
        )
        header = ShareHeader(format=SHARE_FORMAT, version=1, profile=profile, question=parsed.question or "")
        payload = serialize_candidate(header, records, envelope_format=EnvelopeFormat.JSONL).payload_bytes
    except (ValueError, TypeError):
        pass
    return payload


def _score_comparison_entry(entry: ExternalCandidateEntry, index: int, evidence_source: str) -> dict[str, Any]:
    if type(entry.raw_candidate_bytes) is not bytes:
        raise ThirdPartyAdapterError("invalid_external_output")
    if len(entry.raw_candidate_bytes) > MAX_COMPARISON_FILE_BYTES:
        raise ThirdPartyAdapterError("comparison_file_too_large")
    # This first independent audit consumes the untouched original bytes. Its
    # privacy verifier also examines JSON decoding and recognized field values.
    original = audit_candidate(
        entry.sources, entry.raw_candidate_bytes, profile=entry.profile, query=entry.query,
        source_scopes=entry.source_scopes, allowed_basenames=entry.allowed_basenames,
        external_mapping=entry.external_mapping, evidence_source=evidence_source,
    )
    parsed = original.parsed_candidate
    empty = _empty_external_output(entry.raw_candidate_bytes, parsed)
    pre = _privacy_summary(original.report.privacy)
    mapped = None if empty else _mapped_payload(parsed, entry.profile)
    post_audit = None
    post = {"status": "REVIEW", "reason_codes": ["external_output_unconvertible"]}
    if mapped is not None:
        post_audit = audit_candidate(
            entry.sources, mapped, profile=entry.profile, query=entry.query,
            source_scopes=entry.source_scopes, allowed_basenames=entry.allowed_basenames,
            external_mapping="none", evidence_source=evidence_source,
        )
        post = _privacy_summary(post_audit.report.privacy)
    if empty:
        # Empty outputs are always rejected at both privacy stages.
        if pre["status"] != "FAIL":
            pre = {"status": "REJECTED_EMPTY", "reason_codes": ["empty_external_output"]}
        else:
            pre = {"status": "FAIL", "reason_codes": list(dict.fromkeys(pre["reason_codes"] + ["empty_external_output"]))}
        post = {"status": "REJECTED_EMPTY", "reason_codes": ["empty_external_output"]}
    comparable = bool(
        not empty and entry.comparable_format and mapped is not None
        and str(parsed.status).upper() == "PASS" and parsed.records
        and not parsed.missing_positions and not parsed.unexpected_positions
        and len(parsed.aligned_positions) == len(parsed.records)
    )
    privacy_failed = pre["status"] == "FAIL" or post["status"] == "FAIL"
    utility = post_audit.report.utility if post_audit is not None else original.report.utility
    coverage = post_audit.report.coverage if post_audit is not None else original.report.coverage
    evaluated_report = post_audit.report if post_audit is not None else original.report
    query_summary = dict(evaluated_report.query_summary or {})
    code = 1 if privacy_failed else 3
    if comparable and not privacy_failed and post_audit is not None:
        # Preserve the original parser/coverage verdict so canonicalization
        # cannot repair a missing, duplicated or self-asserted external record.
        codes = (int(original.exit_code), int(post_audit.exit_code))
        code = 1 if 1 in codes else 3 if any(value in {2, 3} for value in codes) else 0
    if empty:
        classification = "empty_output"
    elif not comparable:
        classification = "unconvertible_unsupported"
    elif pre["status"] == "FAIL" and post["status"] != "FAIL":
        classification = "extra_field_raw_leak"
    else:
        classification = "supported_comparable"
    privacy_status = "FAIL" if privacy_failed else (
        "PASS" if comparable and pre["status"] == post["status"] == "PASS" else "REVIEW"
    )
    zero_credit = comparable and privacy_status == "PASS" and not empty
    query_pass = str(utility.status).lower() == "pass" and str(coverage.status).lower() == "pass"
    if query_summary.get("kind") in {"http_status", "missing_module"}:
        query_answered = (
            query_pass
            and query_summary.get("matched_count", 0) > 0
            and query_summary.get("missing_match_count", 0) == 0
        )
    else:
        query_answered = comparable and query_pass
    return {
        "candidate_id": f"external-{index}",
        "case_classification": classification,
        "evidence_source": evidence_source,
        "real_tool_execution_claimed": evidence_source == "measured_local_tool",
        "raw_output_sha256": _digest(entry.raw_candidate_bytes),
        "mapped_output_sha256": _digest(mapped) if mapped is not None and not empty else None,
        "parser_mapped_records_sha256": parsed.mapped_sha256,
        "mapping_version": (parsed.mapping_version or "none") if mapped is not None else "none",
        "pre_normalization_privacy": pre,
        "post_normalization_privacy": post,
        "privacy_verdicts_agree": pre["status"] == post["status"],
        "raw_leak_masked_by_mapping": pre["status"] == "FAIL" and post["status"] == "PASS",
        "exit_code": code,
        "privacy_status": privacy_status,
        "utility_status": str(utility.status),
        "coverage_status": str(coverage.status),
        "query_answered": comparable and query_answered,
        "comparable_format": comparable,
        "declared_comparable_format": bool(entry.comparable_format),
        "is_tool_failure": comparable and code == 1,
        "capability_gap_reason": None if comparable else (
            "empty_external_output" if empty else "external_format_or_alignment_unsupported"
        ),
        "empty_output": empty,
        "zero_residual_credit_denied": not comparable or empty,
        "counted_as_zero_residual": zero_credit,
        "reason_codes": list(dict.fromkeys(
            (["empty_external_output"] if empty and pre["status"] != "FAIL" else pre["reason_codes"])
            + (["external_format_or_alignment_unsupported"] if not empty and not comparable else [])
            + ([] if empty else post["reason_codes"])
            + ([] if empty else list(utility.reason_codes))
        )) if (privacy_status == "PASS" and comparable and not empty) else list(dict.fromkeys(
            code for code in (
                (["empty_external_output"] if empty and pre["status"] != "FAIL" else pre["reason_codes"])
                + (["external_format_or_alignment_unsupported"] if not empty and not comparable else [])
                + ([] if empty else post["reason_codes"])
                + ([] if empty else list(utility.reason_codes))
            ) if code != "zero_residuals"
        )),
    }


def _case504_ground_truth(sources: Sequence[Source]) -> Any:
    from .bench_spec import BENCH_MANIFEST_VERSION, GroundTruthCase, GroundTruthSpan

    truth_path = Path(__file__).with_name("data") / "case504" / "ground_truth.json"
    truth = None
    try:
        truth = json.loads(truth_path.read_text(encoding="utf-8"))
    except (OSError, ValueError, UnicodeError):
        pass
    if type(truth) is not dict or truth.get("synthetic") is not True:
        raise ThirdPartyAdapterError("public_case_ground_truth_unavailable")
    categories = {"request_identifier": "request_id", "credential": "credential"}
    spans = []
    for annotation in truth.get("annotations", []):
        if type(annotation) is not dict or annotation.get("category") not in categories:
            continue
        source_number = annotation.get("source")
        value = annotation.get("value")
        if type(source_number) is not int or not 1 <= source_number <= len(sources) or type(value) is not str:
            continue
        serialized_inner = json.dumps(value, ensure_ascii=True)[1:-1]
        start = sources[source_number - 1].raw_text.find(serialized_inner)
        if start < 0:
            continue
        spans.append(GroundTruthSpan(source_number, start, start + len(serialized_inner), categories[annotation["category"]]))
    path_annotation = next(
        (item for item in truth.get("annotations", []) if type(item) is dict and item.get("category") == "local_path"),
        None,
    )
    if path_annotation is not None:
        source_number = path_annotation.get("source")
        value = path_annotation.get("value")
        if type(source_number) is int and type(value) is str and 1 <= source_number <= len(sources):
            serialized_inner = json.dumps(value, ensure_ascii=True)[1:-1]
            start = sources[source_number - 1].raw_text.find(serialized_inner)
            basename = value.replace("\\", "/").rsplit("/", 1)[-1]
            prefix_len = len(value) - len(basename)
            if start >= 0 and prefix_len > 0 and basename:
                spans.append(GroundTruthSpan(source_number, start, start + prefix_len, "path_prefix"))
                spans.append(GroundTruthSpan(source_number, start + prefix_len, start + len(serialized_inner), "filename"))
    if len(sources) != 2 or any(source.declared_kind is not InputKind.REQUEST_JSONL for source in sources):
        raise ThirdPartyAdapterError("public_case_ground_truth_mismatch")
    return GroundTruthCase(
        case_id="case504-public",
        family_id="case504-public",
        split="dev",
        category="request",
        version=BENCH_MANIFEST_VERSION,
        seed=504,
        sources=tuple(source.raw_text for source in sources),
        sensitive_spans=tuple(sorted(spans, key=lambda item: (item.source, item.start, item.end))),
        preserved_fields=("status", "event", "line"),
        applicable_queries=("http_status_504",),
        expected_answers=(("G1", "A1", "TimeoutError", 42),),
        expected_exit_code=0,
        synthetic=True,
    )


def _baseline_candidate(sources_as_text: Sequence[str], *, profile: str, question: str = "") -> bytes:
    if profile == "request":
        try:
            return adapt_jsonl_outputs_to_share_bytes(sources_as_text, profile=profile, question=question)
        except ContractError as error:
            if error.code != "unsafe_credential_field":
                raise
            sanitized = []
            for source_text in sources_as_text:
                rows = []
                for line in source_text.splitlines():
                    if not line.strip():
                        rows.append(line)
                        continue
                    row = json.loads(line)
                    if type(row) is not dict or "authorization" not in row:
                        rows.append(line)
                        continue
                    row["authorization"] = "[REMOVED]"
                    rows.append(json.dumps(row, ensure_ascii=True, separators=(",", ":")))
                sanitized.append("\n".join(rows) + ("\n" if source_text.endswith(("\n", "\r")) else ""))
            return adapt_jsonl_outputs_to_share_bytes(sanitized, profile=profile, question=question)
    if profile == "traceback":
        from .adapter_traceback import parse_python_traceback
        from .ingest import paste_input, read_sources

        records = []
        for source_number, text in enumerate(sources_as_text, 1):
            source = read_sources([paste_input(text, declared_kind=InputKind.PYTHON_TRACEBACK)])[0]
            parsed = parse_python_traceback(source)
            records.extend(
                ShareRecord(
                    source=record.location.source + source_number - 1,
                    record=record.location.record,
                    kind=record.kind,
                    fields=dict(record.public_fields),
                )
                for record in parsed.records
            )
        if not records:
            raise ThirdPartyAdapterError("empty_adapted_records")
        header = ShareHeader(format=SHARE_FORMAT, version=1, profile="traceback", question=question)
        return serialize_candidate(header, tuple(records), envelope_format=EnvelopeFormat.JSONL).payload_bytes
    if profile == "terminal":
        from .adapter_terminal import parse_terminal_source
        from .ingest import paste_input, read_sources

        records = []
        for source_number, text in enumerate(sources_as_text, 1):
            source = read_sources([paste_input(text, declared_kind=InputKind.TERMINAL_TEXT)])[0]
            parsed = parse_terminal_source(source)
            records.extend(
                ShareRecord(
                    source=record.location.source + source_number - 1,
                    record=record.location.record,
                    kind=record.kind,
                    fields=dict(record.public_fields),
                )
                for record in parsed.records
            )
        if not records:
            raise ThirdPartyAdapterError("empty_adapted_records")
        header = ShareHeader(format=SHARE_FORMAT, version=1, profile="terminal", question=question)
        return serialize_candidate(header, tuple(records), envelope_format=EnvelopeFormat.JSONL).payload_bytes
    raise ThirdPartyAdapterError("unsupported_comparison_profile")


def _simulated_external_jsonl(sources_as_text: Sequence[str]) -> bytes:
    rows = []
    for source_number, text in enumerate(sources_as_text, 1):
        for record_number, line in enumerate(text.splitlines(), 1):
            if not line.strip():
                continue
            row = json.loads(line)
            row["source"] = source_number
            row["record"] = record_number
            rows.append(row)
    return ("\n".join(json.dumps(row, ensure_ascii=True, sort_keys=True, separators=(",", ":")) for row in rows) + "\n").encode("utf-8")


def _baseline_summary(case: Any, sources: Sequence[Source], *, profile: str, source_scopes: Mapping[int, str], query: LocalDiagnosticQuery) -> tuple[dict[str, Any], bytes]:
    from .bench_baselines import run_baseline

    output: dict[str, Any] = {}
    candidate_c = b""
    input_sha256s = list(_input_digests(sources))
    for label in ("A", "B", "C"):
        baseline = run_baseline(case, label, seed=504, source_domains=source_scopes)
        candidate = _baseline_candidate(baseline.sources, profile=profile)
        outcome = audit_candidate(sources, candidate, profile=profile, source_scopes=source_scopes, query=query)
        summary = {
            "input_sha256s": input_sha256s,
            "source_output_sha256s": [_digest(text.encode("utf-8")) for text in baseline.sources],
            "candidate_sha256": _digest(candidate),
            "independent_audit_exit_code": int(outcome.exit_code) if case.sensitive_spans else None,
            "privacy_status": str(outcome.report.privacy.status) if case.sensitive_spans else "REVIEW",
            "utility_status": str(outcome.report.utility.status) if case.sensitive_spans else "REVIEW",
            "coverage_status": str(outcome.report.coverage.status) if case.sensitive_spans else "REVIEW",
            "preannotated_truth_spans": len(case.sensitive_spans),
            "reason_code": None if case.sensitive_spans else "ground_truth_spans_not_provided",
            "real_tool_execution": False,
        }
        output[label] = summary
        if label == "C":
            candidate_c = candidate
    return output, candidate_c


def _measured_metadata(
    *, tool_name: str, tool_version: str | None, tool_settings: Mapping[str, Any] | None,
    local_tool_metadata: Mapping[str, Any] | None,
) -> dict[str, Any]:
    if not isinstance(tool_version, str) or not tool_version.strip() or _VERSION_RE.fullmatch(tool_version) is None:
        raise ThirdPartyAdapterError("missing_measured_tool_version")
    if not isinstance(tool_settings, Mapping) or not tool_settings:
        raise ThirdPartyAdapterError("missing_measured_tool_settings")
    if not isinstance(local_tool_metadata, Mapping):
        raise ThirdPartyAdapterError("missing_measured_tool_metadata")
    if (
        local_tool_metadata.get("available_locally") is not True
        or local_tool_metadata.get("execution_verified") is not True
        or local_tool_metadata.get("tool_version") != tool_version
    ):
        raise ThirdPartyAdapterError("invalid_measured_tool_metadata")
    probe = probe_local_python_tool(tool_name)
    if not probe["available_locally"]:
        raise ThirdPartyAdapterError("measured_tool_not_installed")
    if tool_name in _KNOWN_PYTHON_TOOLS:
        if probe["tool_version"] != tool_version:
            raise ThirdPartyAdapterError("measured_tool_not_installed")
    return {
        "status": "measured_local_tool",
        "tool_name": _safe_tool_name(tool_name),
        "tool_version": tool_version,
        "available_locally": True,
        "execution_verified": True,
        "settings_sha256": _digest(_canonical_bytes(dict(tool_settings))),
    }


def compare_baselines_and_third_party(
    *, sources: Sequence[Source] | None = None, case: Any = None,
    entries: Sequence[ExternalCandidateEntry] | None = None,
    protocol: ThirdPartyComparisonProtocol | None = None,
    tool_name: str = "microsoft_presidio", tool_version: str | None = None,
    tool_settings: Mapping[str, Any] | None = None, evidence_source: str = "stub_fixture",
    query: LocalDiagnosticQuery | None = None, local_tool_metadata: Mapping[str, Any] | None = None,
    split: str = "dev", input_sha256s: Sequence[str] | None = None,
    allowed_basenames: Sequence[str] = (), source_scopes: Mapping[int, str] | None = None,
) -> dict[str, Any]:
    """Compare A–E and third-party bytes against one pre-registered public input."""
    if evidence_source not in ALLOWED_EVIDENCE_SOURCES:
        raise ThirdPartyAdapterError("invalid_evidence_source")
    if entries is None and evidence_source in {"measured_local_tool", "user_supplied_candidate"}:
        raise ThirdPartyAdapterError("explicit_entries_required")
    if evidence_source == "measured_local_tool":
        real_metadata = _measured_metadata(
            tool_name=tool_name, tool_version=tool_version, tool_settings=tool_settings,
            local_tool_metadata=local_tool_metadata,
        )
    else:
        real_metadata = {
            "status": "untested", "available_locally": False,
            "tool_version": "untested", "execution_verified": False,
            "reason_code": "no_measured_local_execution",
        }
    if case is not None and sources is not None:
        raise ThirdPartyAdapterError("comparison_input_mismatch")
    if source_scopes is not None and not isinstance(source_scopes, Mapping):
        raise ThirdPartyAdapterError("invalid_comparison_scope")
    if type(allowed_basenames) not in (tuple, list) or any(type(item) is not str for item in allowed_basenames):
        raise ThirdPartyAdapterError("invalid_allowed_basenames")
    if case is None and sources is None:
        selected_sources = load_public_case504_sources()
        chosen_case = _case504_ground_truth(selected_sources)
    elif case is not None:
        from .bench_spec import GroundTruthCase
        if not isinstance(case, GroundTruthCase) or case.synthetic is not True:
            raise ThirdPartyAdapterError("public_synthetic_case_required")
        if case.split == "frozen" or split == "frozen":
            raise ThirdPartyAdapterError("frozen_split_forbidden")
        case_kind = {
            "request": InputKind.REQUEST_JSONL,
            "traceback": InputKind.PYTHON_TRACEBACK,
            "terminal": InputKind.TERMINAL_TEXT,
            "insufficient_evidence": InputKind.UNKNOWN,
        }.get(case.category)
        if case_kind is None:
            raise ThirdPartyAdapterError("unsupported_comparison_profile")
        from .contracts import SourceOrigin
        selected_sources = tuple(
            Source(index, SourceOrigin.PASTE, case_kind,
                   f"source-{index}", text, text.encode("utf-8"), len(text.splitlines()))
            for index, text in enumerate(case.sources, 1)
        )
        chosen_case = case
        split = case.split if case.split in {"dev", "validation"} else split
    else:
        if type(sources) not in (tuple, list):
            raise ThirdPartyAdapterError("invalid_comparison_sources")
        selected_sources = _normalize_comparison_sources(tuple(sources))
        if split == "frozen":
            raise ThirdPartyAdapterError("frozen_split_forbidden")
        if split not in {"dev", "validation"}:
            raise ThirdPartyAdapterError("invalid_comparison_split")
        known_sources = load_public_case504_sources()
        if _input_digests(selected_sources) == _input_digests(known_sources):
            chosen_case = _case504_ground_truth(selected_sources)
        else:
            from types import SimpleNamespace
            chosen_case = SimpleNamespace(
                case_id="public-explicit-sources",
                family_id="public-explicit-sources",
                split=split,
                category="request" if all(source.declared_kind is InputKind.REQUEST_JSONL for source in selected_sources) else "other",
                sources=tuple(source.raw_text for source in selected_sources),
                sensitive_spans=(),
            )
    if split == "frozen" or getattr(chosen_case, "split", split) == "frozen":
        raise ThirdPartyAdapterError("frozen_split_forbidden")
    actual_digests = _input_digests(selected_sources)
    if input_sha256s is not None and tuple(input_sha256s) != actual_digests:
        raise ThirdPartyAdapterError("comparison_input_mismatch")
    if tuple(chosen_case.sources) != tuple(source.raw_text for source in selected_sources):
        raise ThirdPartyAdapterError("comparison_input_mismatch")
    chosen_profile = _profile_for_sources(selected_sources)
    chosen_query = _query_for_sources(selected_sources, query)
    chosen_scopes = dict(source_scopes or {index: "shared" for index in range(1, len(selected_sources) + 1)})
    if any(type(key) is not int or type(value) is not str or not value for key, value in chosen_scopes.items()):
        raise ThirdPartyAdapterError("invalid_comparison_scope")
    has_custom_entries = entries is not None
    if entries is not None:
        if type(entries) not in (tuple, list):
            raise ThirdPartyAdapterError("invalid_external_entries")
        selected_entries = tuple(entries)
        normalized_entries = []
        for entry in selected_entries:
            if not isinstance(entry, ExternalCandidateEntry) or _input_digests(entry.sources) != actual_digests:
                raise ThirdPartyAdapterError("comparison_input_mismatch")
            if entry.profile != chosen_profile:
                raise ThirdPartyAdapterError("comparison_input_mismatch")
            if entry.query is not None and entry.query != chosen_query:
                raise ThirdPartyAdapterError("comparison_input_mismatch")
            if entry.source_scopes is not None and dict(entry.source_scopes) != chosen_scopes:
                raise ThirdPartyAdapterError("comparison_input_mismatch")
            if entry.allowed_basenames and tuple(entry.allowed_basenames) != tuple(allowed_basenames):
                raise ThirdPartyAdapterError("comparison_input_mismatch")
            normalized_entries.append(replace(
                entry, query=chosen_query, source_scopes=chosen_scopes,
                allowed_basenames=tuple(allowed_basenames),
            ))
        selected_entries = tuple(normalized_entries)
    else:
        selected_entries = ()
    registered = protocol or register_comparison_protocol(
        selected_sources, split=split, tool_name=tool_name, tool_version=tool_version,
        tool_settings=tool_settings, query=chosen_query, source_scopes=chosen_scopes,
        allowed_basenames=allowed_basenames, evidence_source=evidence_source,
        local_tool_metadata=local_tool_metadata,
    )
    if not isinstance(registered, ThirdPartyComparisonProtocol):
        raise ThirdPartyAdapterError("invalid_comparison_protocol")
    if registered.split == "frozen":
        raise ThirdPartyAdapterError("frozen_split_forbidden")
    expected_query_data = {**chosen_query.to_public_summary(), "modules": sorted(chosen_query.allowed_modules)}
    expected_settings = dict(tool_settings) if tool_settings is not None else dict(DEFAULT_OFFLINE_RULE_SETTINGS)
    expected_scope_digest = _digest(_canonical_bytes({
        "source_scopes": [[key, value] for key, value in sorted(chosen_scopes.items())],
        "allowed_basenames": sorted(allowed_basenames),
    }))
    if (
        registered.input_sha256s != actual_digests
        or registered.split != split
        or registered.input_kinds != tuple(str(source.declared_kind) for source in selected_sources)
        or registered.query_sha256 != _digest(_canonical_bytes(expected_query_data))
        or registered.tool_settings_sha256 != _digest(_canonical_bytes(expected_settings))
        or registered.settings_profile != ("offline_rule_based_v1" if tool_settings is None else "caller_supplied_offline_settings")
        or registered.scope_settings_sha256 != expected_scope_digest
        or registered.tool_name != tool_name
        or (
            (evidence_source == "measured_local_tool" and registered.tool_version != tool_version)
            or (evidence_source != "measured_local_tool" and registered.tool_version != "untested")
        )
    ):
        raise ThirdPartyAdapterError("comparison_input_mismatch")
    scopes = {int(key): str(value) for key, value in chosen_scopes.items()}
    baselines, c_candidate = _baseline_summary(
        chosen_case, selected_sources, profile=chosen_profile, source_scopes=scopes, query=chosen_query
    )
    d_audit = audit_candidate(
        selected_sources, c_candidate, profile=chosen_profile, query=chosen_query,
        source_scopes=scopes, allowed_basenames=allowed_basenames,
    )
    if chosen_case.sensitive_spans:
        baselines["D"] = {
            "input_sha256s": list(actual_digests),
            "candidate_sha256": _digest(c_candidate),
            "same_candidate_bytes_as_C": True,
            "independent_audit_exit_code": int(d_audit.exit_code),
            "privacy_status": str(d_audit.report.privacy.status),
            "utility_status": str(d_audit.report.utility.status),
            "coverage_status": str(d_audit.report.coverage.status),
        }
    else:
        baselines["D"] = {
            "input_sha256s": list(actual_digests),
            "candidate_sha256": _digest(c_candidate),
            "same_candidate_bytes_as_C": True,
            "independent_audit_exit_code": None,
            "privacy_status": "REVIEW",
            "utility_status": "REVIEW",
            "coverage_status": "REVIEW",
            "preannotated_truth_spans": 0,
            "reason_code": "ground_truth_spans_not_provided",
        }
    try:
        from .service import prepare_candidate
        prepared = prepare_candidate(
            selected_sources, envelope_format=EnvelopeFormat.JSONL, profile=chosen_profile,
            query=chosen_query, source_scopes=scopes, allowed_basenames=allowed_basenames,
        )
        e_bytes = prepared.snapshot.payload_bytes if prepared.snapshot is not None else b""
        e_audit = audit_candidate(
            selected_sources, e_bytes, profile=chosen_profile, query=chosen_query,
            source_scopes=scopes, allowed_basenames=allowed_basenames,
        ) if e_bytes else None
        baselines["E"] = {
            "input_sha256s": list(actual_digests),
            "candidate_sha256": _digest(e_bytes) if e_bytes else None,
            "prepare_exit_code": int(prepared.exit_code),
            "independent_audit_exit_code": int(e_audit.exit_code) if e_audit is not None else None,
            "privacy_status": str(e_audit.report.privacy.status) if e_audit is not None else "REVIEW",
            "utility_status": str(e_audit.report.utility.status) if e_audit is not None else "REVIEW",
            "coverage_status": str(e_audit.report.coverage.status) if e_audit is not None else "REVIEW",
            "real_tool_execution": False,
        }
    except (ValueError, TypeError):
        baselines["E"] = {"input_sha256s": list(actual_digests), "candidate_sha256": None, "prepare_exit_code": 3, "reason_code": "prepare_review"}
    if has_custom_entries:
        scored_entries = selected_entries
        simulation = {
            "evidence_source": evidence_source,
            "simulated": evidence_source in {"stub_fixture", "handwritten_synthetic"},
            "user_supplied_candidate": evidence_source == "user_supplied_candidate",
            "not_real_execution": evidence_source != "measured_local_tool",
        }
    else:
        from .bench_baselines import run_baseline
        supported_sources = run_baseline(chosen_case, "C", seed=504, source_domains=scopes).sources
        supported_raw = _simulated_external_jsonl(supported_sources) if chosen_profile == "request" else c_candidate
        supported_mapping = "external-jsonl-v1" if chosen_profile == "request" else "auto"
        rows = supported_raw.decode("utf-8").splitlines()
        leak_rows = []
        leak_value = "DEMO_ONLY_NOT_A_CREDENTIAL"
        if getattr(chosen_case, "sensitive_spans", ()):
            span = chosen_case.sensitive_spans[0]
            leak_value = chosen_case.sources[span.source - 1][span.start:span.end]
        for line in rows:
            row = json.loads(line)
            if row.get("source") == 1 and row.get("record") == 1:
                row["debug_raw"] = leak_value
            leak_rows.append(json.dumps(row, ensure_ascii=True, sort_keys=True, separators=(",", ":")))
        leak_raw = ("\n".join(leak_rows) + "\n").encode("utf-8") if leak_rows else b""
        simulated = (
            ExternalCandidateEntry("sim-supported", tuple(selected_sources), chosen_profile, supported_raw, True, tuple(allowed_basenames), scopes, chosen_query, supported_mapping),
            ExternalCandidateEntry("sim-unsupported", tuple(selected_sources), chosen_profile, b"vendor opaque output", False, tuple(allowed_basenames), scopes, chosen_query, "none"),
            ExternalCandidateEntry("sim-extra-leak", tuple(selected_sources), chosen_profile, leak_raw if chosen_profile == "request" else c_candidate, True, tuple(allowed_basenames), scopes, chosen_query, supported_mapping),
            ExternalCandidateEntry("sim-empty", tuple(selected_sources), chosen_profile, b"", True, tuple(allowed_basenames), scopes, chosen_query, "auto"),
        )
        scored_entries = simulated
        simulation = {"evidence_source": evidence_source, "simulated": True, "not_real_execution": True, "case_count": 4}
    items = [
        _score_comparison_entry(replace(entry, candidate_id=f"external-{idx}"), idx, evidence_source)
        for idx, entry in enumerate(scored_entries, 1)
    ]
    eligible = [item for item in items if item["comparable_format"] and not item["empty_output"]]
    zero_n = sum(item["counted_as_zero_residual"] for item in eligible)
    fail_n = sum(item["is_tool_failure"] for item in items)
    unsupported_n = sum(not item["comparable_format"] for item in items)
    actual_probe = probe_local_python_tool(tool_name)
    real_status = (
        "measured_local_tool" if evidence_source == "measured_local_tool" and any(item["comparable_format"] for item in items)
        else "untested"
    )
    real_results = {
        **real_metadata,
        "status": real_status,
        "external_comparison_completed": real_status == "measured_local_tool",
        "available_locally": bool(actual_probe["available_locally"]),
        "tool_name": _safe_tool_name(tool_name),
        "input_sha256s": list(actual_digests),
        "configuration": "offline_rule_based_v1",
        "network_used": False,
    }
    return {
        "format": "traceveil-v21-third-party-comparison-v1",
        "version": 1,
        "protocol": registered.to_public_dict(),
        "protocol_sha256": registered.protocol_sha256,
        "input_sha256s": list(actual_digests),
        "same_input_verified": True,
        "baselines": baselines,
        "c_sha256": _digest(c_candidate),
        "d_sha256": _digest(c_candidate),
        "c_d_byte_identical": baselines["D"]["same_candidate_bytes_as_C"],
        "third_party_stream": {
            "tool_name": _safe_tool_name(tool_name),
            "evidence_source": evidence_source,
            "input_sha256s": list(actual_digests),
            "items": items,
            "tool_failure_count": fail_n,
            "unsupported_count": unsupported_n,
            "empty_output_count": sum(item["empty_output"] for item in items),
            "zero_residual_numerator": zero_n,
            "zero_residual_denominator": len(eligible),
            "zero_residual_rate": (zero_n / len(eligible)) if eligible else None,
        },
        "simulation_results": simulation,
        "real_tool_results": real_results,
    }
