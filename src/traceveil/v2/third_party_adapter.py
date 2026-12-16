"""Offline third-party comparison adapter and independent scorer (V2-06-08).

Design invariants:
- Never downloads packages, installs external tools, or makes network requests.
- Evaluates third-party candidates (either adapted structured JSONL or raw
  plain-text outputs) strictly through TraceVeil's independent ``audit_candidate``
  verification path without touching generators or mapping tables.
- Separates comparable candidates from unsupported/unalignable candidates.
- Strictly segregates ``stub_fixture`` / ``user_supplied_candidate`` results
  from ``measured_local_tool`` results; never declares external comparison
  completed when no real licensed local tool run exists.
"""

from __future__ import annotations

from dataclasses import dataclass
import json
import shutil
from typing import Any, Mapping, Sequence

from .contracts import (
    SHARE_FORMAT,
    EnvelopeFormat,
    RecordKind,
    ShareHeader,
    ShareRecord,
    Source,
    serialize_candidate,
)
from .service import audit_candidate

ALLOWED_EVIDENCE_SOURCES: frozenset[str] = frozenset(
    {"stub_fixture", "user_supplied_candidate", "measured_local_tool"}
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
            }
        )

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
