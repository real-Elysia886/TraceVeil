"""Demo-only share sample generator for the bundled synthetic 504 case (V2-01-05).

This module is strictly restricted to the bundled synthetic case504 fixture:
- It refuses arbitrary user file paths and never falls back to raw input.
- It produces deterministic, byte-identical ``traceveil-share-v1`` artifacts
  (Markdown and pure JSONL) using fixed synthetic demo aliases (REQ_01, REQ_02),
  removing the synthetic credential value and local directory prefix.
- Downstream parsers (V2-03-05) and prototypes (V2-02-07) can load the frozen
  byte snapshots under ``src/traceveil/v2/data/demo_share_v1.{md,jsonl}``
  without invoking this generator.
"""

from __future__ import annotations

from dataclasses import dataclass
import json
from pathlib import Path, PurePosixPath
from types import MappingProxyType
from typing import Any, Mapping, Sequence

from .contracts import (
    SHARE_FORMAT,
    Candidate,
    ContractError,
    EnvelopeFormat,
    RecordKind,
    ShareHeader,
    ShareRecord,
    serialize_candidate,
)

DATA_DIR = Path(__file__).resolve().parent / "data"
BUNDLED_CASE504_DIR = DATA_DIR / "case504"
FROZEN_DEMO_MARKDOWN_PATH = DATA_DIR / "demo_share_v1.md"
FROZEN_DEMO_JSONL_PATH = DATA_DIR / "demo_share_v1.jsonl"

DEMO_QUESTION = "请帮我判断这次 504 对应哪条应用异常，还需哪些信息？"
DEMO_FIXED_ALIASES: Mapping[str, str] = MappingProxyType(
    {
        "r-17": "REQ_01",
        "r-28": "REQ_02",
    }
)
DEMO_ALLOWED_BASENAMES: frozenset[str] = frozenset({"client.py"})

DEMO_LIMITATIONS: tuple[str, ...] = (
    "synthetic_demo_only",
    "fixed_demo_aliases_not_for_real_logs",
    "single_bundled_504_case_only",
)


@dataclass(frozen=True, slots=True)
class DemoShareBundle:
    """Immutable demo-only share outputs and public-safe summary."""

    candidate_markdown: Candidate
    candidate_jsonl: Candidate
    summary: Mapping[str, Any]

    def candidate_for(self, envelope_format: EnvelopeFormat) -> Candidate:
        if envelope_format is EnvelopeFormat.MARKDOWN:
            return self.candidate_markdown
        if envelope_format is EnvelopeFormat.JSONL:
            return self.candidate_jsonl
        raise ContractError("invalid_envelope_format")


def _strict_read_jsonl(path: Path) -> list[dict[str, Any]]:
    try:
        raw = path.read_bytes()
    except OSError:
        raise ContractError("demo_fixture_unreadable") from None
    try:
        text = raw.decode("utf-8")
    except UnicodeError:
        raise ContractError("invalid_utf8") from None
    records: list[dict[str, Any]] = []
    for line_no, line in enumerate(text.splitlines(), 1):
        if not line:
            raise ContractError("invalid_json", record_index=line_no)
        try:
            obj = json.loads(line)
        except ValueError:
            raise ContractError("invalid_json", record_index=line_no) from None
        if type(obj) is not dict:
            raise ContractError("record_not_object", record_index=line_no)
        records.append(obj)
    return records


def _resolve_bundled_dir(source_dir: Path | str | None) -> Path:
    bundled = BUNDLED_CASE504_DIR.resolve()
    if source_dir is None:
        return bundled
    try:
        candidate = Path(source_dir).resolve()
    except OSError:
        raise ContractError("demo_only_external_input_rejected") from None
    if candidate != bundled:
        raise ContractError("demo_only_external_input_rejected")
    return bundled


def _demo_alias(value: Any, *, source: int, record_index: int) -> str:
    if type(value) is not str or value not in DEMO_FIXED_ALIASES:
        raise ContractError(
            "demo_unexpected_request_value",
            source=source,
            record_index=record_index,
        )
    return DEMO_FIXED_ALIASES[value]


def _demo_basename(raw_path: Any, *, source: int, record_index: int) -> str:
    if type(raw_path) is not str or not raw_path:
        raise ContractError(
            "demo_unexpected_path_value",
            source=source,
            record_index=record_index,
        )
    basename = PurePosixPath(raw_path.replace("\\", "/")).name
    if basename not in DEMO_ALLOWED_BASENAMES:
        raise ContractError(
            "demo_disallowed_basename",
            source=source,
            record_index=record_index,
        )
    return basename


def build_demo_share_from_records(
    gateway_records: Sequence[Mapping[str, Any]],
    app_records: Sequence[Mapping[str, Any]],
) -> DemoShareBundle:
    """Build deterministic demo-only share candidates from the 2+2 synthetic 504 records.

    Raises ContractError without falling back to raw text if records are missing,
    extra, or do not match the bundled synthetic demo shape.
    """
    if len(gateway_records) != 2 or len(app_records) != 2:
        raise ContractError("demo_missing_required_record")

    projected: list[ShareRecord] = []

    for rec_idx, row in enumerate(gateway_records, 1):
        if not isinstance(row, Mapping):
            raise ContractError("record_not_object", source=1, record_index=rec_idx)
        if "request_id" not in row or "status" not in row:
            raise ContractError("demo_missing_required_field", source=1, record_index=rec_idx)
        status = row["status"]
        if type(status) is not int:
            raise ContractError("invalid_field_type", source=1, record_index=rec_idx)
        fields: dict[str, Any] = {
            "request": _demo_alias(row["request_id"], source=1, record_index=rec_idx),
            "status": status,
        }
        if "authorization" in row:
            fields["authorization"] = "[REMOVED]"
        projected.append(
            ShareRecord(
                source=1,
                record=rec_idx,
                kind=RecordKind.REQUEST_GATEWAY,
                fields=fields,
            )
        )

    for rec_idx, row in enumerate(app_records, 1):
        if not isinstance(row, Mapping):
            raise ContractError("record_not_object", source=2, record_index=rec_idx)
        if "req" not in row or "event" not in row or "line" not in row:
            raise ContractError("demo_missing_required_field", source=2, record_index=rec_idx)
        event = row["event"]
        line = row["line"]
        if type(event) is not str or type(line) is not int:
            raise ContractError("invalid_field_type", source=2, record_index=rec_idx)
        fields = {
            "request": _demo_alias(row["req"], source=2, record_index=rec_idx),
            "event": event,
            "line": line,
        }
        if "file" in row:
            fields["file"] = _demo_basename(row["file"], source=2, record_index=rec_idx)
        projected.append(
            ShareRecord(
                source=2,
                record=rec_idx,
                kind=RecordKind.REQUEST_APP,
                fields=fields,
            )
        )

    header = ShareHeader(
        format=SHARE_FORMAT,
        version=1,
        profile="demo_504",
        question=DEMO_QUESTION,
        synthetic_demo=True,
    )
    candidate_md = serialize_candidate(
        header,
        projected,
        envelope_format=EnvelopeFormat.MARKDOWN,
    )
    candidate_jsonl = serialize_candidate(
        header,
        projected,
        envelope_format=EnvelopeFormat.JSONL,
    )
    summary = MappingProxyType(
        {
            "format": SHARE_FORMAT,
            "profile": "demo_504",
            "synthetic_demo": True,
            "demo_only": True,
            "source_count": 2,
            "record_count": len(projected),
            "removed_categories": ("credential", "path_prefix"),
            "aliased_categories": ("request_id",),
            "preserved_fields": ("status", "event", "line", "file_basename"),
            "limitations": DEMO_LIMITATIONS,
        }
    )
    return DemoShareBundle(
        candidate_markdown=candidate_md,
        candidate_jsonl=candidate_jsonl,
        summary=summary,
    )


def generate_demo_share_sample(
    *,
    noid: bool = False,
    source_dir: Path | str | None = None,
) -> DemoShareBundle:
    """Generate the demo-only share sample exclusively from bundled synthetic case504.

    External paths are strictly rejected with ``ContractError("demo_only_external_input_rejected")``.
    """
    case_dir = _resolve_bundled_dir(source_dir)
    gateway_name = "gateway_noid.jsonl" if noid else "gateway.jsonl"
    app_name = "app_noid.jsonl" if noid else "app.jsonl"
    gateway_records = _strict_read_jsonl(case_dir / gateway_name)
    app_records = _strict_read_jsonl(case_dir / app_name)
    return build_demo_share_from_records(gateway_records, app_records)


def load_frozen_demo_bytes(envelope_format: EnvelopeFormat = EnvelopeFormat.MARKDOWN) -> bytes:
    """Read the checked-in frozen demo-only byte snapshot without invoking generation."""
    if envelope_format is EnvelopeFormat.MARKDOWN:
        path = FROZEN_DEMO_MARKDOWN_PATH
    elif envelope_format is EnvelopeFormat.JSONL:
        path = FROZEN_DEMO_JSONL_PATH
    else:
        raise ContractError("invalid_envelope_format")
    try:
        return path.read_bytes()
    except OSError:
        raise ContractError("demo_fixture_unreadable") from None
