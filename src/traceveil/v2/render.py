"""Final candidate serializer for ``traceveil-share-v1`` (V2-03-04).

Design invariants:
- Encodes an allowlisted ``ProjectionResult`` (or explicit ``ShareHeader`` +
  ``ShareRecord`` sequence) into ``traceveil-share-v1`` Markdown or pure JSONL.
- Fixed UTF-8 (no BOM) with strictly LF (``\\n``) line endings.
- Dynamic backtick fence strictly longer than the longest contiguous backtick
  run anywhere inside the JSONL payload, keeping all content inside a single
  controlled fenced block with zero extra prose, local summary, source paths,
  or arbitrary metadata.
- Defense-in-depth sanitization of ``question`` / title: strips ANSI/C0/bidi
  control characters, removes any remaining detected high-risk secrets or
  unaliased entities, and JSON-escapes angle brackets (``<`` -> ``\\u003c``,
  ``>`` -> ``\\u003e``) so Markdown/HTML structure cannot escape.
- Enforces the exact 8 MiB (``MAX_CANDIDATE_BYTES``) upper bound:
  ``8,388,608`` bytes is accepted; ``8,388,609`` bytes is rejected.
- Generates candidate bytes once into an immutable ``RenderedCandidate`` whose
  ``payload_bytes`` and ``to_text()`` reuse the exact same rendered artifact
  without re-rendering.
"""

from __future__ import annotations

from dataclasses import dataclass
import json
import re
from typing import Any, Collection, Sequence

from .contracts import (
    MARKDOWN_HEADING,
    MAX_CANDIDATE_BYTES,
    Candidate,
    ContractError,
    EnvelopeFormat,
    FindingCategory,
    PolicyAction,
    SectionStatus,
    ShareHeader,
    ShareRecord,
)
from .detect_entities import detect_entities_in_text
from .detect_secrets import detect_high_risk_in_text
from .policy import resolve_policy
from .project import ProjectionResult

_BACKTICK_RUN_RE = re.compile(r"`+")
_CONTROL_AND_BIDI_RE = re.compile(
    r"\x1b\[[0-9;?]*[ -/]*[@-~]"
    r"|\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)"
    r"|\x1b[@-Z\\-_]"
    r"|[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]"
    r"|[\u202a-\u202e\u2066-\u2069\u2028\u2029]"
)
_LINEBREAK_OR_TAB_RE = re.compile(r"[\r\n\t]+")


@dataclass(frozen=True, slots=True)
class RenderedCandidate:
    """Immutable single-pass serialized share candidate."""

    candidate: Candidate
    fence_length: int | None
    render_count: int = 1

    @property
    def envelope_format(self) -> EnvelopeFormat:
        return self.candidate.envelope_format

    @property
    def header(self) -> ShareHeader:
        return self.candidate.header

    @property
    def records(self) -> tuple[ShareRecord, ...]:
        return self.candidate.records

    @property
    def payload_bytes(self) -> bytes:
        return self.candidate.payload_bytes

    @property
    def byte_length(self) -> int:
        return self.candidate.byte_length

    @property
    def revision(self) -> int | None:
        return self.candidate.revision

    def to_text(self) -> str:
        """Decode the exact once-rendered UTF-8 payload without re-rendering."""
        return self.candidate.payload_bytes.decode("utf-8")

    def to_public_dict(self) -> dict[str, Any]:
        out = self.candidate.to_public_dict()
        out["fence_length"] = self.fence_length
        out["render_count"] = self.render_count
        return out


def sanitize_question_text(
    question: str,
    *,
    allowed_basenames: Collection[str] = (),
) -> str:
    """Defense-in-depth sanitization of user question/title prior to serialization."""
    if type(question) is not str:
        raise ContractError("invalid_question")
    cleaned = _CONTROL_AND_BIDI_RE.sub("", question)
    cleaned = _LINEBREAK_OR_TAB_RE.sub(" ", cleaned)
    if not cleaned:
        return ""

    sec_hits = detect_high_risk_in_text(cleaned, source=1, record=1)
    ent_hits = detect_entities_in_text(
        cleaned, source=1, record=1, allowed_basenames=allowed_basenames
    )
    if not sec_hits and not ent_hits:
        return cleaned

    plan = resolve_policy(sec_hits + ent_hits, source_lengths={1: len(cleaned)})
    out = cleaned
    ordered = sorted(
        (d for d in plan.decisions if d.location.span is not None),
        key=lambda d: (d.location.span.start, d.location.span.end),
    )
    for dec in reversed(ordered):
        span = dec.location.span
        assert span is not None
        if dec.action is PolicyAction.REMOVE:
            rep = "" if dec.category is FindingCategory.PATH_PREFIX else "[REMOVED]"
        elif dec.action is PolicyAction.ALIAS:
            # Render stage has no AliasSession; any unaliased entity left in question is removed!
            rep = "[REMOVED]"
        else:
            continue
        out = out[: span.start] + rep + out[span.end :]
    return out


def _choose_dynamic_fence(jsonl_body: str) -> str:
    longest = 0
    for match in _BACKTICK_RUN_RE.finditer(jsonl_body):
        run = len(match.group(0))
        if run > longest:
            longest = run
    return "`" * max(3, longest + 1)


def _encode_json_line(payload: dict[str, Any]) -> str:
    raw = json.dumps(payload, ensure_ascii=False, separators=(",", ":"))
    # Escape angle brackets in JSON string payloads so raw HTML/autolink tags never appear.
    return raw.replace("<", "\\u003c").replace(">", "\\u003e")


def _normalize_envelope_format(envelope_format: EnvelopeFormat | str) -> EnvelopeFormat:
    if isinstance(envelope_format, EnvelopeFormat):
        return envelope_format
    if type(envelope_format) is str:
        try:
            return EnvelopeFormat(envelope_format)
        except ValueError:
            raise ContractError("invalid_envelope_format") from None
    raise ContractError("invalid_envelope_format")


def render_candidate(
    header: ShareHeader,
    records: Sequence[ShareRecord],
    *,
    envelope_format: EnvelopeFormat | str = EnvelopeFormat.MARKDOWN,
    revision: int | None = None,
    allowed_basenames: Collection[str] = (),
) -> RenderedCandidate:
    """Serialize ShareHeader + ShareRecords once into bounded UTF-8 LF bytes."""
    if not isinstance(header, ShareHeader):
        raise ContractError("invalid_share_header")
    fmt = _normalize_envelope_format(envelope_format)
    if not isinstance(records, (list, tuple)) or not records:
        raise ContractError("empty_candidate_records")

    safe_question = sanitize_question_text(
        header.question, allowed_basenames=allowed_basenames
    )
    safe_header = ShareHeader(
        format=header.format,
        version=header.version,
        profile=header.profile,
        question=safe_question,
        synthetic_demo=header.synthetic_demo,
    )

    checked_records = tuple(records)
    # Enforce strict record validation, uniqueness, and monotonic position order before encoding.
    seen: set[tuple[int, int]] = set()
    prev: tuple[int, int] | None = None
    for rec in checked_records:
        if not isinstance(rec, ShareRecord):
            raise ContractError("invalid_share_record")
        key = rec.position_key
        if key in seen:
            raise ContractError("duplicate_position", source=rec.source, record_index=rec.record)
        if prev is not None and key < prev:
            raise ContractError("unsorted_records", source=rec.source, record_index=rec.record)
        seen.add(key)
        prev = key

    lines = [
        _encode_json_line(safe_header.to_dict()),
        *(_encode_json_line(rec.to_dict()) for rec in checked_records),
    ]
    jsonl_body = "\n".join(lines) + "\n"

    if fmt is EnvelopeFormat.JSONL:
        rendered_text = jsonl_body
        fence_len: int | None = None
    else:
        fence = _choose_dynamic_fence(jsonl_body)
        fence_len = len(fence)
        rendered_text = f"{MARKDOWN_HEADING}\n\n{fence}jsonl\n{jsonl_body}{fence}\n"

    if "\r" in rendered_text:
        raise ContractError("non_lf_line_ending")

    payload = rendered_text.encode("utf-8")
    if len(payload) > MAX_CANDIDATE_BYTES:
        raise ContractError("candidate_too_large")

    candidate = Candidate(
        envelope_format=fmt,
        header=safe_header,
        records=checked_records,
        payload_bytes=payload,
        revision=revision,
    )
    return RenderedCandidate(
        candidate=candidate,
        fence_length=fence_len,
        render_count=1,
    )


def render_projection(
    projection: ProjectionResult,
    *,
    envelope_format: EnvelopeFormat | str = EnvelopeFormat.MARKDOWN,
    revision: int | None = None,
    allowed_basenames: Collection[str] = (),
) -> RenderedCandidate:
    """Serialize a ProjectionResult once into a bounded traceveil-share-v1 candidate."""
    if not isinstance(projection, ProjectionResult):
        raise ContractError("invalid_projection")
    if (
        projection.status is SectionStatus.ERROR
        or projection.header is None
        or not projection.records
    ):
        raise ContractError("projection_not_renderable")
    return render_candidate(
        projection.header,
        projection.records,
        envelope_format=envelope_format,
        revision=revision,
        allowed_basenames=allowed_basenames,
    )
