"""Independent external candidate byte parser and source-alignment checker (V2-03-05).

Design invariants:
- Parses final candidate bytes (``traceveil-share-v1`` Markdown or pure JSONL)
  independently without invoking any generator, renderer, or mapping table.
- Retains full decoded candidate text and any extra prose lines (redacted from
  ``repr`` and public dicts) so downstream residual checks (V2-03-06) can scan
  every visible byte even when the envelope requires review.
- Separates hard syntax/encoding/size errors (``SectionStatus.ERROR``, exit 2)
  from unprovable integrity/alignment/version cases (``SectionStatus.REVIEW``,
  exit 3) and clean 1-to-1 aligned candidates (``SectionStatus.PASS``, exit 0).
"""

from __future__ import annotations

from dataclasses import dataclass, field
import json
import math
import re
from types import MappingProxyType
from typing import Any, Mapping, Sequence

from .contracts import (
    ALLOWED_RECORD_FIELDS,
    MARKDOWN_HEADING,
    MAX_CANDIDATE_BYTES,
    MAX_SOURCES,
    SHARE_FORMAT,
    SUPPORTED_PROFILES,
    EnvelopeFormat,
    IssueRef,
    RecordKind,
    SectionStatus,
)

_FENCE_OPEN_RE = re.compile(r"^(`{3,})([A-Za-z0-9_-]*)$")
_FENCE_CLOSE_RE = re.compile(r"^(`{3,})$")
_DECLARED_HEADING_PREFIX = "# TraceVeil Share ("


class _JsonSyntaxFailure(Exception):
    def __init__(self, code: str) -> None:
        self.code = code
        super().__init__(code)


def _strict_parse_json_line(line: str) -> Any:
    def _reject_duplicates(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        result: dict[str, Any] = {}
        for key, value in pairs:
            if key in result:
                raise _JsonSyntaxFailure("duplicate_json_key")
            result[key] = value
        return result

    def _reject_nonfinite(_token: str) -> Any:
        raise _JsonSyntaxFailure("nonfinite_json_number")

    try:
        return json.loads(
            line,
            object_pairs_hook=_reject_duplicates,
            parse_constant=_reject_nonfinite,
        )
    except _JsonSyntaxFailure:
        raise
    except RecursionError:
        raise _JsonSyntaxFailure("input_too_deep") from None
    except (ValueError, OverflowError):
        raise _JsonSyntaxFailure("invalid_json") from None


def _freeze_value(value: Any) -> Any:
    if value is None or type(value) in (bool, int, str):
        return value
    if type(value) is float:
        if not math.isfinite(value):
            raise _JsonSyntaxFailure("nonfinite_json_number")
        return value
    if isinstance(value, list):
        return tuple(_freeze_value(v) for v in value)
    if isinstance(value, dict):
        return MappingProxyType({k: _freeze_value(v) for k, v in value.items()})
    return value


@dataclass(frozen=True, slots=True)
class ParsedCandidateRecord:
    """One parsed record from external candidate bytes. Fields stay redacted in repr."""

    source: int
    record: int
    kind: str
    fields: Mapping[str, Any] = field(repr=False)
    line_number: int
    raw_line: str = field(repr=False)

    @property
    def position_key(self) -> tuple[int, int]:
        return (self.source, self.record)

    def to_public_dict(self) -> dict[str, Any]:
        return {
            "source": self.source,
            "record": self.record,
            "kind": self.kind,
            "line_number": self.line_number,
        }


@dataclass(frozen=True, slots=True)
class ParsedExternalCandidate:
    """Result of independent external candidate byte parsing and source alignment."""

    status: SectionStatus
    envelope_format: EnvelopeFormat | None
    profile: str | None
    synthetic_demo: bool
    records: tuple[ParsedCandidateRecord, ...]
    aligned_positions: tuple[tuple[int, int], ...]
    missing_positions: tuple[tuple[int, int], ...]
    unexpected_positions: tuple[tuple[int, int], ...]
    byte_length: int
    issues: tuple[IssueRef, ...]
    reason_codes: tuple[str, ...]
    header: Mapping[str, Any] | None = field(default=None, repr=False)
    question: str | None = field(default=None, repr=False)
    extra_prose_lines: tuple[str, ...] = field(default=(), repr=False)
    raw_text: str | None = field(default=None, repr=False)

    def to_public_dict(self) -> dict[str, Any]:
        return {
            "status": str(self.status),
            "envelope_format": None if self.envelope_format is None else str(self.envelope_format),
            "profile": self.profile,
            "synthetic_demo": self.synthetic_demo,
            "record_count": len(self.records),
            "aligned_positions": [list(p) for p in self.aligned_positions],
            "missing_positions": [list(p) for p in self.missing_positions],
            "unexpected_positions": [list(p) for p in self.unexpected_positions],
            "extra_prose_line_count": len(self.extra_prose_lines),
            "byte_length": self.byte_length,
            "reason_codes": list(self.reason_codes),
            "issues": [issue.to_public_dict() for issue in self.issues],
        }


def _dedupe_codes(issues: Sequence[IssueRef]) -> tuple[str, ...]:
    seen: list[str] = []
    for item in issues:
        if item.code not in seen:
            seen.append(item.code)
    return tuple(seen)


def _error_result(
    code: str,
    *,
    byte_length: int,
    envelope_format: EnvelopeFormat | None = None,
    line: int | None = None,
    raw_text: str | None = None,
    extra_prose: tuple[str, ...] = (),
) -> ParsedExternalCandidate:
    issue = IssueRef(code=code, section="coverage", severity="error", line=line)
    return ParsedExternalCandidate(
        status=SectionStatus.ERROR,
        envelope_format=envelope_format,
        profile=None,
        synthetic_demo=False,
        records=(),
        aligned_positions=(),
        missing_positions=(),
        unexpected_positions=(),
        byte_length=byte_length,
        issues=(issue,),
        reason_codes=(code,),
        header=None,
        question=None,
        extra_prose_lines=extra_prose,
        raw_text=raw_text,
    )


def _review_unstructured(
    code: str,
    *,
    byte_length: int,
    raw_text: str,
    envelope_format: EnvelopeFormat | None = None,
    extra_prose: tuple[str, ...] = (),
    line: int | None = None,
) -> ParsedExternalCandidate:
    issue = IssueRef(code=code, section="coverage", severity="review", line=line)
    return ParsedExternalCandidate(
        status=SectionStatus.REVIEW,
        envelope_format=envelope_format,
        profile=None,
        synthetic_demo=False,
        records=(),
        aligned_positions=(),
        missing_positions=(),
        unexpected_positions=(),
        byte_length=byte_length,
        issues=(issue,),
        reason_codes=(code,),
        header=None,
        question=None,
        extra_prose_lines=extra_prose,
        raw_text=raw_text,
    )


def _scan_markdown_blocks(
    lines: list[str],
) -> tuple[list[tuple[int, int, str, list[tuple[int, str]]]], bool, int | None]:
    """Scan fenced code blocks. Returns (blocks, has_unclosed, unclosed_line)."""
    blocks: list[tuple[int, int, str, list[tuple[int, str]]]] = []
    idx = 0
    total = len(lines)
    while idx < total:
        match = _FENCE_OPEN_RE.fullmatch(lines[idx])
        if match:
            fence = match.group(1)
            lang = match.group(2).lower()
            open_idx = idx
            idx += 1
            body: list[tuple[int, str]] = []
            closed = False
            while idx < total:
                close_match = _FENCE_CLOSE_RE.fullmatch(lines[idx])
                if close_match and close_match.group(1) == fence:
                    blocks.append((open_idx, idx, lang, body))
                    closed = True
                    idx += 1
                    break
                body.append((idx + 1, lines[idx]))
                idx += 1
            if not closed:
                return blocks, True, open_idx + 1
            continue
        idx += 1
    return blocks, False, None


def _looks_like_traceveil_header_text(line: str) -> bool:
    return '"format"' in line and "traceveil-share-" in line


def _extract_envelope(
    text: str,
) -> tuple[
    EnvelopeFormat | None,
    list[tuple[int, str]],
    tuple[str, ...],
    list[IssueRef],
    tuple[str, int | None] | None,
]:
    """Detect Markdown or JSONL envelope.

    Returns:
      (envelope_format, numbered_json_lines, extra_prose_lines, review_issues, hard_error)
    """
    normalized = text.replace("\r\n", "\n")
    lines = normalized.split("\n")
    if lines and lines[-1] == "":
        lines = lines[:-1]

    if not lines or all(not ln.strip() for ln in lines):
        return (
            None,
            [],
            tuple(lines),
            [IssueRef(code="empty_candidate", section="coverage", severity="review")],
            None,
        )

    blocks, has_unclosed, unclosed_line = _scan_markdown_blocks(lines)
    has_declared_heading = any(ln.startswith(_DECLARED_HEADING_PREFIX) for ln in lines)

    if has_unclosed and (has_declared_heading or any(_looks_like_traceveil_header_text(ln) for ln in lines)):
        return (
            EnvelopeFormat.MARKDOWN,
            [],
            tuple(lines),
            [],
            ("unclosed_envelope_fence", unclosed_line),
        )

    jsonl_blocks = [b for b in blocks if b[2] == "jsonl"]
    if has_declared_heading or jsonl_blocks:
        if not jsonl_blocks:
            if has_declared_heading:
                return (
                    EnvelopeFormat.MARKDOWN,
                    [],
                    tuple(lines),
                    [],
                    ("invalid_envelope", 1),
                )
            return (
                None,
                [],
                tuple(lines),
                [IssueRef(code="unsupported_candidate_format", section="coverage", severity="review")],
                None,
            )

        target_block = jsonl_blocks[0]
        open_idx, close_idx, _lang, body = target_block
        is_declared = has_declared_heading or (
            bool(body) and _looks_like_traceveil_header_text(body[0][1])
        )
        if not is_declared:
            return (
                None,
                [],
                tuple(lines),
                [IssueRef(code="unsupported_candidate_format", section="coverage", severity="review")],
                None,
            )

        issues: list[IssueRef] = []
        extra_prose: list[str] = []

        # Canonical Markdown header is line 0 == MARKDOWN_HEADING, line 1 == "", line 2 == fence,
        # and close_idx == len(lines) - 1 with a single fenced block.
        prefix_lines = lines[:open_idx]
        suffix_lines = lines[close_idx + 1 :]
        canonical_prefix = prefix_lines == [MARKDOWN_HEADING, ""]
        if not canonical_prefix:
            extra_prose.extend(ln for ln in prefix_lines if ln != MARKDOWN_HEADING and ln != "")
            if not any(ln == MARKDOWN_HEADING for ln in prefix_lines):
                # Modified or missing canonical heading still counts as extra/altered envelope prose.
                extra_prose = [ln for ln in prefix_lines if ln != ""]
            issues.append(
                IssueRef(
                    code="extra_envelope_prose",
                    section="coverage",
                    severity="review",
                    line=1,
                )
            )
        if suffix_lines or len(blocks) > 1:
            extra_prose.extend(ln for ln in suffix_lines if ln != "")
            issues.append(
                IssueRef(
                    code="extra_envelope_prose",
                    section="coverage",
                    severity="review",
                    line=close_idx + 2 if suffix_lines else open_idx + 1,
                )
            )
        return (
            EnvelopeFormat.MARKDOWN,
            body,
            tuple(extra_prose),
            issues,
            None,
        )

    # Otherwise test pure JSONL candidate.
    first_line = lines[0]
    stripped = first_line.lstrip()
    if stripped.startswith("{"):
        try:
            first_obj = _strict_parse_json_line(first_line)
        except _JsonSyntaxFailure as exc:
            if _looks_like_traceveil_header_text(first_line):
                return (EnvelopeFormat.JSONL, [], tuple(lines), [], (exc.code, 1))
            return (
                None,
                [],
                tuple(lines),
                [IssueRef(code="unsupported_candidate_format", section="coverage", severity="review")],
                None,
            )
        if type(first_obj) is dict and isinstance(first_obj.get("format"), str) and first_obj["format"].startswith("traceveil-share-"):
            return (
                EnvelopeFormat.JSONL,
                [(i + 1, ln) for i, ln in enumerate(lines)],
                (),
                [],
                None,
            )

    # Valid UTF-8 third-party text or non-TraceVeil JSONL -> unsupported format (review, exit 3).
    return (
        None,
        [],
        tuple(lines),
        [IssueRef(code="unsupported_candidate_format", section="coverage", severity="review")],
        None,
    )


def parse_external_candidate(
    raw_bytes: bytes,
    *,
    expected_positions: Sequence[tuple[int, int]] | None = None,
) -> ParsedExternalCandidate:
    """Parse final candidate bytes independently and verify version, order, and alignment."""
    if type(raw_bytes) is not bytes:
        return _error_result("invalid_candidate_bytes", byte_length=0)
    byte_len = len(raw_bytes)
    if byte_len > MAX_CANDIDATE_BYTES:
        return _error_result("candidate_too_large", byte_length=byte_len)
    if byte_len == 0:
        return _review_unstructured(
            "empty_candidate",
            byte_length=0,
            raw_text="",
        )
    try:
        raw_text = raw_bytes.decode("utf-8")
    except UnicodeError:
        return _error_result("invalid_utf8", byte_length=byte_len)

    envelope_format, json_lines, extra_prose, issues, hard_error = _extract_envelope(raw_text)
    if hard_error is not None:
        err_code, err_line = hard_error
        return _error_result(
            err_code,
            byte_length=byte_len,
            envelope_format=envelope_format,
            line=err_line,
            raw_text=raw_text,
            extra_prose=extra_prose,
        )

    if envelope_format is None:
        reason_codes = _dedupe_codes(issues) or ("unsupported_candidate_format",)
        return ParsedExternalCandidate(
            status=SectionStatus.REVIEW,
            envelope_format=None,
            profile=None,
            synthetic_demo=False,
            records=(),
            aligned_positions=(),
            missing_positions=tuple(expected_positions) if expected_positions else (),
            unexpected_positions=(),
            byte_length=byte_len,
            issues=tuple(issues),
            reason_codes=reason_codes,
            header=None,
            question=None,
            extra_prose_lines=extra_prose,
            raw_text=raw_text,
        )

    if not json_lines:
        issues.append(IssueRef(code="empty_candidate_records", section="coverage", severity="review"))
        return ParsedExternalCandidate(
            status=SectionStatus.REVIEW,
            envelope_format=envelope_format,
            profile=None,
            synthetic_demo=False,
            records=(),
            aligned_positions=(),
            missing_positions=tuple(expected_positions) if expected_positions else (),
            unexpected_positions=(),
            byte_length=byte_len,
            issues=tuple(issues),
            reason_codes=_dedupe_codes(issues),
            header=None,
            question=None,
            extra_prose_lines=extra_prose,
            raw_text=raw_text,
        )

    # Parse header line strictly as JSON (declared envelope syntax error -> ERROR).
    header_line_no, header_line = json_lines[0]
    if not header_line.strip():
        return _error_result(
            "invalid_json",
            byte_length=byte_len,
            envelope_format=envelope_format,
            line=header_line_no,
            raw_text=raw_text,
            extra_prose=extra_prose,
        )
    try:
        header_raw = _strict_parse_json_line(header_line)
    except _JsonSyntaxFailure as exc:
        return _error_result(
            exc.code,
            byte_length=byte_len,
            envelope_format=envelope_format,
            line=header_line_no,
            raw_text=raw_text,
            extra_prose=extra_prose,
        )
    if type(header_raw) is not dict:
        return _error_result(
            "record_not_object",
            byte_length=byte_len,
            envelope_format=envelope_format,
            line=header_line_no,
            raw_text=raw_text,
            extra_prose=extra_prose,
        )

    header_frozen = _freeze_value(header_raw)
    fmt = header_raw.get("format")
    version = header_raw.get("version")
    profile = header_raw.get("profile")
    question = header_raw.get("question")
    synthetic_raw = header_raw.get("synthetic_demo", False)

    if type(fmt) is not str or fmt != SHARE_FORMAT:
        issues.append(
            IssueRef(
                code="unsupported_format",
                section="coverage",
                severity="review",
                line=header_line_no,
            )
        )
    if type(version) is not int or version != 1:
        issues.append(
            IssueRef(
                code="unsupported_version",
                section="coverage",
                severity="review",
                line=header_line_no,
            )
        )

    required_header = {"format", "version", "profile", "question"}
    allowed_header = required_header | {"synthetic_demo"}
    header_keys = set(header_raw)
    if required_header - header_keys:
        issues.append(
            IssueRef(
                code="missing_required_field",
                section="coverage",
                severity="review",
                line=header_line_no,
            )
        )
    if header_keys - allowed_header:
        issues.append(
            IssueRef(
                code="unexpected_field",
                section="coverage",
                severity="review",
                line=header_line_no,
            )
        )

    valid_profile: str | None = None
    if type(profile) is str and profile in SUPPORTED_PROFILES:
        valid_profile = profile
    else:
        issues.append(
            IssueRef(
                code="unsupported_profile",
                section="coverage",
                severity="review",
                line=header_line_no,
            )
        )

    valid_question: str | None = question if type(question) is str else None
    if question is not None and type(question) is not str:
        issues.append(
            IssueRef(
                code="invalid_question",
                section="coverage",
                severity="review",
                line=header_line_no,
            )
        )

    synthetic_demo = synthetic_raw if type(synthetic_raw) is bool else False
    if type(synthetic_raw) is not bool:
        issues.append(
            IssueRef(
                code="invalid_synthetic_flag",
                section="coverage",
                severity="review",
                line=header_line_no,
            )
        )

    # Parse all record lines strictly as JSON.
    parsed_records: list[ParsedCandidateRecord] = []
    seen_positions: set[tuple[int, int]] = set()
    duplicate_positions: set[tuple[int, int]] = set()
    previous_position: tuple[int, int] | None = None
    is_ordered = True

    for line_no, raw_line in json_lines[1:]:
        if not raw_line.strip():
            return _error_result(
                "invalid_json",
                byte_length=byte_len,
                envelope_format=envelope_format,
                line=line_no,
                raw_text=raw_text,
                extra_prose=extra_prose,
            )
        try:
            obj = _strict_parse_json_line(raw_line)
        except _JsonSyntaxFailure as exc:
            return _error_result(
                exc.code,
                byte_length=byte_len,
                envelope_format=envelope_format,
                line=line_no,
                raw_text=raw_text,
                extra_prose=extra_prose,
            )
        if type(obj) is not dict:
            return _error_result(
                "record_not_object",
                byte_length=byte_len,
                envelope_format=envelope_format,
                line=line_no,
                raw_text=raw_text,
                extra_prose=extra_prose,
            )

        rec_keys = set(obj)
        required_rec = {"source", "record", "kind", "fields"}
        if required_rec - rec_keys:
            issues.append(
                IssueRef(
                    code="missing_required_field",
                    section="coverage",
                    severity="review",
                    line=line_no,
                )
            )
            continue
        if rec_keys - required_rec:
            issues.append(
                IssueRef(
                    code="unexpected_field",
                    section="coverage",
                    severity="review",
                    line=line_no,
                )
            )

        src = obj["source"]
        rec_idx = obj["record"]
        raw_kind = obj["kind"]
        raw_fields = obj["fields"]

        if (
            type(src) is not int
            or type(rec_idx) is not int
            or src < 1
            or src > MAX_SOURCES
            or rec_idx < 1
        ):
            issues.append(
                IssueRef(
                    code="invalid_position",
                    section="coverage",
                    severity="review",
                    line=line_no,
                )
            )
            continue

        if type(raw_fields) is not dict:
            issues.append(
                IssueRef(
                    code="invalid_record_fields",
                    section="coverage",
                    severity="review",
                    source=src,
                    record=rec_idx,
                    line=line_no,
                )
            )
            continue

        parsed_kind_enum: RecordKind | None = None
        if type(raw_kind) is str:
            try:
                parsed_kind_enum = RecordKind(raw_kind)
            except ValueError:
                parsed_kind_enum = None
        if parsed_kind_enum is None:
            issues.append(
                IssueRef(
                    code="invalid_record_kind",
                    section="coverage",
                    severity="review",
                    source=src,
                    record=rec_idx,
                    line=line_no,
                )
            )
        else:
            allowed_keys = ALLOWED_RECORD_FIELDS[parsed_kind_enum]
            for field_key in raw_fields:
                if field_key not in allowed_keys:
                    issues.append(
                        IssueRef(
                            code="unexpected_record_field",
                            section="coverage",
                            severity="review",
                            source=src,
                            record=rec_idx,
                            line=line_no,
                        )
                    )
                    break

        pos = (src, rec_idx)
        if pos in seen_positions:
            duplicate_positions.add(pos)
            issues.append(
                IssueRef(
                    code="duplicate_position",
                    section="coverage",
                    severity="review",
                    source=src,
                    record=rec_idx,
                    line=line_no,
                )
            )
        if previous_position is not None and pos < previous_position:
            is_ordered = False
            issues.append(
                IssueRef(
                    code="unsorted_records",
                    section="coverage",
                    severity="review",
                    source=src,
                    record=rec_idx,
                    line=line_no,
                )
            )
        seen_positions.add(pos)
        previous_position = pos

        parsed_records.append(
            ParsedCandidateRecord(
                source=src,
                record=rec_idx,
                kind=raw_kind if type(raw_kind) is str else "unknown",
                fields=_freeze_value(raw_fields),
                line_number=line_no,
                raw_line=raw_line,
            )
        )

    if not parsed_records:
        issues.append(
            IssueRef(code="empty_candidate_records", section="coverage", severity="review")
        )

    # Alignment against expected source positions when provided.
    aligned_positions: tuple[tuple[int, int], ...]
    missing_positions: tuple[tuple[int, int], ...]
    unexpected_positions: tuple[tuple[int, int], ...]

    if expected_positions is not None:
        expected_tuple = tuple(expected_positions)
        expected_set = set(expected_tuple)
        parsed_positions = [r.position_key for r in parsed_records]
        parsed_set = set(parsed_positions)

        missing = [pos for pos in expected_tuple if pos not in parsed_set]
        unexpected = [pos for pos in parsed_positions if pos not in expected_set]
        for pos in missing:
            issues.append(
                IssueRef(
                    code="missing_source_record",
                    section="coverage",
                    severity="review",
                    source=pos[0],
                    record=pos[1],
                )
            )
        for pos in unexpected:
            issues.append(
                IssueRef(
                    code="unexpected_source_record",
                    section="coverage",
                    severity="review",
                    source=pos[0],
                    record=pos[1],
                )
            )
        aligned = [
            pos
            for pos in expected_tuple
            if pos in parsed_set and pos not in duplicate_positions
        ]
        aligned_positions = tuple(aligned) if is_ordered else ()
        missing_positions = tuple(missing)
        unexpected_positions = tuple(dict.fromkeys(unexpected))
    else:
        aligned_positions = (
            tuple(r.position_key for r in parsed_records if r.position_key not in duplicate_positions)
            if is_ordered
            else ()
        )
        missing_positions = ()
        unexpected_positions = ()

    final_status = SectionStatus.REVIEW if issues else SectionStatus.PASS
    reason_codes = _dedupe_codes(issues) if issues else ("candidate_aligned",)

    return ParsedExternalCandidate(
        status=final_status,
        envelope_format=envelope_format,
        profile=valid_profile,
        synthetic_demo=synthetic_demo,
        records=tuple(parsed_records),
        aligned_positions=aligned_positions,
        missing_positions=missing_positions,
        unexpected_positions=unexpected_positions,
        byte_length=byte_len,
        issues=tuple(issues),
        reason_codes=reason_codes,
        header=header_frozen,
        question=valid_question,
        extra_prose_lines=extra_prose,
        raw_text=raw_text,
    )
