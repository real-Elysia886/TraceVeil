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

from dataclasses import dataclass, field, replace
import hashlib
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
    ContractError,
    validate_version,
    SUPPORTED_SHARE_FORMATS,
    SUPPORTED_PROFILES,
    EnvelopeFormat,
    IssueRef,
    RecordKind,
    SectionStatus,
)

_FENCE_OPEN_RE = re.compile(r"^(`{3,})([A-Za-z0-9_-]*)$")
_FENCE_CLOSE_RE = re.compile(r"^(`{3,})$")
_DECLARED_HEADING_PREFIX = "# TraceVeil Share ("
_ALLOWED_MARKDOWN_HEADINGS = {f"# TraceVeil Share ({item})" for item in SUPPORTED_SHARE_FORMATS}
_MAX_JSON_VALUE_DEPTH = 64
_MAX_JSON_VALUE_NODES = 8192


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
    """Freeze JSON values iteratively under explicit depth and node budgets."""
    tasks: list[tuple[str, Any, int]] = [("visit", value, 0)]
    results: list[Any] = []
    nodes = 0

    while tasks:
        operation, current, depth = tasks.pop()
        if operation == "finish_list":
            count = current
            children = results[-count:] if count else []
            if count:
                del results[-count:]
            results.append(tuple(children))
            continue
        if operation == "finish_dict":
            keys = current
            count = len(keys)
            children = results[-count:] if count else []
            if count:
                del results[-count:]
            results.append(MappingProxyType(dict(zip(keys, children))))
            continue

        nodes += 1
        if depth > _MAX_JSON_VALUE_DEPTH or nodes > _MAX_JSON_VALUE_NODES:
            raise _JsonSyntaxFailure("candidate_structure_budget_exceeded")
        if current is None or type(current) in (bool, int, str):
            results.append(current)
        elif type(current) is float:
            if not math.isfinite(current):
                raise _JsonSyntaxFailure("nonfinite_json_number")
            results.append(current)
        elif isinstance(current, list):
            tasks.append(("finish_list", len(current), depth))
            tasks.extend(("visit", child, depth + 1) for child in reversed(current))
        elif isinstance(current, dict):
            items = tuple(current.items())
            keys = tuple(key for key, _child in items)
            tasks.append(("finish_dict", keys, depth))
            tasks.extend(("visit", child, depth + 1) for _key, child in reversed(items))
        else:
            results.append(current)

    return results[0]


def _json_failure_result(
    code: str,
    *,
    byte_length: int,
    raw_text: str,
    envelope_format: EnvelopeFormat | None = None,
    line: int | None = None,
    extra_prose: tuple[str, ...] = (),
) -> ParsedExternalCandidate:
    if code in {"input_too_deep", "candidate_structure_budget_exceeded"}:
        return _review_unstructured(
            "candidate_structure_budget_exceeded",
            byte_length=byte_length,
            raw_text=raw_text,
            envelope_format=envelope_format,
            line=line,
            extra_prose=extra_prose,
        )
    return _error_result(
        code,
        byte_length=byte_length,
        envelope_format=envelope_format,
        line=line,
        raw_text=raw_text,
        extra_prose=extra_prose,
    )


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
    raw_sha256: str = ""
    mapping_version: str | None = None
    mapped_sha256: str | None = None
    external_mapped: bool = False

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
            "raw_sha256": self.raw_sha256,
            "mapping_version": self.mapping_version,
            "mapped_sha256": self.mapped_sha256,
            "external_mapped": self.external_mapped,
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
        canonical_prefix = len(prefix_lines) == 2 and prefix_lines[0] in _ALLOWED_MARKDOWN_HEADINGS and prefix_lines[1] == ""
        if not canonical_prefix:
            extra_prose.extend(ln for ln in prefix_lines if ln not in _ALLOWED_MARKDOWN_HEADINGS and ln != "")
            if not any(ln in _ALLOWED_MARKDOWN_HEADINGS for ln in prefix_lines):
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


def _parse_native_candidate(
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
        return _json_failure_result(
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
        return _json_failure_result(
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

    try:
        header_frozen = _freeze_value(header_raw)
    except _JsonSyntaxFailure as exc:
        return _json_failure_result(
            exc.code,
            byte_length=byte_len,
            raw_text=raw_text,
            envelope_format=envelope_format,
            line=header_line_no,
            extra_prose=extra_prose,
        )
    fmt = header_raw.get("format")
    version = header_raw.get("version")
    profile = header_raw.get("profile")
    question = header_raw.get("question")
    synthetic_raw = header_raw.get("synthetic_demo", False)

    if type(fmt) is not str or fmt not in SUPPORTED_SHARE_FORMATS:
        issues.append(
            IssueRef(
                code="unsupported_format",
                section="coverage",
                severity="review",
                line=header_line_no,
            )
        )
    if type(version) is not int or isinstance(version, bool):
        issues.append(
            IssueRef(
                code="unsupported_version",
                section="coverage",
                severity="review",
                line=header_line_no,
            )
        )
    elif type(fmt) is str and fmt in SUPPORTED_SHARE_FORMATS:
        try:
            validate_version("share", fmt, version)
        except ContractError as exc:
            issues.append(IssueRef(code=exc.code, section="coverage", severity="review", line=header_line_no))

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

    valid_query = None
    declared_title = next((line for line in raw_text.splitlines() if line.startswith(_DECLARED_HEADING_PREFIX)), None)
    canonical_title = f"# TraceVeil Share ({fmt})" if fmt in SUPPORTED_SHARE_FORMATS else None
    if declared_title is not None and declared_title != canonical_title:
        issues.append(IssueRef(code="format_title_mismatch", section="coverage", severity="review", line=1))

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
            return _json_failure_result(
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

        try:
            frozen_fields = _freeze_value(raw_fields)
        except _JsonSyntaxFailure as exc:
            return _json_failure_result(
                exc.code,
                byte_length=byte_len,
                raw_text=raw_text,
                envelope_format=envelope_format,
                line=line_no,
                extra_prose=extra_prose,
            )
        parsed_records.append(
            ParsedCandidateRecord(
                source=src,
                record=rec_idx,
                kind=raw_kind if type(raw_kind) is str else "unknown",
                fields=frozen_fields,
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


_EXTERNAL_MAPPING_NAMES = frozenset(
    {"auto", "none", "external-jsonl-v1", "external-bundle-v1"}
)
_EXTERNAL_CLAIM_KEYS = frozenset(
    {
        "verdict", "approved", "exit_code", "passed", "pass", "privacy_passed",
        "audit_result", "status_override", "query", "query_kind", "status_filter",
        "allowed_modules", "verified", "trust_me",
    }
)
_EXTERNAL_REDACTION_VALUES = frozenset(
    {"[removed]", "[redacted]", "<redacted>", "***"}
)
_EXTERNAL_FRAME_TAGS = frozenset({"traceback_frame", "frame"})
_EXTERNAL_EXCEPTION_TAGS = frozenset({"traceback_exception", "exception"})
_EXTERNAL_REPEAT_TAGS = frozenset({"traceback_repeat", "repeat"})


def _external_issue(
    code: str,
    *,
    source: int | None = None,
    record: int | None = None,
    line: int | None = None,
) -> IssueRef:
    return IssueRef(
        code=code,
        section="coverage",
        severity="review",
        source=source,
        record=record,
        line=line,
    )


def _claim_issues(
    value: Mapping[str, Any],
    *,
    source: int | None = None,
    record: int | None = None,
    line: int | None = None,
) -> list[IssueRef]:
    claims: list[IssueRef] = []
    pending: list[tuple[Any, int]] = [(value, 0)]
    nodes = 0
    while pending:
        current, depth = pending.pop()
        nodes += 1
        if depth > _MAX_JSON_VALUE_DEPTH or nodes > _MAX_JSON_VALUE_NODES:
            claims.append(
                _external_issue(
                    "candidate_structure_budget_exceeded",
                    source=source,
                    record=record,
                    line=line,
                )
            )
            break
        if isinstance(current, Mapping):
            for key, child in current.items():
                if key in _EXTERNAL_CLAIM_KEYS:
                    claims.append(
                        _external_issue("untrusted_candidate_claim", source=source, record=record, line=line)
                    )
                if isinstance(child, (Mapping, list, tuple)):
                    pending.append((child, depth + 1))
        elif isinstance(current, (list, tuple)):
            pending.extend((child, depth + 1) for child in current)
    return claims


def _external_record_fields(
    value: Mapping[str, Any],
) -> tuple[str | None, dict[str, Any], list[IssueRef]]:
    """Map one third-party record while preserving the traceback trust boundary."""
    issues: list[IssueRef] = []
    tag = next(
        (value[key] for key in ("kind", "type", "record_type") if key in value),
        None,
    )
    normalized_tag = tag.strip().lower() if type(tag) is str else ""

    if normalized_tag in _EXTERNAL_FRAME_TAGS:
        names = ("chain_index", "frame_index", "file", "file_id", "line", "function", "code")
        allowed = set(names) | {"source", "record", "kind", "type", "record_type"}
        if set(value) - allowed:
            issues.append(_external_issue("unexpected_record_field"))
        fields = {name: value[name] for name in names if name in value}
        if not any(name in fields for name in ("chain_index", "frame_index", "file", "line", "function", "code")):
            return None, {}, issues
        for name in ("chain_index", "frame_index", "line"):
            if name in fields and type(fields[name]) is not int:
                issues.append(_external_issue("invalid_external_field"))
        for name in ("file", "file_id", "function", "code"):
            if name in fields and type(fields[name]) is not str:
                issues.append(_external_issue("invalid_external_field"))
        return str(RecordKind.TRACEBACK_FRAME), fields, issues

    if normalized_tag in _EXTERNAL_EXCEPTION_TAGS:
        names = ("chain_index", "relation", "exception_type", "message", "missing_module")
        allowed = set(names) | {"source", "record", "kind", "type", "record_type"}
        if set(value) - allowed:
            issues.append(_external_issue("unexpected_record_field"))
        fields = {name: value[name] for name in names if name in value}
        if not any(name in fields for name in ("chain_index", "relation", "exception_type", "message", "missing_module")):
            return None, {}, issues
        if "message" in fields and type(fields["message"]) is str:
            if fields["message"].strip().lower() in _EXTERNAL_REDACTION_VALUES:
                fields["message"] = "[REMOVED]"
        for name in ("chain_index",):
            if name in fields and type(fields[name]) is not int:
                issues.append(_external_issue("invalid_external_field"))
        for name in ("relation", "exception_type", "message", "missing_module"):
            if name in fields and type(fields[name]) is not str:
                issues.append(_external_issue("invalid_external_field"))
                fields[name] = json.dumps(fields[name], ensure_ascii=False, sort_keys=True)
        return str(RecordKind.TRACEBACK_EXCEPTION), fields, issues

    if normalized_tag in _EXTERNAL_REPEAT_TAGS:
        allowed = {
            "source", "record", "kind", "type", "record_type", "chain_index",
            "frame_index", "count", "repeat_count",
        }
        if set(value) - allowed:
            issues.append(_external_issue("unexpected_record_field"))
        return None, {}, issues

    fields: dict[str, Any] = {}
    request_names = [name for name in ("request_id", "req", "request") if name in value]
    request_values = [value[name] for name in request_names]
    if len(request_values) > 1:
        first_request = request_values[0]
        if any(type(item) is not type(first_request) or item != first_request for item in request_values[1:]):
            issues.append(_external_issue("ambiguous_external_request_field"))
    if request_names:
        request = request_values[0]
        if type(request) in (str, int) and request != "":
            fields["request"] = request
        else:
            issues.append(_external_issue("invalid_external_field"))
        if any(type(item) not in (str, int) or item == "" for item in request_values[1:]):
            issues.append(_external_issue("invalid_external_field"))

    recognized_http_names = {
        "status", "event", "line", "file", "file_id", "authorization",
        "host", "user", "email", "ip", "message",
    }
    has_http_shape = bool(request_names or recognized_http_names.intersection(value))
    if not has_http_shape:
        return None, {}, issues

    for name in ("status", "line"):
        if name not in value:
            continue
        if type(value[name]) is int:
            fields[name] = value[name]
        else:
            issues.append(_external_issue("invalid_external_field"))
    for name in ("event", "file", "file_id", "host", "user", "email", "ip", "message"):
        if name not in value:
            continue
        item = value[name]
        if type(item) is str:
            fields[name] = item
        else:
            issues.append(_external_issue("invalid_external_field"))
            fields[name] = json.dumps(item, ensure_ascii=False, sort_keys=True)
    if "authorization" in value:
        auth = value["authorization"]
        if type(auth) is str and auth.strip().lower() in _EXTERNAL_REDACTION_VALUES:
            fields["authorization"] = "[REMOVED]"
        elif type(auth) is str:
            fields["authorization"] = auth
        else:
            issues.append(_external_issue("invalid_external_field"))
            fields["authorization"] = json.dumps(auth, ensure_ascii=False, sort_keys=True)

    if "status" in fields and "event" not in fields and "line" not in fields:
        kind = RecordKind.REQUEST_GATEWAY
    elif "event" in fields or "line" in fields:
        kind = RecordKind.REQUEST_APP
    else:
        kind = RecordKind.REQUEST_RECORD
    return str(kind), fields, issues


def _thaw_value(value: Any) -> Any:
    if isinstance(value, Mapping):
        return {key: _thaw_value(item) for key, item in value.items()}
    if isinstance(value, tuple):
        return [_thaw_value(item) for item in value]
    return value


def _mapped_records_sha256(records: Sequence[ParsedCandidateRecord]) -> str:
    canonical = [
        {
            "source": record.source,
            "record": record.record,
            "kind": record.kind,
            "fields": _thaw_value(record.fields),
        }
        for record in records
    ]
    payload = json.dumps(
        canonical,
        ensure_ascii=False,
        allow_nan=False,
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")
    return hashlib.sha256(payload).hexdigest()


def _external_mapped_result(
    *,
    raw_text: str,
    raw_bytes: bytes,
    mapping_version: str,
    rows: Sequence[tuple[int, int, Mapping[str, Any], int, str]],
    expected_positions: Sequence[tuple[int, int]] | None,
    issues: Sequence[IssueRef],
    mapping_attempted: bool = True,
) -> ParsedExternalCandidate:
    all_issues = list(issues)
    records: list[ParsedCandidateRecord] = []
    previous_position: tuple[int, int] | None = None
    seen_positions: set[tuple[int, int]] = set()
    duplicate_positions: set[tuple[int, int]] = set()
    ordered = True
    for source, record_index, row, line_number, raw_line in rows:
        row_issues = _claim_issues(row, source=source, record=record_index, line=line_number)
        all_issues.extend(row_issues)
        kind, fields, field_issues = _external_record_fields(row)
        all_issues.extend(
            replace(issue, source=source, record=record_index, line=line_number)
            for issue in field_issues
        )
        if kind is None:
            all_issues.append(
                _external_issue(
                    "unsupported_candidate_record",
                    source=source,
                    record=record_index,
                    line=line_number,
                )
            )
            continue
        position = (source, record_index)
        if position in seen_positions:
            duplicate_positions.add(position)
            all_issues.append(_external_issue("duplicate_position", source=source, record=record_index, line=line_number))
        if previous_position is not None and position < previous_position:
            ordered = False
            all_issues.append(_external_issue("unsorted_records", source=source, record=record_index, line=line_number))
        seen_positions.add(position)
        previous_position = position
        try:
            frozen_fields = _freeze_value(fields)
        except _JsonSyntaxFailure:
            return _review_unstructured(
                "candidate_structure_budget_exceeded",
                byte_length=len(raw_bytes),
                raw_text=raw_text,
                line=line_number,
            )
        records.append(
            ParsedCandidateRecord(
                source=source,
                record=record_index,
                kind=kind,
                fields=frozen_fields,
                line_number=line_number,
                raw_line=raw_line,
            )
        )

    if not records:
        if not any(issue.code == "unsupported_candidate_format" for issue in all_issues):
            all_issues.append(_external_issue("unsupported_candidate_format"))

    expected = tuple(expected_positions or ())
    expected_set = set(expected)
    positions = [record.position_key for record in records]
    position_set = set(positions)
    if expected_positions is not None:
        missing = [position for position in expected if position not in position_set]
        unexpected = [position for position in positions if position not in expected_set]
        for source, record_index in missing:
            all_issues.append(_external_issue("missing_source_record", source=source, record=record_index))
        for source, record_index in unexpected:
            all_issues.append(_external_issue("unexpected_source_record", source=source, record=record_index))
        aligned = tuple(
            position for position in expected
            if position in position_set and position not in duplicate_positions
        ) if ordered else ()
        missing_positions = tuple(missing)
        unexpected_positions = tuple(dict.fromkeys(unexpected))
    else:
        aligned = tuple(position for position in positions if position not in duplicate_positions) if ordered else ()
        missing_positions = ()
        unexpected_positions = ()

    external_mapped = bool(records) and mapping_attempted
    mapped_sha = _mapped_records_sha256(records) if external_mapped else None
    final_status = SectionStatus.REVIEW if all_issues else SectionStatus.PASS
    return ParsedExternalCandidate(
        status=final_status,
        envelope_format=None,
        profile=None,
        synthetic_demo=False,
        records=tuple(records),
        aligned_positions=aligned,
        missing_positions=missing_positions,
        unexpected_positions=unexpected_positions,
        byte_length=len(raw_bytes),
        issues=tuple(all_issues),
        reason_codes=_dedupe_codes(all_issues) if all_issues else ("candidate_aligned",),
        raw_text=raw_text,
        raw_sha256=hashlib.sha256(raw_bytes).hexdigest(),
        mapping_version=mapping_version if external_mapped else None,
        mapped_sha256=mapped_sha,
        external_mapped=external_mapped,
    )


def _external_rows_from_jsonl(
    text: str,
    *,
    expected_positions: Sequence[tuple[int, int]] | None,
) -> tuple[list[tuple[int, int, Mapping[str, Any], int, str]], list[IssueRef], str | None]:
    raw_objects: list[tuple[int, dict[str, Any], str]] = []
    offset = 0
    for line_number, line_with_end in enumerate(text.splitlines(keepends=True), start=1):
        line = line_with_end.rstrip("\r\n")
        if not line.strip():
            offset += len(line_with_end)
            continue
        try:
            value = _strict_parse_json_line(line)
        except _JsonSyntaxFailure as exc:
            return [], [], exc.code
        if type(value) is not dict:
            return [], [], "record_not_object"
        raw_objects.append((line_number, value, line))
        offset += len(line_with_end)

    issues: list[IssueRef] = []
    if not raw_objects:
        return [], [_external_issue("empty_candidate_records")], None
    expected_sources = sorted({source for source, _record in (expected_positions or ())})
    any_position = any("source" in obj or "record" in obj for _line, obj, _raw in raw_objects)
    if not any_position and len(expected_sources) > 1:
        issues.append(_external_issue("external_alignment_unprovable"))
        return [], issues, None

    default_source = expected_sources[0] if len(expected_sources) == 1 else 1
    rows: list[tuple[int, int, Mapping[str, Any], int, str]] = []
    for row_index, (line_number, obj, raw_line) in enumerate(raw_objects, start=1):
        source: Any = obj.get("source")
        record_index: Any = obj.get("record")
        if any_position:
            if type(source) is not int or not 1 <= source <= MAX_SOURCES or type(record_index) is not int or record_index < 1:
                issues.append(_external_issue("invalid_position", line=line_number))
                continue
        else:
            source, record_index = default_source, row_index
        rows.append((source, record_index, obj, line_number, raw_line))
    return rows, issues, None


def _external_rows_from_bundle(
    document: Mapping[str, Any],
    *,
    expected_positions: Sequence[tuple[int, int]] | None,
) -> tuple[list[tuple[int, int, Mapping[str, Any], int, str]], list[IssueRef]]:
    issues = _claim_issues({key: value for key, value in document.items() if key not in {"sources", "records"}})
    expected_sources = sorted({source for source, _record in (expected_positions or ())})
    rows: list[tuple[int, int, Mapping[str, Any], int, str]] = []
    if "sources" in document and "records" in document:
        issues.append(_external_issue("ambiguous_external_bundle"))
        return rows, issues

    if "sources" in document:
        groups = document.get("sources")
        if type(groups) is not list:
            issues.append(_external_issue("invalid_external_sources"))
            return rows, issues
        seen_sources: set[int] = set()
        previous_source: int | None = None
        for group_index, group in enumerate(groups, start=1):
            if type(group) is not dict:
                issues.append(_external_issue("invalid_external_source_group", line=group_index))
                continue
            group_source = group.get("source")
            if type(group_source) is not int or not 1 <= group_source <= MAX_SOURCES:
                issues.append(_external_issue("invalid_position", line=group_index))
                continue
            issues.extend(
                _claim_issues(
                    {key: value for key, value in group.items() if key != "records"},
                    source=group_source,
                    line=group_index,
                )
            )
            if group_source in seen_sources:
                issues.append(_external_issue("duplicate_source", source=group_source, line=group_index))
            if previous_source is not None and group_source < previous_source:
                issues.append(_external_issue("unsorted_sources", source=group_source, line=group_index))
            seen_sources.add(group_source)
            previous_source = group_source
            group_records = group.get("records")
            if type(group_records) is not list:
                issues.append(_external_issue("invalid_external_records", source=group_source, line=group_index))
                continue
            has_record_positions = any(type(item) is dict and "record" in item for item in group_records)
            for local_index, item in enumerate(group_records, start=1):
                line_number = local_index
                if type(item) is not dict:
                    issues.append(_external_issue("record_not_object", source=group_source, record=local_index, line=line_number))
                    continue
                raw_source = item.get("source", group_source)
                if type(raw_source) is not int or raw_source != group_source:
                    issues.append(_external_issue("invalid_position", source=group_source, record=local_index, line=line_number))
                    continue
                if has_record_positions:
                    record_index = item.get("record")
                    if type(record_index) is not int or record_index < 1:
                        issues.append(_external_issue("invalid_position", source=group_source, line=line_number))
                        continue
                else:
                    record_index = local_index
                rows.append((group_source, record_index, item, line_number, json.dumps(item, ensure_ascii=False, separators=(",", ":"))))
        return rows, issues

    document_records = document.get("records")
    if type(document_records) is not list:
        issues.append(_external_issue("unsupported_candidate_format"))
        return rows, issues
    any_position = any(type(item) is dict and ("source" in item or "record" in item) for item in document_records)
    if not any_position and len(expected_sources) > 1:
        issues.append(_external_issue("external_alignment_unprovable"))
        return rows, issues
    default_source = expected_sources[0] if len(expected_sources) == 1 else 1
    for row_index, item in enumerate(document_records, start=1):
        if type(item) is not dict:
            issues.append(_external_issue("record_not_object", line=row_index))
            continue
        source = item.get("source")
        record_index = item.get("record")
        if any_position:
            if type(source) is not int or not 1 <= source <= MAX_SOURCES or type(record_index) is not int or record_index < 1:
                issues.append(_external_issue("invalid_position", line=row_index))
                continue
        else:
            source, record_index = default_source, row_index
        rows.append((source, record_index, item, row_index, json.dumps(item, ensure_ascii=False, separators=(",", ":"))))
    return rows, issues


def _looks_like_native_declaration(text: str) -> bool:
    if any(line.startswith(_DECLARED_HEADING_PREFIX) for line in text.splitlines()):
        return True
    first = next((line for line in text.splitlines() if line.strip()), "")
    try:
        value = _strict_parse_json_line(first)
    except _JsonSyntaxFailure:
        return bool(re.search(r'"format"\s*:\s*"traceveil-share-', first))
    return (
        type(value) is dict
        and type(value.get("format")) is str
        and value["format"].startswith("traceveil-share-")
    )


def _result_with_metadata(
    result: ParsedExternalCandidate,
    *,
    raw_sha256: str,
    mapping_version: str | None = None,
) -> ParsedExternalCandidate:
    return replace(result, raw_sha256=raw_sha256, mapping_version=mapping_version)


def parse_external_candidate(
    raw_bytes: bytes,
    *,
    expected_positions: Sequence[tuple[int, int]] | None = None,
    external_mapping: str = "auto",
) -> ParsedExternalCandidate:
    """Parse native shares or explicitly supported third-party formats."""
    if type(external_mapping) is not str or external_mapping not in _EXTERNAL_MAPPING_NAMES:
        raise ContractError("unsupported_external_mapping")
    if type(raw_bytes) is not bytes:
        return _parse_native_candidate(raw_bytes, expected_positions=expected_positions)
    raw_sha256 = hashlib.sha256(raw_bytes).hexdigest()
    if len(raw_bytes) > MAX_CANDIDATE_BYTES:
        return replace(
            _error_result("candidate_too_large", byte_length=len(raw_bytes)),
            raw_sha256=raw_sha256,
        )
    try:
        raw_text = raw_bytes.decode("utf-8")
    except UnicodeError:
        return _result_with_metadata(
            _parse_native_candidate(raw_bytes, expected_positions=expected_positions),
            raw_sha256=raw_sha256,
        )

    native_declared = _looks_like_native_declaration(raw_text)
    if native_declared or external_mapping == "none":
        native = _parse_native_candidate(raw_bytes, expected_positions=expected_positions)
        native_mapping = None
        if isinstance(native.header, Mapping):
            fmt = native.header.get("format")
            if fmt in SUPPORTED_SHARE_FORMATS:
                native_mapping = fmt
        return _result_with_metadata(native, raw_sha256=raw_sha256, mapping_version=native_mapping)

    document: Any = None
    document_error: str | None = None
    try:
        document = _strict_parse_json_line(raw_text)
    except _JsonSyntaxFailure as exc:
        document_error = exc.code

    def unsupported_version_result() -> ParsedExternalCandidate:
        issue = _external_issue("unsupported_version")
        result = _review_unstructured(
            "unsupported_version",
            byte_length=len(raw_bytes),
            raw_text=raw_text,
        )
        return replace(result, raw_sha256=raw_sha256, issues=(issue,), reason_codes=(issue.code,))

    def bundle_declarations(value: Mapping[str, Any]) -> tuple[list[str], bool]:
        declarations = [
            value[key]
            for key in ("mapping_version", "format")
            if key in value and type(value[key]) is str
        ]
        external_declarations = [
            item for item in declarations
            if item.startswith(("external-bundle-", "external-jsonl-"))
        ]
        conflict = len(declarations) == 2 and declarations[0] != declarations[1]
        unsupported = conflict or any(
            item.startswith("external-bundle-") and item != "external-bundle-v1"
            or item.startswith("external-jsonl-") and item != "external-jsonl-v1"
            for item in external_declarations
        )
        return external_declarations, unsupported

    def malformed_bundle_marker() -> str | None:
        # With invalid JSON, only inspect a declaration at the document root's
        # opening. Never search nested or later text for version-like keys.
        match = re.match(
            r'\s*\{\s*"(?:mapping_version|format)"\s*:\s*"(external-bundle-v\d+)"',
            raw_text,
        )
        return match.group(1) if match is not None else None

    if external_mapping == "external-jsonl-v1":
        # An explicitly selected mapper is authoritative. A one-line bundle is
        # an unsupported JSON object here, while a multi-line bundle fails the
        # strict per-line JSONL parser below.
        if document_error is None and type(document) is dict:
            declarations, _unsupported = bundle_declarations(document)
            nonempty_lines = [line for line in raw_text.splitlines() if line.strip()]
            if len(nonempty_lines) == 1 and (
                any(item.startswith("external-bundle-") for item in declarations)
                or type(document.get("sources")) is list
            ):
                result = _review_unstructured(
                    "unsupported_candidate_format",
                    byte_length=len(raw_bytes),
                    raw_text=raw_text,
                )
                return replace(result, raw_sha256=raw_sha256)
        rows, issues, parse_error = _external_rows_from_jsonl(
            raw_text,
            expected_positions=expected_positions,
        )
        if parse_error is not None:
            return replace(
                _json_failure_result(parse_error, byte_length=len(raw_bytes), raw_text=raw_text),
                raw_sha256=raw_sha256,
            )
        return _external_mapped_result(
            raw_text=raw_text,
            raw_bytes=raw_bytes,
            mapping_version="external-jsonl-v1",
            rows=rows,
            expected_positions=expected_positions,
            issues=issues,
            mapping_attempted=True,
        )

    if document_error is not None and external_mapping in {"auto", "external-bundle-v1"}:
        marker = malformed_bundle_marker()
        if marker is not None:
            if marker != "external-bundle-v1":
                return unsupported_version_result()
            return replace(
                _json_failure_result(document_error, byte_length=len(raw_bytes), raw_text=raw_text),
                raw_sha256=raw_sha256,
            )

    if type(document) is dict:
        declarations, unsupported = bundle_declarations(document)
        if unsupported:
            return unsupported_version_result()
        bundle_declared = any(item.startswith("external-bundle-") for item in declarations)
        if external_mapping == "external-bundle-v1" or bundle_declared:
            if "mapping_version" in document and "format" in document:
                if document["mapping_version"] != document["format"]:
                    return unsupported_version_result()
            if not bundle_declared:
                result = _review_unstructured("unsupported_candidate_format", byte_length=len(raw_bytes), raw_text=raw_text)
                return replace(result, raw_sha256=raw_sha256)
            if any(item != "external-bundle-v1" for item in declarations):
                return unsupported_version_result()
            if external_mapping not in {"auto", "external-bundle-v1"}:
                result = _review_unstructured("unsupported_candidate_format", byte_length=len(raw_bytes), raw_text=raw_text)
                return replace(result, raw_sha256=raw_sha256)
            if "mapping_version" not in document and "format" not in document:
                result = _review_unstructured("unsupported_candidate_format", byte_length=len(raw_bytes), raw_text=raw_text)
                return replace(result, raw_sha256=raw_sha256)
            if external_mapping == "external-bundle-v1" and not bundle_declared:
                result = _review_unstructured("unsupported_candidate_format", byte_length=len(raw_bytes), raw_text=raw_text)
                return replace(result, raw_sha256=raw_sha256)
            if external_mapping == "external-jsonl-v1":
                result = _review_unstructured("unsupported_candidate_format", byte_length=len(raw_bytes), raw_text=raw_text)
                return replace(result, raw_sha256=raw_sha256)
            rows, issues = _external_rows_from_bundle(document, expected_positions=expected_positions)
            return _external_mapped_result(
                raw_text=raw_text,
                raw_bytes=raw_bytes,
                mapping_version="external-bundle-v1",
                rows=rows,
                expected_positions=expected_positions,
                issues=issues,
                mapping_attempted=True,
            )

    if external_mapping == "external-bundle-v1":
        if document_error is not None:
            return replace(
                _json_failure_result(document_error, byte_length=len(raw_bytes), raw_text=raw_text),
                raw_sha256=raw_sha256,
            )
        result = _review_unstructured("unsupported_candidate_format", byte_length=len(raw_bytes), raw_text=raw_text)
        return replace(result, raw_sha256=raw_sha256)

    looks_like_jsonl = all(line.lstrip().startswith("{") for line in raw_text.splitlines() if line.strip())
    if document_error is not None and looks_like_jsonl:
        rows, issues, parse_error = _external_rows_from_jsonl(
            raw_text,
            expected_positions=expected_positions,
        )
        if parse_error is not None:
            return replace(
                _json_failure_result(parse_error, byte_length=len(raw_bytes), raw_text=raw_text),
                raw_sha256=raw_sha256,
            )
        result = _external_mapped_result(
            raw_text=raw_text,
            raw_bytes=raw_bytes,
            mapping_version="external-jsonl-v1",
            rows=rows,
            expected_positions=expected_positions,
            issues=issues,
            mapping_attempted=True,
        )
        return result

    if type(document) is dict:
        _declarations, unsupported = bundle_declarations(document)
        if unsupported:
            return unsupported_version_result()
        # A single valid request/traceback object is a one-record external JSONL.
        rows, issues, parse_error = _external_rows_from_jsonl(raw_text, expected_positions=expected_positions)
        if parse_error is None:
            result = _external_mapped_result(
                raw_text=raw_text,
                raw_bytes=raw_bytes,
                mapping_version="external-jsonl-v1",
                rows=rows,
                expected_positions=expected_positions,
                issues=issues,
                mapping_attempted=True,
            )
            if result.external_mapped:
                return result

    native = _parse_native_candidate(raw_bytes, expected_positions=expected_positions)
    return _result_with_metadata(native, raw_sha256=raw_sha256)
