"""Terminal text adapter and non-overlapping uncovered-segment classifier (V2-02-04).

Design invariants:
- Minimal supported diagnostic syntax: whitespace-separated allowlisted tokens
  ``status=<int>``, ``error=<Identifier>``, and ``line=<int>``. Never guesses
  request IDs or stack traces.
- Never executes text and never triggers terminal actions; ANSI CSI/OSC and C0
  control sequences are isolated as ``control_sequence`` segments.
- Partitions every non-whitespace span across both body lines and user question
  with ZERO overlap into: ``control_sequence``, ``diagnostic_kv``, ``sensitive``,
  ``dropped_non_diagnostic``, ``excluded_manual``, or ``uncovered``.
- Blank/whitespace-only inputs cannot pass (``SectionStatus.REVIEW``).
- Structured formats (``REQUEST_JSONL``, ``PYTHON_TRACEBACK``) are NEVER
  silently downgraded to terminal text (``SectionStatus.ERROR``).
"""

from __future__ import annotations

from dataclasses import dataclass, field, replace
import re
from typing import Any, Collection, Sequence

from .contracts import (
    physical_lines,
    FindingCategory,
    InputKind,
    IssueRef,
    Location,
    PolicyAction,
    Record,
    RecordKind,
    SectionStatus,
    Source,
    TextSpan,
)
from .detect_entities import detect_entities_in_text
from .detect_secrets import ALL_HIGH_RISK_KEYS, detect_high_risk_in_text, has_unclosed_high_risk_block
from .policy import ManualAnnotation

_KNOWN_SENSITIVE_KEY_LABELS: frozenset[str] = ALL_HIGH_RISK_KEYS | frozenset(
    {
        "host",
        "hostname",
        "fqdn",
        "server",
        "user",
        "username",
        "email",
        "user_email",
        "ip",
        "client_ip",
        "source_ip",
        "dest_ip",
        "path",
        "file",
        "filepath",
        "file_path",
        "dir",
        "directory",
        "src_path",
        "log_path",
        "workdir",
        "cwd",
    }
)

# ANSI CSI, OSC, ESC 2-byte sequences, and C0 control chars (excluding \t, \r, \n).
_CONTROL_RE = re.compile(
    r"\x1b\[[0-?]*[ -/]*[@-~]"
    r"|\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)"
    r"|\x1b[@-Z\\-_]"
    r"|[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]"
)
_ANSI_SEQUENCE_RE = re.compile(
    r"\x1b\[[0-?]*[ -/]*[@-~]"
    r"|\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)"
    r"|\x1b[@-Z\\-_]"
)
_STANDARD_LOG_LEVELS: frozenset[str] = frozenset(
    {
        "TRACE",
        "DEBUG",
        "INFO",
        "NOTICE",
        "WARN",
        "WARNING",
        "ERROR",
        "ERR",
        "CRITICAL",
        "FATAL",
        "ALERT",
    }
)
_STATUS_TOKEN_RE = re.compile(r"^status=(?P<val>\d{3})$")
_ERROR_TOKEN_RE = re.compile(r"^error=(?P<val>[A-Za-z_][A-Za-z0-9_.]*)$")
_LINE_TOKEN_RE = re.compile(r"^line=(?P<val>[1-9]\d*)$")
_TOKEN_RE = re.compile(r"[^\s]+")


@dataclass(frozen=True, slots=True)
class TerminalSegment:
    """One non-overlapping classified span inside a terminal source or user question."""

    kind: str  # "control_sequence" | "diagnostic_kv" | "sensitive" | "dropped_non_diagnostic" | "excluded_manual" | "uncovered"
    location: Location
    in_question: bool = False
    diagnostic_key: str | None = None
    category: FindingCategory | None = None
    drop_reason: str | None = None
    raw_text: str = field(default="", repr=False)

    def to_public_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {
            "kind": self.kind,
            "location": self.location.to_public_dict(),
            "in_question": self.in_question,
        }
        if self.diagnostic_key is not None:
            out["diagnostic_key"] = self.diagnostic_key
        if self.category is not None:
            out["category"] = str(self.category)
        if self.drop_reason is not None:
            out["drop_reason"] = self.drop_reason
        return out


@dataclass(frozen=True, slots=True)
class ParsedTerminalResult:
    """Immutable result of parsing terminal text and user question with coverage counts."""

    status: SectionStatus
    source_id: int
    records: tuple[Record, ...]
    segments: tuple[TerminalSegment, ...]
    question_segments: tuple[TerminalSegment, ...]
    uncovered_segments: tuple[TerminalSegment, ...]
    control_sequence_count: int
    diagnostic_field_count: int
    issues: tuple[IssueRef, ...]
    reason_codes: tuple[str, ...]

    @property
    def dropped_non_diagnostic_count(self) -> int:
        return sum(segment.kind == "dropped_non_diagnostic" for segment in self.segments)

    def to_public_dict(self) -> dict[str, Any]:
        return {
            "status": str(self.status),
            "source_id": self.source_id,
            "record_count": len(self.records),
            "segment_count": len(self.segments),
            "question_segment_count": len(self.question_segments),
            "uncovered_count": len(self.uncovered_segments),
            "control_sequence_count": self.control_sequence_count,
            "diagnostic_field_count": self.diagnostic_field_count,
            "dropped_non_diagnostic_count": self.dropped_non_diagnostic_count,
            "dropped_non_diagnostic_policy": (
                "structured_tsv_non_diagnostic" if self.dropped_non_diagnostic_count else None
            ),
            "reason_codes": list(self.reason_codes),
            "issues": [issue.to_public_dict() for issue in self.issues],
        }


def _spans_overlap(a_start: int, a_end: int, b_start: int, b_end: int) -> bool:
    return max(a_start, b_start) < min(a_end, b_end)


def _subtract_intervals(
    start: int,
    end: int,
    occupied: Sequence[tuple[int, int]],
) -> list[tuple[int, int]]:
    """Return remaining sub-intervals of [start, end) not covered by occupied intervals."""
    remaining = [(start, end)]
    for occ_s, occ_e in sorted(occupied):
        next_rem: list[tuple[int, int]] = []
        for r_s, r_e in remaining:
            if occ_e <= r_s or occ_s >= r_e:
                next_rem.append((r_s, r_e))
            else:
                if occ_s > r_s:
                    next_rem.append((r_s, occ_s))
                if occ_e < r_e:
                    next_rem.append((occ_e, r_e))
        remaining = next_rem
    return remaining


def _parse_diagnostic_token(token: str) -> tuple[str, Any] | None:
    m_status = _STATUS_TOKEN_RE.fullmatch(token)
    if m_status:
        val = int(m_status.group("val"))
        if 100 <= val <= 599:
            return "status", val
        return None
    m_err = _ERROR_TOKEN_RE.fullmatch(token)
    if m_err:
        return "error", m_err.group("val")
    m_line = _LINE_TOKEN_RE.fullmatch(token)
    if m_line:
        return "line", int(m_line.group("val"))
    return None


def _group_ordered_diagnostics(
    diagnostics: Sequence[tuple[str, Any, int, int]],
) -> tuple[list[list[tuple[str, Any, int, int]]], bool]:
    """Split repeated same-line diagnostics into complete ordered groups.

    Repeated fields are never collapsed. A repeated row is considered
    unambiguous only when every group starts with the first key, contains each
    key once, and has the same key set. The boolean result marks ambiguity.
    """
    if not diagnostics:
        return [], False

    keys = [item[0] for item in diagnostics]
    if len(set(keys)) == len(keys):
        return [list(diagnostics)], False

    first_key = keys[0]
    groups: list[list[tuple[str, Any, int, int]]] = []
    current: list[tuple[str, Any, int, int]] = []
    for item in diagnostics:
        if item[0] == first_key and current:
            groups.append(current)
            current = []
        current.append(item)
    if current:
        groups.append(current)

    if len(groups) < 2:
        return [], True
    first_group_keys = [item[0] for item in groups[0]]
    expected_key_set = set(first_group_keys)
    if len(first_group_keys) != len(expected_key_set):
        return [], True
    for group in groups:
        group_keys = [item[0] for item in group]
        if (
            not group
            or group[0][0] != first_key
            or len(group_keys) != len(set(group_keys))
            or set(group_keys) != expected_key_set
        ):
            return [], True
    return groups, False


def _structured_tsv_drop_ranges(
    text: str,
    *,
    line_start: int,
    line_end: int,
    occupied: Sequence[tuple[int, int]],
    sensitive_starts: Collection[int],
) -> tuple[tuple[int, int], ...]:
    """Locate the log-level and bounded message columns of a strict TSV row.

    The suffix after the message column must contain only supported diagnostic
    tokens. The function returns original-text offsets and does not classify or
    expose any raw values.
    """
    line = text[line_start:line_end]
    tabs = [match.start() for match in re.finditer("\\t", line)]
    if len(tabs) < 2:
        return ()

    first_tab = line_start + tabs[0]
    second_tab = line_start + tabs[1]
    prefix = text[line_start:first_tab]
    visible_prefix = _ANSI_SEQUENCE_RE.sub("", prefix).strip()
    if visible_prefix.startswith("[") and visible_prefix.endswith("]"):
        visible_prefix = visible_prefix[1:-1].strip()
    if visible_prefix.upper() not in _STANDARD_LOG_LEVELS:
        return ()

    message_start = first_tab + 1
    message_end = second_tab
    if not text[message_start:message_end].strip():
        return ()
    message_tokens = _TOKEN_RE.findall(
        _CONTROL_RE.sub(" ", text[message_start:message_end])
    )
    if any(_parse_diagnostic_token(token) is not None for token in message_tokens):
        return ()

    diagnostic_suffix = _CONTROL_RE.sub(" ", text[message_end + 1 : line_end])
    diagnostic_tokens = _TOKEN_RE.findall(diagnostic_suffix)
    if not diagnostic_tokens or any(
        _parse_diagnostic_token(token) is None for token in diagnostic_tokens
    ):
        return ()

    # A sensitive-key label is covered only when a detector reserved the value
    # immediately after it. An unbacked `path=unknown_prose` remains REVIEW even
    # if it appears in a candidate message slot.
    for free_start, free_end in _subtract_intervals(message_start, message_end, occupied):
        chunk = text[free_start:free_end]
        for match in _TOKEN_RE.finditer(chunk):
            token = match.group(0)
            token_start = free_start + match.start()
            token_end = free_start + match.end()
            separator_offsets = [token.index(separator) for separator in ("=", ":") if separator in token]
            if separator_offsets:
                separator_offset = min(separator_offsets)
                label = token[:separator_offset]
                value_start = token_start + separator_offset + 1
                normalized_label = label.strip().lower().replace("-", "_")
                if (
                    normalized_label in _KNOWN_SENSITIVE_KEY_LABELS
                    and not (
                        any(value_start <= start <= token_end for start in sensitive_starts)
                        or any(
                            start >= token_end and text[token_end:start].strip() == ""
                            for start in sensitive_starts
                        )
                    )
                ):
                    return ()

    return ((line_start, first_tab), (message_start, message_end))


def _classify_text_block(
    text: str,
    *,
    source_id: int,
    in_question: bool,
    allowed_basenames: Collection[str],
    manual_removals: Sequence[tuple[int, int]],
) -> tuple[list[TerminalSegment], list[Record], list[IssueRef], int, int]:
    """Classify every non-whitespace span in a text block into non-overlapping segments."""
    segments: list[TerminalSegment] = []
    records: list[Record] = []
    issues: list[IssueRef] = []
    control_count = 0
    diag_count = 0

    # Pre-detect sensitive spans across the full block so multiline PEM/connection strings stay intact.
    secret_hits = detect_high_risk_in_text(text, source=source_id, record=1)
    entity_hits = detect_entities_in_text(
        text, source=source_id, record=1, allowed_basenames=allowed_basenames
    )
    if has_unclosed_high_risk_block(secret_hits):
        issues.append(
            IssueRef(
                code="unclosed_high_risk_block",
                section="privacy",
                severity="review",
                source=source_id,
                category=FindingCategory.UNCLOSED_BLOCK,
            )
        )

    # Build non-overlapping reserved priority spans:
    # 1. Control sequences -> 2. Sensitive detections -> 3. Manual removals
    reserved: list[tuple[int, int, str, FindingCategory | None]] = []
    occupied: list[tuple[int, int]] = []

    for m in _CONTROL_RE.finditer(text):
        s, e = m.span()
        reserved.append((s, e, "control_sequence", None))
        occupied.append((s, e))
        control_count += 1

    # Merge sensitive spans (secrets first, then entities) without overlapping control chars.
    sens_candidates: list[tuple[int, int, FindingCategory]] = []
    for hit in secret_hits + entity_hits:
        if hit.location.span is not None:
            sens_candidates.append((hit.location.span.start, hit.location.span.end, hit.category))
    sens_candidates.sort(key=lambda item: (item[0], -(item[1] - item[0])))
    for s, e, cat in sens_candidates:
        for sub_s, sub_e in _subtract_intervals(s, e, occupied):
            if sub_e > sub_s:
                reserved.append((sub_s, sub_e, "sensitive", cat))
                occupied.append((sub_s, sub_e))

    dropped_lines: set[int] = set()
    if not in_question:
        source_offset = 0
        for line_no, raw_line in enumerate(physical_lines(text, keepends=True), 1):
            line_text = raw_line.rstrip("\r\n")
            line_start = source_offset
            line_end = source_offset + len(line_text)
            source_offset += len(raw_line)
            if not line_text.strip():
                continue
            sensitive_starts = {
                start
                for start, end, kind, _category in reserved
                if kind == "sensitive" and start < line_end and end > line_start
            }
            drop_ranges = _structured_tsv_drop_ranges(
                text,
                line_start=line_start,
                line_end=line_end,
                occupied=occupied,
                sensitive_starts=sensitive_starts,
            )
            if not drop_ranges:
                continue
            for range_start, range_end in drop_ranges:
                for start, end in _subtract_intervals(range_start, range_end, occupied):
                    while start < end and text[start].isspace():
                        start += 1
                    while end > start and text[end - 1].isspace():
                        end -= 1
                    if end <= start:
                        continue
                    reserved.append((start, end, "dropped_non_diagnostic", None))
                    occupied.append((start, end))
            dropped_lines.add(line_no)

    # Apply explicit manual REMOVE spans to remaining uncovered slices.
    for ms, me in sorted(manual_removals):
        clamped_s = max(0, ms)
        clamped_e = min(len(text), me)
        if clamped_e <= clamped_s:
            continue
        for sub_s, sub_e in _subtract_intervals(clamped_s, clamped_e, occupied):
            if sub_e > sub_s:
                reserved.append((sub_s, sub_e, "excluded_manual", FindingCategory.UNCOVERED_TEXT))
                occupied.append((sub_s, sub_e))

    # Walk physical lines preserving exact CRLF/LF offsets and classifying remaining tokens.
    offset = 0
    record_idx = 0
    for line_no, raw_line in enumerate(physical_lines(text, keepends=True), 1):
        line_str = raw_line.rstrip("\r\n")
        line_start = offset
        line_end = offset + len(line_str)
        offset += len(raw_line)

        if not line_str.strip():
            continue

        record_idx += 1
        line_record_idx = record_idx
        line_diagnostics: list[tuple[str, Any, int, int]] = []
        line_segments: list[TerminalSegment] = []

        # Collect pre-reserved segments intersecting this line (clipped strictly to this line).
        line_occupied: list[tuple[int, int]] = []
        for rs, re_pos, rkind, rcat in reserved:
            if _spans_overlap(rs, re_pos, line_start, line_end):
                cs = max(rs, line_start)
                ce = min(re_pos, line_end)
                if ce > cs:
                    line_occupied.append((cs, ce))
                    line_segments.append(
                        TerminalSegment(
                            kind=rkind,
                            location=Location(
                                source=source_id,
                                record=record_idx,
                                line=line_no,
                                span=TextSpan(start=cs, end=ce),
                            ),
                            in_question=in_question,
                            category=rcat,
                            drop_reason=(
                                "structured_tsv_non_diagnostic"
                                if rkind == "dropped_non_diagnostic"
                                else None
                            ),
                            raw_text=text[cs:ce],
                        )
                    )

        # Classify every remaining non-whitespace token on this line as diagnostic_kv,
        # secret-label prefix (e.g. api_key= / Authorization: right before a sensitive span), or uncovered.
        sens_starts = [
            seg.location.span.start
            for seg in line_segments
            if seg.kind == "sensitive" and seg.location.span is not None
        ]
        for free_s, free_e in _subtract_intervals(line_start, line_end, line_occupied):
            chunk = text[free_s:free_e]
            for tm in _TOKEN_RE.finditer(chunk):
                ts = free_s + tm.start()
                te = free_s + tm.end()
                tok = tm.group(0)
                parsed_kv = _parse_diagnostic_token(tok)
                if parsed_kv is not None:
                    dkey, dval = parsed_kv
                    line_diagnostics.append((dkey, dval, ts, te))
                    diag_count += 1
                    line_segments.append(
                        TerminalSegment(
                            kind="diagnostic_kv",
                            location=Location(
                                source=source_id,
                                record=record_idx,
                                line=line_no,
                                span=TextSpan(start=ts, end=te),
                            ),
                            in_question=in_question,
                            diagnostic_key=dkey,
                            raw_text=tok,
                        )
                    )
                elif (
                    len(tok) > 1
                    and tok[-1] in ":="
                    and tok[:-1].strip().lower().replace("-", "_") in _KNOWN_SENSITIVE_KEY_LABELS
                    and any(s >= te and text[te:s].strip() == "" for s in sens_starts)
                ):
                    line_segments.append(
                        TerminalSegment(
                            kind="sensitive",
                            location=Location(
                                source=source_id,
                                record=record_idx,
                                line=line_no,
                                span=TextSpan(start=ts, end=te),
                            ),
                            in_question=in_question,
                            category=FindingCategory.CREDENTIAL,
                            raw_text=tok,
                        )
                    )
                else:
                    line_segments.append(
                        TerminalSegment(
                            kind="uncovered",
                            location=Location(
                                source=source_id,
                                record=record_idx,
                                line=line_no,
                                span=TextSpan(start=ts, end=te),
                            ),
                            in_question=in_question,
                            category=FindingCategory.UNCOVERED_TEXT,
                            raw_text=tok,
                        )
                    )
                    issues.append(
                        IssueRef(
                            code="question_uncovered_segment" if in_question else "uncovered_segment",
                            section="coverage",
                            severity="review",
                            source=source_id,
                            record=record_idx,
                            line=line_no,
                            span=TextSpan(start=ts, end=te),
                            category=FindingCategory.UNCOVERED_TEXT,
                        )
                    )

        diagnostic_groups, ambiguous_diagnostics = _group_ordered_diagnostics(line_diagnostics)
        if ambiguous_diagnostics:
            issues.append(
                IssueRef(
                    code="ambiguous_same_line_diagnostics",
                    section="coverage",
                    severity="review",
                    source=source_id,
                    record=line_record_idx,
                    line=line_no,
                )
            )
            # The public envelope cannot represent duplicate keys inside one
            # record. Keep every recognized diagnostic token in its own
            # minimal record so an unapprovable REVIEW candidate never drops
            # evidence or invents a mixed status/error association.
            diagnostic_groups = [[item] for item in line_diagnostics]
            group_by_start = {
                item[2]: group_index
                for group_index, group in enumerate(diagnostic_groups)
                for item in group
            }
            for segment_index, segment in enumerate(line_segments):
                span = segment.location.span
                if segment.kind != "diagnostic_kv" or span is None:
                    continue
                group_index = group_by_start.get(span.start)
                if group_index is None:
                    continue
                line_segments[segment_index] = replace(
                    segment,
                    location=replace(
                        segment.location,
                        record=line_record_idx + group_index,
                    ),
                )
            record_idx += len(diagnostic_groups) - 1
        elif len(diagnostic_groups) > 1:
            group_by_start = {
                token[2]: group_index
                for group_index, group in enumerate(diagnostic_groups)
                for token in group
            }
            for segment_index, segment in enumerate(line_segments):
                span = segment.location.span
                if segment.kind != "diagnostic_kv" or span is None:
                    continue
                group_index = group_by_start.get(span.start)
                if group_index is None:
                    continue
                line_segments[segment_index] = replace(
                    segment,
                    location=replace(
                        segment.location,
                        record=line_record_idx + group_index,
                    ),
                )
            record_idx += len(diagnostic_groups) - 1

        line_segments.sort(
            key=lambda seg: (
                seg.location.span.start if seg.location.span else 0,
                seg.location.span.end if seg.location.span else 0,
            )
        )
        segments.extend(line_segments)
        if line_no in dropped_lines:
            issues.append(
                IssueRef(
                    code="structured_terminal_non_diagnostic_dropped",
                    section="coverage",
                    severity="info",
                    source=source_id,
                    record=line_record_idx,
                    line=line_no,
                )
            )

        if not in_question:
            if line_diagnostics:
                for group_index, group in enumerate(diagnostic_groups):
                    fields = {key: value for key, value, _start, _end in group}
                    records.append(
                        Record(
                            location=Location(
                                source=source_id,
                                record=line_record_idx + group_index,
                                line=line_no,
                                span=TextSpan(start=line_start, end=line_end),
                            ),
                            kind=RecordKind.TERMINAL_LINE,
                            raw_text=line_str,
                            raw_fields={"line_no": line_no, "tokens": fields},
                            public_fields=fields,
                        )
                    )
            else:
                records.append(
                    Record(
                        location=Location(
                            source=source_id,
                            record=line_record_idx,
                            line=line_no,
                            span=TextSpan(start=line_start, end=line_end),
                        ),
                        kind=RecordKind.UNCOVERED_SEGMENT,
                        raw_text=line_str,
                        raw_fields={"line_no": line_no},
                        public_fields={"status": "[REMOVED]", "reason": "non_diagnostic_line"},
                    )
                )

    return segments, records, issues, control_count, diag_count


def parse_terminal_source(
    source: Source,
    *,
    question: str = "",
    allowed_basenames: Collection[str] = (),
    manual_annotations: Sequence[ManualAnnotation] = (),
    question_removals: Sequence[tuple[int, int]] = (),
) -> ParsedTerminalResult:
    """Parse a terminal text Source (and optional user question) without downgrading structured kinds."""
    if source.declared_kind in (InputKind.REQUEST_JSONL, InputKind.PYTHON_TRACEBACK):
        issue = IssueRef(
            code="structured_format_downgrade_forbidden",
            section="coverage",
            severity="error",
            source=source.source_id,
        )
        return ParsedTerminalResult(
            status=SectionStatus.ERROR,
            source_id=source.source_id,
            records=(),
            segments=(),
            question_segments=(),
            uncovered_segments=(),
            control_sequence_count=0,
            diagnostic_field_count=0,
            issues=(issue,),
            reason_codes=("structured_format_downgrade_forbidden",),
        )

    if not source.raw_text or not source.raw_text.strip():
        issue = IssueRef(
            code="empty_input",
            section="coverage",
            severity="review",
            source=source.source_id,
        )
        return ParsedTerminalResult(
            status=SectionStatus.REVIEW,
            source_id=source.source_id,
            records=(),
            segments=(),
            question_segments=(),
            uncovered_segments=(),
            control_sequence_count=0,
            diagnostic_field_count=0,
            issues=(issue,),
            reason_codes=("empty_input",),
        )

    manual_removals = [
        (ann.location.span.start, ann.location.span.end)
        for ann in manual_annotations
        if ann.location.source == source.source_id
        and ann.action is PolicyAction.REMOVE
        and ann.location.span is not None
    ]

    body_segs, records, issues, ctrl_body, diag_body = _classify_text_block(
        source.raw_text,
        source_id=source.source_id,
        in_question=False,
        allowed_basenames=allowed_basenames,
        manual_removals=manual_removals,
    )

    q_segs: list[TerminalSegment] = []
    ctrl_q = 0
    diag_q = 0
    if question and question.strip():
        q_segs, _q_recs, q_issues, ctrl_q, diag_q = _classify_text_block(
            question,
            source_id=source.source_id,
            in_question=True,
            allowed_basenames=allowed_basenames,
            manual_removals=question_removals,
        )
        issues.extend(q_issues)

    all_uncovered = tuple(
        seg for seg in (body_segs + q_segs) if seg.kind == "uncovered"
    )
    total_diag = diag_body + diag_q
    if total_diag == 0 and not all_uncovered and not issues:
        issues.append(
            IssueRef(
                code="no_supported_diagnostics",
                section="coverage",
                severity="review",
                source=source.source_id,
            )
        )

    status = (
        SectionStatus.REVIEW
        if any(issue.severity in {"review", "fail", "error"} for issue in issues)
        else SectionStatus.PASS
    )
    reason_codes = tuple(dict.fromkeys(i.code for i in issues)) if issues else ("terminal_parsed",)

    return ParsedTerminalResult(
        status=status,
        source_id=source.source_id,
        records=tuple(records),
        segments=tuple(body_segs),
        question_segments=tuple(q_segs),
        uncovered_segments=all_uncovered,
        control_sequence_count=ctrl_body + ctrl_q,
        diagnostic_field_count=total_diag,
        issues=tuple(issues),
        reason_codes=reason_codes,
    )
