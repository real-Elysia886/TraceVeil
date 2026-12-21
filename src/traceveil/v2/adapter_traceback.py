"""Line-by-line Python traceback adapter with zero execution and zero disk access (V2-02-03).

Design invariants:
- Pure in-memory line scanner; never executes code and never accesses referenced
  files on disk.
- Recognizes Windows, POSIX, Unicode/Chinese, and space-containing file paths,
  ordered frames, duplicate/recursive frames (including Python's
  ``[Previous line repeated N more times]``), and chained exceptions
  (``__cause__`` / ``__context__``).
- Separately records indented source-code snippet lines and exception free-text
  messages as ``PendingTracebackSegment``s so raw snippets are never silently
  released unreviewed.
- Missing terminal exceptions or orphaned/ambiguous frames escalate cleanly to
  ``SectionStatus.REVIEW``; single tracebacks declare
  ``requires_request_correlation = False``.
"""

from __future__ import annotations

from dataclasses import dataclass, field
import re
from typing import Any, Collection

from .contracts import (
    IssueRef,
    Location,
    Record,
    RecordKind,
    SectionStatus,
    Source,
    TextSpan,
)

_TRACEBACK_HEADER = "Traceback (most recent call last):"
_CAUSE_CONNECTOR = "The above exception was the direct cause of the following exception:"
_CONTEXT_CONNECTOR = "During handling of the above exception, another exception occurred:"

_FRAME_RE = re.compile(
    r'^  File "(?P<path>[^"]+)"'
    r'(?:, line (?P<line>\d+))?'
    r'(?:, in (?P<func>.+))?$'
)
_REPEAT_RE = re.compile(r"^  \[Previous line repeated (?P<count>\d+) more times\]$")
_CARET_LINE_RE = re.compile(r"^\s+[~^]+\s*$")
_EXCEPTION_RE = re.compile(
    r"^(?P<exc>[A-Za-z_][A-Za-z0-9_]*(?:\.[A-Za-z_][A-Za-z0-9_]*)*)"
    r"(?::(?P<msg>.*))?$"
)
MAX_EXPANDED_REPEAT_FRAMES = 500


@dataclass(frozen=True, slots=True)
class TracebackFrame:
    """One ordered frame within a Python traceback chain."""

    chain_index: int
    frame_index: int
    source: int
    record: int
    line_number_in_source: int
    file_id: str
    basename: str
    line: int | None
    function: str
    raw_path: str = field(repr=False)
    code_line: str | None = field(default=None, repr=False)
    path_span: TextSpan | None = None
    code_span: TextSpan | None = None

    def to_public_dict(self) -> dict[str, Any]:
        return {
            "chain_index": self.chain_index,
            "frame_index": self.frame_index,
            "source": self.source,
            "record": self.record,
            "file_id": self.file_id,
            "line": self.line,
            "function": self.function,
        }


@dataclass(frozen=True, slots=True)
class TracebackException:
    """Terminal exception header of one chain segment."""

    chain_index: int
    relation: str  # "primary" | "cause" | "context"
    source: int
    record: int
    line_number_in_source: int
    exception_type: str
    raw_message: str | None = field(default=None, repr=False)
    message_span: TextSpan | None = None

    def to_public_dict(self) -> dict[str, Any]:
        return {
            "chain_index": self.chain_index,
            "relation": self.relation,
            "source": self.source,
            "record": self.record,
            "exception_type": self.exception_type,
            "has_message": bool(self.raw_message),
        }


@dataclass(frozen=True, slots=True)
class PendingTracebackSegment:
    """Source-code snippet line or free exception message flagged for policy handling."""

    kind: str  # "source_code_line" | "exception_message" | "orphan_text"
    location: Location
    raw_text: str = field(repr=False)

    def to_public_dict(self) -> dict[str, Any]:
        return {
            "kind": self.kind,
            "location": self.location.to_public_dict(),
        }


@dataclass(frozen=True, slots=True)
class ParsedTracebackResult:
    """Immutable result of parsing a Python traceback Source."""

    status: SectionStatus
    source_id: int
    frames: tuple[TracebackFrame, ...]
    exceptions: tuple[TracebackException, ...]
    terminal_exception: TracebackException | None
    records: tuple[Record, ...]
    pending_segments: tuple[PendingTracebackSegment, ...]
    issues: tuple[IssueRef, ...]
    reason_codes: tuple[str, ...]
    requires_request_correlation: bool = False

    def to_public_dict(self) -> dict[str, Any]:
        return {
            "status": str(self.status),
            "source_id": self.source_id,
            "frame_count": len(self.frames),
            "exception_count": len(self.exceptions),
            "terminal_exception": (
                None if self.terminal_exception is None else self.terminal_exception.to_public_dict()
            ),
            "pending_segment_count": len(self.pending_segments),
            "requires_request_correlation": self.requires_request_correlation,
            "reason_codes": list(self.reason_codes),
            "issues": [issue.to_public_dict() for issue in self.issues],
        }


def _extract_basename(raw_path: str) -> str:
    normalized = raw_path.replace("\\", "/")
    if "/" in normalized:
        return normalized.rsplit("/", 1)[-1]
    return raw_path


def _canonical_path_key(raw_path: str) -> str:
    return raw_path.replace("\\\\", "/").replace("\\", "/")


def _iter_lines_with_offsets(text: str) -> list[tuple[int, int, int, str]]:
    """Return list of (1-based line_no, start_offset, content_end_offset, line_without_eol)."""
    out: list[tuple[int, int, int, str]] = []
    offset = 0
    for line_no, raw_line in enumerate(text.splitlines(keepends=True), 1):
        stripped = raw_line.rstrip("\r\n")
        out.append((line_no, offset, offset + len(stripped), stripped))
        offset += len(raw_line)
    return out


def parse_python_traceback(
    source: Source,
    *,
    allowed_basenames: Collection[str] = (),
) -> ParsedTracebackResult:
    """Parse Python traceback chains from an in-memory Source without disk I/O or execution."""
    text = source.raw_text
    source_id = source.source_id
    allowed_set = set(allowed_basenames)

    if not text or not text.strip():
        issue = IssueRef(code="empty_input", section="coverage", severity="review", source=source_id)
        return ParsedTracebackResult(
            status=SectionStatus.REVIEW,
            source_id=source_id,
            frames=(),
            exceptions=(),
            terminal_exception=None,
            records=(),
            pending_segments=(),
            issues=(issue,),
            reason_codes=("empty_input",),
            requires_request_correlation=False,
        )

    lines = _iter_lines_with_offsets(text)
    file_ids: dict[str, str] = {}

    def _file_id_for(raw_path: str) -> str:
        key = _canonical_path_key(raw_path)
        existing = file_ids.get(key)
        if existing is not None:
            return existing
        fid = f"FILE_{len(file_ids) + 1:02d}"
        file_ids[key] = fid
        return fid

    frames: list[TracebackFrame] = []
    exceptions: list[TracebackException] = []
    records: list[Record] = []
    pending: list[PendingTracebackSegment] = []
    issues: list[IssueRef] = []

    in_traceback = False
    chain_index = -1
    frame_index_in_chain = 0
    pending_relation = "primary"
    pending_connector_line: int | None = None
    record_counter = 0
    last_frame: TracebackFrame | None = None
    saw_any_traceback = False

    idx = 0
    total_lines = len(lines)

    while idx < total_lines:
        line_no, line_start, line_end, line = lines[idx]

        if not line.strip():
            idx += 1
            continue

        if (
            pending_connector_line is not None
            and not in_traceback
            and line != _TRACEBACK_HEADER
            and line not in (_CAUSE_CONNECTOR, _CONTEXT_CONNECTOR)
        ):
            issues.append(
                IssueRef(
                    code="dangling_exception_connector",
                    section="coverage",
                    severity="review",
                    source=source_id,
                    line=pending_connector_line,
                )
            )
            pending_connector_line = None
            pending_relation = "primary"

        if line == _TRACEBACK_HEADER:
            if in_traceback:
                # Previous traceback never terminated with an exception.
                issues.append(
                    IssueRef(
                        code="missing_terminal_exception",
                        section="coverage",
                        severity="review",
                        source=source_id,
                        line=line_no,
                    )
                )
            saw_any_traceback = True
            in_traceback = True
            chain_index += 1
            frame_index_in_chain = 0
            last_frame = None
            idx += 1
            continue

        if line == _CAUSE_CONNECTOR:
            if in_traceback or not exceptions:
                issues.append(
                    IssueRef(
                        code="dangling_exception_connector",
                        section="coverage",
                        severity="review",
                        source=source_id,
                        line=line_no,
                    )
                )
            if pending_connector_line is not None:
                issues.append(
                    IssueRef(
                        code="dangling_exception_connector",
                        section="coverage",
                        severity="review",
                        source=source_id,
                        line=pending_connector_line,
                    )
                )
            pending_connector_line = line_no
            pending_relation = "cause"
            idx += 1
            continue

        if line == _CONTEXT_CONNECTOR:
            if in_traceback or not exceptions:
                issues.append(
                    IssueRef(
                        code="dangling_exception_connector",
                        section="coverage",
                        severity="review",
                        source=source_id,
                        line=line_no,
                    )
                )
            if pending_connector_line is not None:
                issues.append(
                    IssueRef(
                        code="dangling_exception_connector",
                        section="coverage",
                        severity="review",
                        source=source_id,
                        line=pending_connector_line,
                    )
                )
            pending_connector_line = line_no
            pending_relation = "context"
            idx += 1
            continue

        frame_match = _FRAME_RE.match(line)
        if frame_match:
            if not in_traceback:
                # Orphan frame outside any Traceback header -> ambiguous ownership (review).
                issues.append(
                    IssueRef(
                        code="ambiguous_frame_ownership",
                        section="coverage",
                        severity="review",
                        source=source_id,
                        line=line_no,
                    )
                )
                pending.append(
                    PendingTracebackSegment(
                        kind="orphan_text",
                        location=Location(
                            source=source_id,
                            record=max(1, record_counter + 1),
                            line=line_no,
                            span=TextSpan(start=line_start, end=line_end),
                        ),
                        raw_text=line,
                    )
                )
                idx += 1
                continue

            raw_path = frame_match.group("path")
            raw_line_num = frame_match.group("line")
            line_val = int(raw_line_num) if raw_line_num is not None else None
            func_val = (frame_match.group("func") or "<unknown>").strip()
            path_start = line_start + frame_match.start("path")
            path_end = line_start + frame_match.end("path")
            basename = _extract_basename(raw_path)
            fid = _file_id_for(raw_path)

            # Peek next line for indented source snippet (and optional Python 3.11+ caret line).
            code_line: str | None = None
            code_span: TextSpan | None = None
            if idx + 1 < total_lines:
                next_lno, next_start, next_end, next_str = lines[idx + 1]
                if (
                    next_str.startswith("    ")
                    and not _FRAME_RE.match(next_str)
                    and not _REPEAT_RE.match(next_str)
                    and not _CARET_LINE_RE.match(next_str)
                ):
                    code_line = next_str.strip()
                    if next_end > next_start:
                        code_span = TextSpan(start=next_start, end=next_end)
                    idx += 1
                    # Skip optional Python 3.11+ caret underline immediately after code line.
                    if idx + 1 < total_lines and _CARET_LINE_RE.match(lines[idx + 1][3]):
                        idx += 1

            record_counter += 1
            frame_index_in_chain += 1
            frame = TracebackFrame(
                chain_index=chain_index,
                frame_index=frame_index_in_chain,
                source=source_id,
                record=record_counter,
                line_number_in_source=line_no,
                file_id=fid,
                basename=basename,
                line=line_val,
                function=func_val,
                raw_path=raw_path,
                code_line=code_line,
                path_span=TextSpan(start=path_start, end=path_end),
                code_span=code_span,
            )
            frames.append(frame)
            last_frame = frame

            if code_line is not None and code_span is not None:
                pending.append(
                    PendingTracebackSegment(
                        kind="source_code_line",
                        location=Location(
                            source=source_id,
                            record=record_counter,
                            line=line_no + 1,
                            span=code_span,
                        ),
                        raw_text=code_line,
                    )
                )

            pub_fields: dict[str, Any] = {
                "chain_index": chain_index,
                "frame_index": frame_index_in_chain,
                "file": basename if basename in allowed_set else fid,
                "file_id": fid,
                "line": line_val,
                "function": func_val,
            }
            if code_line is not None:
                pub_fields["code"] = "[REMOVED]"
            records.append(
                Record(
                    location=Location(
                        source=source_id,
                        record=record_counter,
                        line=line_no,
                        span=TextSpan(start=line_start, end=line_end),
                    ),
                    kind=RecordKind.TRACEBACK_FRAME,
                    raw_text=line,
                    raw_fields={
                        "raw_path": raw_path,
                        "basename": basename,
                        "line": line_val,
                        "function": func_val,
                        "code_line": code_line,
                    },
                    public_fields=pub_fields,
                )
            )
            idx += 1
            continue

        repeat_match = _REPEAT_RE.match(line)
        if repeat_match and in_traceback and last_frame is not None:
            repeat_count = int(repeat_match.group("count"))
            capped = min(repeat_count, MAX_EXPANDED_REPEAT_FRAMES)
            if repeat_count > MAX_EXPANDED_REPEAT_FRAMES:
                issues.append(
                    IssueRef(
                        code="repeat_count_exceeds_expansion_limit",
                        section="coverage",
                        severity="review",
                        source=source_id,
                        line=line_no,
                    )
                )
            for _ in range(capped):
                record_counter += 1
                frame_index_in_chain += 1
                dup = TracebackFrame(
                    chain_index=chain_index,
                    frame_index=frame_index_in_chain,
                    source=source_id,
                    record=record_counter,
                    line_number_in_source=line_no,
                    file_id=last_frame.file_id,
                    basename=last_frame.basename,
                    line=last_frame.line,
                    function=last_frame.function,
                    raw_path=last_frame.raw_path,
                    code_line=last_frame.code_line,
                    path_span=last_frame.path_span,
                    code_span=last_frame.code_span,
                )
                frames.append(dup)
                pub_fields = {
                    "chain_index": chain_index,
                    "frame_index": frame_index_in_chain,
                    "file": dup.basename if dup.basename in allowed_set else dup.file_id,
                    "file_id": dup.file_id,
                    "line": dup.line,
                    "function": dup.function,
                }
                records.append(
                    Record(
                        location=Location(
                            source=source_id,
                            record=record_counter,
                            line=line_no,
                            span=TextSpan(start=line_start, end=line_end),
                        ),
                        kind=RecordKind.TRACEBACK_FRAME,
                        raw_text=line,
                        raw_fields={
                            "raw_path": dup.raw_path,
                            "basename": dup.basename,
                            "line": dup.line,
                            "function": dup.function,
                            "repeated": True,
                        },
                        public_fields=pub_fields,
                    )
                )
            idx += 1
            continue

        if in_traceback:
            exc_match = _EXCEPTION_RE.match(line)
            if exc_match:
                if frame_index_in_chain == 0:
                    issues.append(
                        IssueRef(
                            code="empty_traceback_frames",
                            section="coverage",
                            severity="review",
                            source=source_id,
                            line=line_no,
                        )
                    )
                exc_type = exc_match.group("exc")
                raw_msg = exc_match.group("msg")
                cleaned_msg = raw_msg.strip() if raw_msg is not None else None
                msg_span: TextSpan | None = None
                if raw_msg is not None and cleaned_msg:
                    msg_rel_start = exc_match.start("msg")
                    # Advance past leading whitespace after ':'
                    lead_ws = len(raw_msg) - len(raw_msg.lstrip())
                    m_start = line_start + msg_rel_start + lead_ws
                    m_end = line_end
                    if m_end > m_start:
                        msg_span = TextSpan(start=m_start, end=m_end)

                record_counter += 1
                exc_obj = TracebackException(
                    chain_index=chain_index,
                    relation=pending_relation,
                    source=source_id,
                    record=record_counter,
                    line_number_in_source=line_no,
                    exception_type=exc_type,
                    raw_message=cleaned_msg if cleaned_msg else None,
                    message_span=msg_span,
                )
                exceptions.append(exc_obj)

                if cleaned_msg and msg_span is not None:
                    pending.append(
                        PendingTracebackSegment(
                            kind="exception_message",
                            location=Location(
                                source=source_id,
                                record=record_counter,
                                line=line_no,
                                span=msg_span,
                            ),
                            raw_text=cleaned_msg,
                        )
                    )

                pub_exc_fields: dict[str, Any] = {
                    "chain_index": chain_index,
                    "relation": pending_relation,
                    "exception_type": exc_type,
                }
                if cleaned_msg:
                    pub_exc_fields["message"] = "[REMOVED]"
                records.append(
                    Record(
                        location=Location(
                            source=source_id,
                            record=record_counter,
                            line=line_no,
                            span=TextSpan(start=line_start, end=line_end),
                        ),
                        kind=RecordKind.TRACEBACK_EXCEPTION,
                        raw_text=line,
                        raw_fields={
                            "exception_type": exc_type,
                            "message": cleaned_msg,
                            "relation": pending_relation,
                        },
                        public_fields=pub_exc_fields,
                    )
                )
                in_traceback = False
                pending_connector_line = None
                pending_relation = "primary"
                last_frame = None
                idx += 1
                continue

        # Any unexpected non-blank text outside recognized traceback structure -> orphan pending segment.
        issues.append(
            IssueRef(
                code="unrecognized_traceback_line",
                section="coverage",
                severity="review",
                source=source_id,
                line=line_no,
            )
        )
        pending.append(
            PendingTracebackSegment(
                kind="orphan_text",
                location=Location(
                    source=source_id,
                    record=max(1, record_counter + 1),
                    line=line_no,
                    span=TextSpan(start=line_start, end=line_end),
                ),
                raw_text=line,
            )
        )
        idx += 1

    if not saw_any_traceback:
        issues.append(
            IssueRef(code="no_traceback_found", section="coverage", severity="review", source=source_id)
        )
    elif in_traceback:
        issues.append(
            IssueRef(
                code="missing_terminal_exception",
                section="coverage",
                severity="review",
                source=source_id,
            )
        )

    if pending_connector_line is not None:
        issues.append(
            IssueRef(
                code="dangling_exception_connector",
                section="coverage",
                severity="review",
                source=source_id,
                line=pending_connector_line,
            )
        )

    terminal = exceptions[-1] if exceptions else None
    status = SectionStatus.REVIEW if issues else SectionStatus.PASS
    reason_codes = tuple(dict.fromkeys(i.code for i in issues)) if issues else ("traceback_parsed",)

    return ParsedTracebackResult(
        status=status,
        source_id=source_id,
        frames=tuple(frames),
        exceptions=tuple(exceptions),
        terminal_exception=terminal,
        records=tuple(records),
        pending_segments=tuple(pending),
        issues=tuple(issues),
        reason_codes=reason_codes,
        requires_request_correlation=False,
    )
