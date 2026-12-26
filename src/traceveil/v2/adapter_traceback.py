"""Parse Python traceback text without executing code or reading referenced files."""

from __future__ import annotations

from collections.abc import Collection, Iterator
from dataclasses import dataclass, field, replace
import re
from typing import Any

from .contracts import (
    physical_lines,
    IssueRef,
    Location,
    Record,
    RecordKind,
    SectionStatus,
    Source,
    TextSpan,
)
from .detect_entities import canonical_file_path

_TRACEBACK_HEADER = "Traceback (most recent call last):"
_CONNECTORS = {
    "The above exception was the direct cause of the following exception:": "cause",
    "During handling of the above exception, another exception occurred:": "context",
}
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


@dataclass(frozen=True, slots=True)
class _SourceLine:
    number: int
    start: int
    text: str = field(repr=False)

    @property
    def span(self) -> TextSpan:
        return TextSpan(self.start, self.start + len(self.text))


def _source_lines(text: str) -> Iterator[_SourceLine]:
    offset = 0
    for number, raw in enumerate(physical_lines(text, keepends=True), 1):
        yield _SourceLine(number, offset, raw.rstrip("\r\n"))
        offset += len(raw)


def _take_snippet(
    following: _SourceLine | None, remaining: Iterator[_SourceLine],
) -> tuple[_SourceLine | None, _SourceLine | None]:
    """Consume an indented snippet and its optional caret underline after a frame."""
    if following is None or not following.text.startswith("    ") or _CARET_LINE_RE.match(following.text):
        return None, following
    after = next(remaining, None)
    if after is not None and _CARET_LINE_RE.match(after.text):
        after = next(remaining, None)
    return following, after


def _empty_result(
    source_id: int,
    code: str,
    *,
    line: int | None = None,
    status: SectionStatus = SectionStatus.ERROR,
) -> ParsedTracebackResult:
    issue = IssueRef(code, "coverage", status.value, source_id, line=line)
    return ParsedTracebackResult(
        status=status,
        source_id=source_id,
        frames=(),
        exceptions=(),
        terminal_exception=None,
        records=(),
        pending_segments=(),
        issues=(issue,),
        reason_codes=(issue.code,),
    )


class _TracebackRecords:
    """Accumulate one source's ordered records, private segments and file identities."""

    def __init__(self, source_id: int, allowed_basenames: Collection[str]) -> None:
        self.source_id = source_id
        self.allowed_basenames = set(allowed_basenames)
        self.file_ids: dict[str, str] = {}
        self.frames: list[TracebackFrame] = []
        self.exceptions: list[TracebackException] = []
        self.records: list[Record] = []
        self.pending: list[PendingTracebackSegment] = []
        self.issues: list[IssueRef] = []
        self.chain_index = -1

    @property
    def last_frame(self) -> TracebackFrame | None:
        if self.frames and self.frames[-1].chain_index == self.chain_index:
            return self.frames[-1]
        return None

    def review(self, code: str, line: int | None = None) -> None:
        self.issues.append(IssueRef(code, "coverage", "review", self.source_id, line=line))

    def orphan(self, line: _SourceLine, code: str = "unrecognized_traceback_line") -> None:
        self.review(code, line.number)
        location = Location(self.source_id, len(self.records) + 1, line.number, line.span)
        self.pending.append(PendingTracebackSegment("orphan_text", location, line.text))

    def frame(
        self,
        line: _SourceLine,
        match: re.Match[str],
        number: int | None,
        snippet: _SourceLine | None,
    ) -> None:
        raw_path = match["path"]
        path_key = canonical_file_path(raw_path)
        if path_key not in self.file_ids:
            self.file_ids[path_key] = f"FILE_{len(self.file_ids) + 1:02d}"
        previous = self.last_frame
        frame = TracebackFrame(
            chain_index=self.chain_index,
            frame_index=previous.frame_index + 1 if previous else 1,
            source=self.source_id,
            record=len(self.records) + 1,
            line_number_in_source=line.number,
            file_id=self.file_ids[path_key],
            basename=path_key.rsplit("/", 1)[-1],
            line=number,
            function=(match["func"] or "<unknown>").strip(),
            raw_path=raw_path,
            code_line=snippet.text.strip() if snippet else None,
            path_span=TextSpan(line.start + match.start("path"), line.start + match.end("path")),
            code_span=snippet.span if snippet else None,
        )
        self._append_frame(line, frame, repeated=False)
        if frame.code_line is not None:
            location = Location(self.source_id, frame.record, line.number + 1, frame.code_span)
            self.pending.append(PendingTracebackSegment("source_code_line", location, frame.code_line))

    def repeat(self, line: _SourceLine, previous: TracebackFrame, count: int) -> None:
        if count > MAX_EXPANDED_REPEAT_FRAMES:
            self.review("repeat_count_exceeds_expansion_limit", line.number)
        for offset in range(1, min(count, MAX_EXPANDED_REPEAT_FRAMES) + 1):
            duplicate = replace(
                previous,
                frame_index=previous.frame_index + offset,
                record=len(self.records) + 1,
                line_number_in_source=line.number,
            )
            self._append_frame(line, duplicate, repeated=True)

    def _append_frame(self, line: _SourceLine, frame: TracebackFrame, *, repeated: bool) -> None:
        self.frames.append(frame)
        raw = {
            "raw_path": frame.raw_path,
            "basename": frame.basename,
            "line": frame.line,
            "function": frame.function,
        }
        public = {
            "chain_index": frame.chain_index,
            "frame_index": frame.frame_index,
            "file": frame.basename if frame.basename in self.allowed_basenames else frame.file_id,
            "file_id": frame.file_id,
            "line": frame.line,
            "function": frame.function,
        }
        # A repeat references its original snippet but has no code line of its own.
        if repeated:
            raw["repeated"] = True
        else:
            raw["code_line"] = frame.code_line
            if frame.code_line is not None:
                public["code"] = "[REMOVED]"
        location = Location(self.source_id, frame.record, line.number, line.span)
        self.records.append(Record(location, RecordKind.TRACEBACK_FRAME, line.text, raw, public))

    def exception(self, line: _SourceLine, match: re.Match[str], relation: str) -> None:
        if self.last_frame is None:
            self.review("empty_traceback_frames", line.number)
        raw_message = match["msg"]
        message = raw_message.strip() if raw_message is not None else None
        index = len(self.records) + 1
        public = {
            "chain_index": self.chain_index,
            "relation": relation,
            "exception_type": match["exc"],
        }
        span = None
        if message:
            leading = len(raw_message) - len(raw_message.lstrip())
            span = TextSpan(line.start + match.start("msg") + leading, line.start + len(line.text))
            location = Location(self.source_id, index, line.number, span)
            self.pending.append(PendingTracebackSegment("exception_message", location, message))
            public["message"] = "[REMOVED]"
        self.exceptions.append(
            TracebackException(
                chain_index=self.chain_index,
                relation=relation,
                source=self.source_id,
                record=index,
                line_number_in_source=line.number,
                exception_type=match["exc"],
                raw_message=message or None,
                message_span=span,
            )
        )
        raw = {"exception_type": match["exc"], "message": message, "relation": relation}
        location = Location(self.source_id, index, line.number, line.span)
        self.records.append(Record(location, RecordKind.TRACEBACK_EXCEPTION, line.text, raw, public))

    def result(self) -> ParsedTracebackResult:
        return ParsedTracebackResult(
            status=SectionStatus.REVIEW if self.issues else SectionStatus.PASS,
            source_id=self.source_id,
            frames=tuple(self.frames),
            exceptions=tuple(self.exceptions),
            terminal_exception=self.exceptions[-1] if self.exceptions else None,
            records=tuple(self.records),
            pending_segments=tuple(self.pending),
            issues=tuple(self.issues),
            reason_codes=tuple(dict.fromkeys(i.code for i in self.issues)) or ("traceback_parsed",),
        )


def parse_python_traceback(
    source: Source,
    *,
    allowed_basenames: Collection[str] = (),
) -> ParsedTracebackResult:
    """Parse frames, repeat directives and exception chains from one in-memory source."""
    source_id = source.source_id
    if not source.raw_text.strip():
        return _empty_result(source_id, "empty_input", status=SectionStatus.REVIEW)

    output = _TracebackRecords(source_id, allowed_basenames)
    in_traceback = False
    connector: _SourceLine | None = None
    lines = _source_lines(source.raw_text)
    following = next(lines, None)
    while following is not None:
        line, following = following, next(lines, None)
        if not line.text.strip():
            continue
        if line.text == _TRACEBACK_HEADER:
            if in_traceback:
                output.review("missing_terminal_exception", line.number)
            in_traceback = True
            output.chain_index += 1
            continue
        if line.text in _CONNECTORS:
            if in_traceback or not output.exceptions:
                output.review("dangling_exception_connector", line.number)
            if connector is not None:
                output.review("dangling_exception_connector", connector.number)
            connector = line
            continue

        frame = _FRAME_RE.match(line.text)
        if not in_traceback:
            if connector is not None:
                output.review("dangling_exception_connector", connector.number)
                connector = None
            code = "ambiguous_frame_ownership" if frame else "unrecognized_traceback_line"
            output.orphan(line, code)
            continue

        if frame:
            try:
                number = int(frame["line"]) if frame["line"] is not None else None
            except ValueError:
                return _empty_result(source_id, "invalid_traceback_number", line=line.number)
            if number == 0:
                return _empty_result(source_id, "invalid_field_value", line=line.number)
            snippet, following = _take_snippet(following, lines)
            output.frame(line, frame, number, snippet)
            continue

        repeat = _REPEAT_RE.match(line.text)
        if repeat and (previous := output.last_frame) is not None:
            try:
                count = int(repeat["count"])
            except ValueError:
                return _empty_result(source_id, "invalid_traceback_number", line=line.number)
            output.repeat(line, previous, count)
            continue

        exception = _EXCEPTION_RE.match(line.text)
        if exception:
            relation = _CONNECTORS[connector.text] if connector is not None else "primary"
            output.exception(line, exception, relation)
            in_traceback = False
            connector = None
        else:
            output.orphan(line)

    if output.chain_index < 0:
        output.review("no_traceback_found")
    elif in_traceback:
        output.review("missing_terminal_exception")
    if connector is not None:
        output.review("dangling_exception_connector", connector.number)
    return output.result()
