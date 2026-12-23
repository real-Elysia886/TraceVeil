"""Bounded, explicit file/stdin/paste ingestion without content-bearing errors."""

from dataclasses import dataclass, field
import io
from itertools import islice
from pathlib import Path
import sys

from .contracts import (
    ContractError, InputKind, MAX_LINE_BYTES, MAX_SOURCES, MAX_TOTAL_INPUT_BYTES,
    Source, SourceOrigin,
)


CHUNK_BYTES = 65536


@dataclass(frozen=True, slots=True)
class InputRequest:
    origin: SourceOrigin
    value: object = field(default=None, repr=False)
    declared_kind: InputKind = InputKind.UNKNOWN


def file_input(path, *, declared_kind=InputKind.UNKNOWN):
    return InputRequest(SourceOrigin.FILE, path, declared_kind)


def paste_input(text, *, declared_kind=InputKind.UNKNOWN):
    return InputRequest(SourceOrigin.PASTE, text, declared_kind)


def stdin_input(*, declared_kind=InputKind.UNKNOWN):
    return InputRequest(SourceOrigin.STDIN, None, declared_kind)


def _encode_text(text, remaining):
    if type(text) is not str:
        raise ContractError("invalid_input_text")
    # Every Unicode code point requires at least one UTF-8 byte. Reject clearly
    # oversized text before allocating another representation of it.
    if len(text) > remaining:
        raise ContractError("input_limit_exceeded")
    encoded = None
    try:
        encoded = text.encode("utf-8")
    except UnicodeError:
        pass
    if encoded is None:
        # Raise outside except: the public exception has no content-bearing
        # UnicodeEncodeError in __context__, even if callers inspect it.
        raise ContractError("invalid_utf8")
    if len(encoded) > remaining:
        raise ContractError("input_limit_exceeded")
    return encoded


def _read_bounded(stream, remaining):
    if isinstance(stream, io.TextIOBase) or not callable(getattr(stream, "read", None)):
        raise ContractError("invalid_input_stream")
    chunks, count = [], 0
    while True:
        failed = False
        chunk = None
        try:
            chunk = stream.read(min(CHUNK_BYTES, remaining - count + 1))
        except (OSError, ValueError):
            failed = True
        if failed:
            raise ContractError("source_read_error")
        if type(chunk) is not bytes:
            raise ContractError("invalid_input_stream")
        if not chunk:
            break
        count += len(chunk)
        if count > remaining:
            raise ContractError("input_limit_exceeded")
        chunks.append(chunk)
    return b"".join(chunks)


def _file_bytes(value, remaining):
    if not isinstance(value, (str, Path)):
        raise ContractError("invalid_input_path")
    failed = False
    raw = None
    try:
        with Path(value).open("rb") as stream:
            raw = _read_bounded(stream, remaining)
    except ContractError:
        raise
    except (OSError, ValueError):
        failed = True
    if failed:
        raise ContractError("source_read_error")
    return raw


def _line_count(raw):
    # Include delimiters in the limit: CRLF consumes two bytes. splitlines on
    # bytes also preserves bare CR boundaries, independently of Unicode text.
    lines = raw.splitlines(keepends=True)
    if any(len(line) > MAX_LINE_BYTES for line in lines):
        raise ContractError("line_limit_exceeded")
    return len(lines)


def _decode(raw):
    text = None
    try:
        text = raw.decode("utf-8", errors="strict")
    except UnicodeError:
        pass
    if text is None:
        raise ContractError("invalid_utf8")
    return text


def read_sources(requests, *, stdin=None, title="", question=""):
    """Read up to five explicitly selected sources, returning all or raising.

    Limits count raw UTF-8 bytes including original line delimiters and optional
    title/question text. No partial tuple is returned on any error. Standard
    input is borrowed, never closed, and at most one request may consume it.
    Merely creating file_input/stdin_input requests has no side effects.
    """
    selected = tuple(islice(requests, MAX_SOURCES + 1))
    if len(selected) > MAX_SOURCES:
        raise ContractError("source_limit_exceeded")
    for request in selected:
        if not isinstance(request, InputRequest) or not isinstance(request.origin, SourceOrigin) or request.origin not in (
            SourceOrigin.FILE, SourceOrigin.STDIN, SourceOrigin.PASTE,
        ):
            raise ContractError("invalid_input_request")
        if not isinstance(request.declared_kind, InputKind):
            raise ContractError("invalid_input_kind")
    if sum(request.origin is SourceOrigin.STDIN for request in selected) > 1:
        raise ContractError("duplicate_stdin_source")
    remaining = MAX_TOTAL_INPUT_BYTES
    for text in (title, question):
        raw = _encode_text(text, remaining)
        _line_count(raw)
        remaining -= len(raw)
    sources = []
    for source_id, request in enumerate(selected, 1):
        try:
            if request.origin is SourceOrigin.FILE:
                raw = _file_bytes(request.value, remaining)
            elif request.origin is SourceOrigin.PASTE:
                raw = _encode_text(request.value, remaining)
            else:
                stream = stdin if stdin is not None else getattr(sys.stdin, "buffer", None)
                raw = _read_bounded(stream, remaining)
            count = _line_count(raw)
            text = _decode(raw)
        except ContractError as exc:
            exc.source = source_id
            raise
        remaining -= len(raw)
        sources.append(Source(
            source_id=source_id, origin=request.origin, declared_kind=request.declared_kind,
            label=f"source-{source_id}", raw_text=text, raw_bytes=raw, line_count=count,
        ))
    return tuple(sources)
