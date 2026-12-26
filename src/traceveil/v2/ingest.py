"""Bounded, explicit file/stdin/paste ingestion without content-bearing errors."""

import codecs
from dataclasses import dataclass, field
import io
from itertools import islice
from pathlib import Path
import sys

from .contracts import (
    ContractError, InputKind, MAX_LINE_BYTES, MAX_SOURCES, MAX_TOTAL_INPUT_BYTES,
    Source, SourceOrigin, physical_lines,
)


CHUNK_BYTES = 65536
SOURCE_ENCODINGS = ('utf-8', 'utf-8-sig', 'gbk', 'gb18030', 'utf-16')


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


def _normalize_source(raw: bytes, encoding: str, remaining: int) -> bytes:
    """Decode only explicitly selected source encodings, never candidate or response files.

    Verify round-trip identity before creating the in-memory UTF-8 representation.
    Preserve line delimiters, Unicode code points and physical record positions.
    """
    if encoding == 'utf-8':
        return raw
    codec, prefix = encoding, b''
    if encoding == 'utf-16':
        if raw.startswith(codecs.BOM_UTF16_LE) and not raw.startswith(codecs.BOM_UTF32_LE):
            codec, prefix = 'utf-16-le', codecs.BOM_UTF16_LE
        elif raw.startswith(codecs.BOM_UTF16_BE):
            codec, prefix = 'utf-16-be', codecs.BOM_UTF16_BE
        else:
            raise ContractError('source_bom_required')
    elif encoding == 'utf-8-sig':
        if not raw.startswith(codecs.BOM_UTF8):
            raise ContractError('source_bom_required')
        codec, prefix = 'utf-8', codecs.BOM_UTF8
    elif raw.startswith((codecs.BOM_UTF8, codecs.BOM_UTF16_LE, codecs.BOM_UTF16_BE, codecs.BOM_UTF32_BE)):
        raise ContractError('source_encoding_mismatch')
    text = None
    try:
        decoded = raw[len(prefix):].decode(codec, errors='strict')
        if not decoded.startswith(('\ufeff', '\ufffe')) and prefix + decoded.encode(codec, errors='strict') == raw:
            text = decoded
    except UnicodeError:
        pass
    if text is None:
        raise ContractError('source_encoding_mismatch')
    if encoding == 'utf-16':
        if len(raw) > MAX_LINE_BYTES:
            for i, line in enumerate(physical_lines(text, keepends=True)):
                if len(line.encode(codec)) + (0 if i else len(prefix)) > MAX_LINE_BYTES:
                    raise ContractError('line_limit_exceeded')
    else:
        _line_count(raw)
    return _encode_text(text, remaining)


def read_sources(requests, *, stdin=None, title="", question="", encoding='utf-8'):
    """Read up to five explicitly selected sources, returning all or raising.

    Limits apply independently to original bytes and the UTF-8 working copy,
    including line delimiters and the optional title/question text. Non-default
    encodings require explicit file/stream inputs. No partial tuple is returned. Standard
    input is borrowed, never closed, and at most one request may consume it.
    Merely creating file_input/stdin_input requests has no side effects.
    """
    selected = tuple(islice(requests, MAX_SOURCES + 1))
    if type(encoding) is not str or encoding not in SOURCE_ENCODINGS:
        raise ContractError('invalid_source_encoding')
    if len(selected) > MAX_SOURCES:
        raise ContractError("source_limit_exceeded")
    for request in selected:
        if not isinstance(request, InputRequest) or not isinstance(request.origin, SourceOrigin) or request.origin not in (
            SourceOrigin.FILE, SourceOrigin.STDIN, SourceOrigin.PASTE,
        ):
            raise ContractError("invalid_input_request")
        if not isinstance(request.declared_kind, InputKind):
            raise ContractError("invalid_input_kind")
        if encoding != 'utf-8' and request.origin is SourceOrigin.PASTE:
            raise ContractError('invalid_source_encoding')
    if sum(request.origin is SourceOrigin.STDIN for request in selected) > 1:
        raise ContractError("duplicate_stdin_source")
    remaining = MAX_TOTAL_INPUT_BYTES
    for text in (title, question):
        raw = _encode_text(text, remaining)
        _line_count(raw)
        remaining -= len(raw)
    remaining_original = remaining
    sources = []
    for source_id, request in enumerate(selected, 1):
        try:
            if request.origin is SourceOrigin.FILE:
                raw = _file_bytes(request.value, remaining_original)
            elif request.origin is SourceOrigin.PASTE:
                raw = _encode_text(request.value, remaining)
            else:
                stream = stdin if stdin is not None else getattr(sys.stdin, "buffer", None)
                raw = _read_bounded(stream, remaining_original)
            remaining_original -= len(raw)
            raw = _normalize_source(raw, encoding, remaining)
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
