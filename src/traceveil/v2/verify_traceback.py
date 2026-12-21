"""Independent Python traceback order, multiplicity, path-identity, and chain verifier (V2-03-08).

Design invariants:
- Independently parses the original traceback ``Source`` via ``parse_python_traceback``
  and compares it directly against parsed final candidate bytes from ``V2-03-05``
  without reading any generator mapping table or renderer intermediate state.
- Compares ordered frames by position (``chain_index``, ``frame_index``, ``line``,
  ``function``), recursion multiplicity, strict 1-to-1 file-identity equivalence
  (preventing two distinct same-basename files from collapsing onto one alias),
  and full exception chain / terminal exception type.
- Incomplete source tracebacks escalate to ``SectionStatus.REVIEW``; unrequested
  cross-file request correlation is explicitly reported as ``SectionStatus.NA``.
"""

from __future__ import annotations

import ast
import builtins
from collections import Counter
from dataclasses import dataclass
import io
import json
import keyword
import re
import tokenize
import unicodedata
from typing import Any
import warnings

from .adapter_traceback import parse_python_traceback
from .candidate_parser import ParsedExternalCandidate
from .contracts import (
    IssueRef,
    RecordKind,
    SectionResult,
    SectionStatus,
    Source,
    LocalDiagnosticQuery,
    QueryKind,
)

_TRACEBACK_HEADER = "Traceback (most recent call last):"
_CAUSE_CONNECTOR = "The above exception was the direct cause of the following exception:"
_CONTEXT_CONNECTOR = "During handling of the above exception, another exception occurred:"
_INDEPENDENT_FRAME_RE = re.compile(
    r'^  File "(?P<path>[^"]+)"'
    r'(?:, line (?P<line>\d+))?'
    r'(?:, in (?P<func>.+))?$'
)
_INDEPENDENT_REPEAT_RE = re.compile(r"^  \[Previous line repeated (?P<count>\d+) more times\]$")
_INDEPENDENT_EXCEPTION_RE = re.compile(
    r"^(?P<exc>[A-Za-z_][A-Za-z0-9_]*(?:\.[A-Za-z_][A-Za-z0-9_]*)*)"
    r"(?::(?P<msg>.*))?$"
)


@dataclass(frozen=True, slots=True)
class _FrameRun:
    chain_index: int
    first_frame_index: int
    count: int
    raw_path: str
    line: int | None
    function: str


@dataclass(frozen=True, slots=True)
class _ExpectedException:
    chain_index: int
    relation: str
    exception_type: str
    message: str | None = None
    line: int = 0
    record_order: int = 0


@dataclass(frozen=True, slots=True)
class _OriginalTracebackScan:
    frame_runs: tuple[_FrameRun, ...]
    frame_count: int
    exceptions: tuple[_ExpectedException, ...]
    exception_events: tuple[tuple[int, str, int], ...]
    dangling_connector: bool
    incomplete: bool


def _scan_original_traceback_independently(source: Source) -> _OriginalTracebackScan:
    """Count and order traceback semantics directly from original source text.

    Repeat directives remain compressed as runs. Their decimal counts are never
    used to allocate a frame list, so adversarially large values have bounded
    memory cost.
    """
    frame_runs: list[_FrameRun] = []
    exceptions: list[_ExpectedException] = []
    frame_count = 0
    in_traceback = False
    chain_index = -1
    frame_index = 0
    last_frame: tuple[int, str, int | None, str] | None = None
    pending_relation = "primary"
    pending_connector = False
    dangling_connector = False
    incomplete = False
    saw_traceback = False

    for physical_line_number, raw_line in enumerate(source.raw_text.splitlines(), 1):
        line = raw_line
        if not line.strip():
            continue

        if pending_connector and not in_traceback and line != _TRACEBACK_HEADER and line not in (
            _CAUSE_CONNECTOR,
            _CONTEXT_CONNECTOR,
        ):
            dangling_connector = True
            pending_connector = False
            pending_relation = "primary"

        if line == _TRACEBACK_HEADER:
            if in_traceback:
                incomplete = True
            saw_traceback = True
            in_traceback = True
            chain_index += 1
            frame_index = 0
            last_frame = None
            continue

        if line == _CAUSE_CONNECTOR or line == _CONTEXT_CONNECTOR:
            if in_traceback or not exceptions:
                dangling_connector = True
            if pending_connector:
                dangling_connector = True
            pending_connector = True
            pending_relation = "cause" if line == _CAUSE_CONNECTOR else "context"
            continue

        frame_match = _INDEPENDENT_FRAME_RE.fullmatch(line)
        if frame_match is not None:
            if not in_traceback:
                incomplete = True
                continue
            path = frame_match.group("path")
            raw_line_number = frame_match.group("line")
            frame_line = int(raw_line_number) if raw_line_number is not None else None
            function = (frame_match.group("func") or "<unknown>").strip()
            frame_index += 1
            frame_count += 1
            frame_runs.append(
                _FrameRun(chain_index, frame_index, 1, path, frame_line, function)
            )
            last_frame = (chain_index, path, frame_line, function)
            continue

        repeat_match = _INDEPENDENT_REPEAT_RE.fullmatch(line)
        if repeat_match is not None and in_traceback and last_frame is not None:
            repeat_count = int(repeat_match.group("count"))
            if repeat_count:
                repeat_chain, path, frame_line, function = last_frame
                frame_runs.append(
                    _FrameRun(
                        repeat_chain,
                        frame_index + 1,
                        repeat_count,
                        path,
                        frame_line,
                        function,
                    )
                )
                frame_index += repeat_count
                frame_count += repeat_count
            continue

        if in_traceback:
            exception_match = _INDEPENDENT_EXCEPTION_RE.fullmatch(line)
            if exception_match is not None:
                if frame_index == 0:
                    incomplete = True
                exceptions.append(
                    _ExpectedException(
                        chain_index,
                        pending_relation,
                        exception_match.group("exc"),
                        exception_match.group("msg"),
                        physical_line_number,
                        frame_count,
                    )
                )
                in_traceback = False
                last_frame = None
                pending_relation = "primary"
                pending_connector = False
                continue

    if pending_connector:
        dangling_connector = True
    if in_traceback or not saw_traceback or not frame_count or not exceptions:
        incomplete = True

    return _OriginalTracebackScan(
        tuple(frame_runs),
        frame_count,
        tuple(exceptions),
        tuple((exc.line, exc.relation, exc.chain_index) for exc in exceptions),
        dangling_connector,
        incomplete,
    )


@dataclass(frozen=True, slots=True)
class TracebackVerificationResult:
    """Public-safe result of independent traceback semantic verification."""

    section: SectionResult
    request_correlation_status: SectionStatus
    issues: tuple[IssueRef, ...]
    compared_frames: int
    compared_exceptions: int
    matched_count: int = 0
    missing_match_count: int = 0
    extra_match_count: int = 0

    @property
    def status(self) -> SectionStatus:
        return self.section.status

    def to_public_dict(self) -> dict[str, Any]:
        return {
            "section": self.section.to_public_dict(),
            "request_correlation_status": str(self.request_correlation_status),
            "compared_frames": self.compared_frames,
            "compared_exceptions": self.compared_exceptions,
            "matched_count": self.matched_count,
            "missing_match_count": self.missing_match_count,
            "extra_match_count": self.extra_match_count,
            "issues": [issue.to_public_dict() for issue in self.issues],
        }


def _candidate_file_identity(fields: Any) -> str | None:
    fid = fields.get("file_id")
    if type(fid) is str and fid:
        return fid
    fname = fields.get("file")
    if type(fname) is str and fname:
        return fname
    return None


_SPACE_RE = re.compile(r"\s+")
_IDENTIFIER_RE = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")
_SENSITIVE_IDENTIFIER_RE = re.compile(
    r"(?:secret|token|password|credential|private|canary|sensitive|"
    r"api[_-]?key|auth|cookie|bearer|session|deleted)",
    re.IGNORECASE,
)
_SENSITIVE_STOP_WORDS = frozenset(
    {
        "removed", "redacted", "redaction", "synthetic", "source", "message",
        "exception", "traceback", "error", "valueerror", "runtimeerror",
        "modulenotfounderror", "module", "named", "no", "the", "and", "with",
    }
)
_STRUCTURAL_JSON_KEYS = frozenset(
    {
        "source", "record", "kind", "type", "record_type", "fields", "format",
        "version", "profile", "question", "synthetic_demo", "chain_index",
        "frame_index", "file", "file_id", "line", "function", "code", "relation",
        "exception_type", "message", "missing_module", "mapping_version", "sources",
        "records",
    }
)
_BUILTIN_EXCEPTION_NAMES = frozenset(
    name.casefold()
    for name, value in vars(builtins).items()
    if isinstance(value, type) and issubclass(value, BaseException)
)


def _normalize_residual_text(value: str) -> str:
    without_format_controls = "".join(
        character for character in value
        if unicodedata.category(character) != "Cf"
    )
    return _SPACE_RE.sub(" ", without_format_controls).strip().casefold()


def _residual_fragment_matches(fragment: str, candidate_text: str) -> bool:
    if re.fullmatch(r"[a-z0-9_]{1,3}", fragment):
        return re.search(
            rf"(?<![a-z0-9_]){re.escape(fragment)}(?![a-z0-9_])",
            candidate_text,
        ) is not None
    return fragment in candidate_text


def _is_sensitive_identifier(value: str) -> bool:
    folded = value.casefold()
    if not folded or keyword.iskeyword(value):
        return False
    if folded in _SENSITIVE_STOP_WORDS or folded in _BUILTIN_EXCEPTION_NAMES:
        return False
    if _SENSITIVE_IDENTIFIER_RE.search(value):
        return True
    if len(value) >= 8 and ("_" in value or any(char.isdigit() for char in value)):
        return True
    return len(value) >= 12 and any(char.isupper() for char in value)


def _segment_residual_fragments(segment_text: str, kind: str) -> tuple[str, ...]:
    """Extract exact, literal, and high-signal fragments from removed text."""
    fragments: set[str] = set()
    normalized = _normalize_residual_text(segment_text)
    if normalized and (kind == "source_code_line" or len(normalized) >= 8):
        fragments.add(normalized)

    if kind == "source_code_line":
        try:
            tokens = tokenize.generate_tokens(io.StringIO(segment_text).readline)
            for item in tokens:
                if item.type == tokenize.STRING:
                    try:
                        with warnings.catch_warnings():
                            warnings.simplefilter("ignore", SyntaxWarning)
                            literal = ast.literal_eval(item.string)
                    except (SyntaxError, ValueError):
                        continue
                    if type(literal) is str and literal.strip():
                        value = _normalize_residual_text(literal)
                        if value:
                            fragments.add(value)
                elif item.type == tokenize.NAME and _is_sensitive_identifier(item.string):
                    fragments.add(_normalize_residual_text(item.string))
        except (IndentationError, tokenize.TokenError, SyntaxError):
            pass
    else:
        # A quoted payload in an exception message is useful evidence even when
        # the surrounding message has been partially rewritten.
        for match in re.finditer(r"['\"]([^'\"\r\n]+)['\"]", segment_text):
            value = _normalize_residual_text(match.group(1))
            if value:
                fragments.add(value)
        for identifier in _IDENTIFIER_RE.findall(segment_text):
            if _is_sensitive_identifier(identifier):
                fragments.add(_normalize_residual_text(identifier))
        for numeric_token in re.findall(r"(?<!\w)\d{6,}(?!\w)", segment_text):
            fragments.add(numeric_token)

    # Preserve salient sub-identifiers from literal markers such as a synthetic
    # canary while avoiding generic words such as "source" or "message".
    for match in _SENSITIVE_IDENTIFIER_RE.finditer(segment_text):
        value = _normalize_residual_text(match.group(0))
        if value and value not in _SENSITIVE_STOP_WORDS:
            fragments.add(value)
    return tuple(fragment for fragment in fragments if fragment)


def _iter_decoded_json_strings(raw_text: str):
    """Yield every string key and value from JSONL records without recursion."""
    overflow = False
    for line in raw_text.splitlines():
        candidate_line = line.strip()
        if not candidate_line or candidate_line[0] not in "[{\"":
            continue
        try:
            document = json.loads(candidate_line)
        except (json.JSONDecodeError, RecursionError, ValueError):
            continue

        pending: list[tuple[Any, tuple[str, ...]]] = [(document, ())]
        visited = 0
        while pending and visited < 200_000:
            current, path = pending.pop()
            visited += 1
            if type(current) is dict:
                for key, child in current.items():
                    if type(key) is str:
                        yield path, key, True
                        pending.append((child, path + (key,)))
            elif type(current) is list:
                for child in current:
                    pending.append((child, path))
            elif type(current) is str:
                yield path, current, False
        if pending:
            overflow = True
            break
    if overflow:
        # The byte-limited candidate still exceeded the structural scan budget.
        # Signal callers to fail closed instead of silently skipping its tail.
        yield (), None, False


def _source_safe_field_values(parsed_src: Any) -> dict[str, frozenset[str]]:
    """Values already intentionally represented by traceback record fields."""
    safe: dict[str, set[str]] = {
        "file": set(),
        "function": set(),
        "exception_type": set(),
        "relation": set(),
        "missing_module": set(),
    }
    for frame in parsed_src.frames:
        if frame.basename:
            safe["file"].add(frame.basename)
        if frame.function:
            safe["function"].add(frame.function)
    for exception in parsed_src.exceptions:
        if exception.exception_type:
            safe["exception_type"].add(exception.exception_type)
        if exception.relation:
            safe["relation"].add(exception.relation)
        message = exception.raw_message or ""
        module_match = re.fullmatch(r'''No module named (?:'([^']*)'|"([^"]*)")''', message.strip())
        if module_match is not None:
            module_name = module_match.group(1) if module_match.group(1) is not None else module_match.group(2)
            if module_name:
                safe["missing_module"].add(module_name)
    return {name: frozenset(values) for name, values in safe.items()}


def _contains_path_syntax(value: str) -> bool:
    return "/" in value or "\\" in value or re.match(r"^[A-Za-z]:", value) is not None


def _source_basename(canonical_path: str) -> str:
    return canonical_path.rsplit("/", 1)[-1]


def verify_traceback_chain(
    source: Source,
    parsed_candidate: ParsedExternalCandidate,
    *,
    query: LocalDiagnosticQuery | None = None,
) -> TracebackVerificationResult:
    """Independently verify ordered frames, line numbers, recursion count, and exception chain."""
    if parsed_candidate.status is SectionStatus.ERROR:
        issue = IssueRef(code="candidate_unreadable", section="utility", severity="error")
        return TracebackVerificationResult(
            section=SectionResult(
                name="utility",
                status=SectionStatus.ERROR,
                reason_codes=("candidate_unreadable",),
                checked_count=0,
                issue_count=1,
            ),
            request_correlation_status=SectionStatus.NA,
            issues=(issue,),
            compared_frames=0,
            compared_exceptions=0,
        )

    # The adapter supplies the coverage decision, while this separate scanner
    # computes exact frame multiplicity from compressed repeat declarations.
    # In particular, do not use the adapter's bounded expansion as verifier truth.
    parsed_src = parse_python_traceback(source)
    scan = _scan_original_traceback_independently(source)

    if parsed_candidate.envelope_format is None and not parsed_candidate.external_mapped:
        issue = IssueRef(
            code="unsupported_candidate_format",
            section="utility",
            severity="review",
            source=source.source_id,
        )
        return TracebackVerificationResult(
            section=SectionResult(
                name="utility",
                status=SectionStatus.REVIEW,
                reason_codes=("unsupported_candidate_format",),
                checked_count=0,
                issue_count=1,
            ),
            request_correlation_status=SectionStatus.NA,
            issues=(issue,),
            compared_frames=0,
            compared_exceptions=0,
        )

    # Preserve the established REVIEW semantics for ordinary incomplete
    # tracebacks. A dangling connector is handled below so an altered candidate
    # can still be distinguished from the exact same incomplete source.
    if scan.incomplete and not scan.dangling_connector and not (query is not None and query.kind is QueryKind.MISSING_MODULE):
        issue = IssueRef(
            code="incomplete_source_traceback",
            section="utility",
            severity="review",
            source=source.source_id,
        )
        return TracebackVerificationResult(
            section=SectionResult(
                name="utility",
                status=SectionStatus.REVIEW,
                reason_codes=("incomplete_source_traceback",),
                checked_count=scan.frame_count,
                issue_count=1,
            ),
            request_correlation_status=SectionStatus.NA,
            issues=(issue,),
            compared_frames=0,
            compared_exceptions=0,
        )

    cand_frames = [
        rec
        for rec in parsed_candidate.records
        if rec.kind == str(RecordKind.TRACEBACK_FRAME) and rec.source == source.source_id
    ]
    cand_excs = [
        rec
        for rec in parsed_candidate.records
        if rec.kind == str(RecordKind.TRACEBACK_EXCEPTION) and rec.source == source.source_id
    ]
    candidate_trace_records = [
        rec
        for rec in parsed_candidate.records
        if rec.source == source.source_id
        and rec.kind in {str(RecordKind.TRACEBACK_FRAME), str(RecordKind.TRACEBACK_EXCEPTION)}
    ]

    issues: list[IssueRef] = []

    # Inspect both original candidate bytes and the complete decoded JSONL
    # structure. JSON escaping, nested containers, Markdown fences, and external
    # mapping rows must not create a separate privacy boundary.
    if parsed_candidate.raw_text:
        decoded_strings = tuple(_iter_decoded_json_strings(parsed_candidate.raw_text))
        scan_overflow = any(candidate_value is None for _path, candidate_value, _is_key in decoded_strings)
        normalized_raw = _normalize_residual_text(parsed_candidate.raw_text)
        safe_field_values = _source_safe_field_values(parsed_src)
        for segment in parsed_src.pending_segments:
            if segment.kind not in {"source_code_line", "exception_message"} or not segment.raw_text:
                continue
            fragments = _segment_residual_fragments(segment.raw_text, segment.kind)
            normalized_segment = _normalize_residual_text(segment.raw_text)
            found = scan_overflow or bool(
                normalized_segment
                and normalized_segment in fragments
                and normalized_segment in normalized_raw
            )
            if not found:
                for path, candidate_value, is_key in decoded_strings:
                    if is_key and candidate_value in _STRUCTURAL_JSON_KEYS:
                        continue
                    if (
                        not is_key
                        and path
                        and path[-1] in safe_field_values
                        and candidate_value in safe_field_values[path[-1]]
                    ):
                        continue
                    normalized_value = _normalize_residual_text(candidate_value)
                    if any(
                        _residual_fragment_matches(fragment, normalized_value)
                        for fragment in fragments
                    ):
                        found = True
                        break
            if found:
                issues.append(
                    IssueRef(
                        code="traceback_source_code_residual",
                        section="utility",
                        severity="fail",
                        source=source.source_id,
                        record=segment.location.record,
                        line=segment.location.line,
                    )
                )

    # 1. Check the exact source count before expanding any compressed run.
    if len(cand_frames) != scan.frame_count:
        issues.append(
            IssueRef(
                code="traceback_frame_count_mismatch",
                section="utility",
                severity="fail",
                source=source.source_id,
            )
        )

    # 2. Compare ordered rows only when counts agree. A huge source repeat count
    # with a small candidate fails above without allocating or iterating it.
    fwd_file_map: dict[str, str] = {}
    rev_file_map: dict[str, str] = {}
    compared_frames = min(scan.frame_count, len(cand_frames))

    def _iter_expected_frames():
        for run in scan.frame_runs:
            path_key = run.raw_path.replace("\\\\", "/").replace("\\", "/")
            for offset in range(run.count):
                yield (
                    run.chain_index,
                    run.first_frame_index + offset,
                    run.line,
                    run.function,
                    path_key,
                )

    if len(cand_frames) == scan.frame_count:
        for expected, candidate_frame in zip(_iter_expected_frames(), cand_frames):
            chain_index, frame_index, line_number, function, source_file_key = expected
            fields = candidate_frame.fields
            if fields.get("chain_index") != chain_index:
                issues.append(
                    IssueRef(
                        code="traceback_chain_index_changed",
                        section="utility",
                        severity="fail",
                        source=candidate_frame.source,
                        record=candidate_frame.record,
                        line=candidate_frame.line_number,
                    )
                )
            if fields.get("frame_index") != frame_index:
                issues.append(
                    IssueRef(
                        code="traceback_frame_order_changed",
                        section="utility",
                        severity="fail",
                        source=candidate_frame.source,
                        record=candidate_frame.record,
                        line=candidate_frame.line_number,
                    )
                )
            cand_line = fields.get("line")
            if type(cand_line) is not type(line_number) or cand_line != line_number:
                issues.append(
                    IssueRef(
                        code="traceback_line_changed",
                        section="utility",
                        severity="fail",
                        source=candidate_frame.source,
                        record=candidate_frame.record,
                        line=candidate_frame.line_number,
                    )
                )
            if fields.get("function") != function:
                issues.append(
                    IssueRef(
                        code="traceback_function_changed",
                        section="utility",
                        severity="fail",
                        source=candidate_frame.source,
                        record=candidate_frame.record,
                        line=candidate_frame.line_number,
                    )
                )

            if "code" in fields and fields.get("code") != "[REMOVED]":
                issues.append(
                    IssueRef(
                        code="traceback_source_code_not_removed",
                        section="utility",
                        severity="fail",
                        source=candidate_frame.source,
                        record=candidate_frame.record,
                        line=candidate_frame.line_number,
                    )
                )

            candidate_file = fields.get("file")
            candidate_file_id = fields.get("file_id")
            source_basename = _source_basename(source_file_key)
            identity_values = tuple(
                fields[name] for name in ("file", "file_id") if name in fields
            )
            path_injected = any(
                type(value) is not str or _contains_path_syntax(value)
                for value in identity_values
            )
            aliases_conflict = (
                type(candidate_file) is str
                and type(candidate_file_id) is str
                and candidate_file != candidate_file_id
                and candidate_file != source_basename
            )
            if path_injected or aliases_conflict:
                issues.append(
                    IssueRef(
                        code="traceback_file_identity_conflict",
                        section="utility",
                        severity="fail",
                        source=candidate_frame.source,
                        record=candidate_frame.record,
                        line=candidate_frame.line_number,
                    )
                )

            candidate_file_key = _candidate_file_identity(fields)
            if candidate_file_key is None:
                issues.append(
                    IssueRef(
                        code="traceback_file_identity_missing",
                        section="utility",
                        severity="fail",
                        source=candidate_frame.source,
                        record=candidate_frame.record,
                        line=candidate_frame.line_number,
                    )
                )
                continue
            prior_candidate = fwd_file_map.get(source_file_key)
            if prior_candidate is not None and prior_candidate != candidate_file_key:
                issues.append(
                    IssueRef(
                        code="traceback_file_identity_split",
                        section="utility",
                        severity="fail",
                        source=candidate_frame.source,
                        record=candidate_frame.record,
                        line=candidate_frame.line_number,
                    )
                )
            prior_source = rev_file_map.get(candidate_file_key)
            if prior_source is not None and prior_source != source_file_key:
                issues.append(
                    IssueRef(
                        code="traceback_file_identity_merged",
                        section="utility",
                        severity="fail",
                        source=candidate_frame.source,
                        record=candidate_frame.record,
                        line=candidate_frame.line_number,
                    )
                )
            fwd_file_map.setdefault(source_file_key, candidate_file_key)
            rev_file_map.setdefault(candidate_file_key, source_file_key)

    # Candidate records must preserve the original frame and exception sequence
    # as one stream. Grouped-per-kind comparisons can otherwise accept a frame
    # moved behind its exception when record positions are renumbered.
    candidate_cursor = 0
    previous_frames = 0
    order_changed = False
    for exc_order, (_line, relation, chain_index) in enumerate(scan.exception_events):
        # Source frame count at each exception is encoded by the independent
        # scanner's count at that point, retained on the exception record.
        frames_to_consume = max(0, scan.exceptions[exc_order].record_order - previous_frames)
        previous_frames = scan.exceptions[exc_order].record_order
        consumed = 0
        while consumed < frames_to_consume:
            if candidate_cursor >= len(candidate_trace_records):
                order_changed = True
                break
            rec = candidate_trace_records[candidate_cursor]
            if rec.kind != str(RecordKind.TRACEBACK_FRAME):
                order_changed = True
                break
            candidate_cursor += 1
            consumed += 1
        if order_changed:
            break
        if candidate_cursor >= len(candidate_trace_records):
            order_changed = True
            break
        exception_record = candidate_trace_records[candidate_cursor]
        if (
            exception_record.kind != str(RecordKind.TRACEBACK_EXCEPTION)
            or exception_record.fields.get("chain_index") != chain_index
            or exception_record.fields.get("relation") != relation
        ):
            order_changed = True
            break
        candidate_cursor += 1
    if candidate_cursor != len(candidate_trace_records):
        order_changed = True
    if order_changed:
        issues.append(
            IssueRef(
                code="traceback_record_order_changed",
                section="utility",
                severity="fail",
                source=source.source_id,
            )
        )

    # 3. Check full exception chain and terminal exception.
    if len(cand_excs) != len(scan.exceptions):
        issues.append(
            IssueRef(
                code="traceback_exception_count_mismatch",
                section="utility",
                severity="fail",
                source=source.source_id,
            )
        )

    scan_exc_by_chain = {exc.chain_index: exc for exc in scan.exceptions}
    compared_excs = min(len(scan.exceptions), len(cand_excs))
    for expected_exception, ce in zip(scan.exceptions, cand_excs):
        f = ce.fields
        diagnostic_line = scan_exc_by_chain.get(f.get("chain_index")).line if scan_exc_by_chain.get(f.get("chain_index")) is not None else None
        if f.get("chain_index") != expected_exception.chain_index:
            issues.append(
                IssueRef(
                    code="traceback_chain_index_changed",
                    section="utility",
                    severity="fail",
                    source=ce.source,
                    record=ce.record,
                    line=diagnostic_line,
                )
            )
        if f.get("relation") != expected_exception.relation:
            issues.append(
                IssueRef(
                    code="traceback_exception_relation_changed",
                    section="utility",
                    severity="fail",
                    source=ce.source,
                    record=ce.record,
                    line=diagnostic_line,
                )
            )
        if f.get("exception_type") != expected_exception.exception_type:
            issues.append(
                IssueRef(
                    code="traceback_exception_type_changed",
                    section="utility",
                    severity="fail",
                    source=ce.source,
                    record=ce.record,
                    line=diagnostic_line,
                )
            )

    missing_count = matched_count = extra_count = 0
    if query is not None and query.kind is QueryKind.MISSING_MODULE:
        legal_types = {"ModuleNotFoundError", "builtins.ModuleNotFoundError"}
        def strict_name(message):
            if message is None:
                return None
            match = re.fullmatch(r'''No module named (?:'([^']*)'|"([^"]*)")''', message.strip())
            if match is None:
                return None
            name = match.group(1) if match.group(1) is not None else match.group(2)
            return name if all(part.isidentifier() for part in name.split(".")) else None

        expected_evidence = []
        for exc in scan.exceptions:
            name = strict_name(exc.message) if exc.exception_type in legal_types else None
            expected_evidence.append((exc, name))
        usable = [ (exc, name) for exc, name in expected_evidence if exc.exception_type in legal_types and name is not None and name in query.allowed_modules ]
        evidence_invalid = (
            not usable or scan.incomplete or scan.dangling_connector
            or any(exc.exception_type in legal_types and (name is None or name not in query.allowed_modules) for exc, name in expected_evidence)
            or not any(exc.exception_type in legal_types for exc, _ in expected_evidence)
        )
        if evidence_invalid:
            issues.append(IssueRef(code="query_evidence_missing", section="utility", severity="review", source=source.source_id))

        expected_counter = Counter(
            (source.source_id, exc.chain_index, exc.relation, exc.exception_type, name)
            for exc, name in usable
        )
        candidate_items = []
        for ce in cand_excs:
            fields = ce.fields
            scan_exc = scan_exc_by_chain.get(fields.get("chain_index"))
            diagnostic_line = scan_exc.line if scan_exc is not None else None
            if fields.get("message") not in (None, "[REMOVED]"):
                issues.append(IssueRef(code="traceback_message_not_removed", section="utility", severity="fail", source=ce.source, record=ce.record, line=diagnostic_line))
            if "missing_module" in fields:
                name = fields.get("missing_module")
                legal_candidate = (
                    fields.get("exception_type") in legal_types
                    and fields.get("relation") in {"primary", "cause", "context"}
                    and type(fields.get("chain_index")) is int
                    and type(name) is str
                )
                candidate_items.append((ce, (ce.source, fields.get("chain_index"), fields.get("relation"), fields.get("exception_type"), name) if legal_candidate else None))
            elif query.kind is not QueryKind.MISSING_MODULE:
                continue
        for frame in cand_frames:
            if "missing_module" in frame.fields:
                issues.append(
                    IssueRef(code="missing_module_mismatch", section="utility", severity="fail", source=frame.source, record=frame.record, line=frame.line_number)
                )
        actual_counter = Counter(item for _ce, item in candidate_items if item is not None)
        matched_count = sum((expected_counter & actual_counter).values())
        missing_count = sum((expected_counter - actual_counter).values())
        extra_count = sum(1 for _ce, item in candidate_items if item is None) + sum((actual_counter - expected_counter).values())
        for ce, item in candidate_items:
            if item is None or actual_counter[item] > expected_counter[item]:
                candidate_scan_exc = scan_exc_by_chain.get(ce.fields.get("chain_index"))
                candidate_line = candidate_scan_exc.line if candidate_scan_exc is not None else None
                issues.append(IssueRef(code="missing_module_mismatch", section="utility", severity="fail", source=ce.source, record=ce.record, line=candidate_line))
        for exc, name in usable:
            matching = [ce for ce, item in candidate_items if item == (source.source_id, exc.chain_index, exc.relation, exc.exception_type, name)]
            if len(matching) < expected_counter[(source.source_id, exc.chain_index, exc.relation, exc.exception_type, name)]:
                matching_candidate = next(
                    (c for c, item in candidate_items if item == (source.source_id, exc.chain_index, exc.relation, exc.exception_type, name)),
                    None,
                )
                source_record = next((c.record for c in parsed_src.exceptions if c.chain_index == exc.chain_index), 1)
                issues.append(IssueRef(code="missing_module_mismatch", section="utility", severity="fail", source=source.source_id, record=matching_candidate.record if matching_candidate is not None else source_record, line=exc.line))
        seen_mismatch_locations = set()
        deduplicated_issues = []
        for issue in issues:
            if issue.code != "missing_module_mismatch":
                deduplicated_issues.append(issue)
                continue
            key = (issue.code, issue.source, issue.record, issue.line)
            if key not in seen_mismatch_locations:
                seen_mismatch_locations.add(key)
                deduplicated_issues.append(issue)
        issues = deduplicated_issues
    else:
        for ce in cand_excs:
            scan_exc = scan_exc_by_chain.get(ce.fields.get("chain_index"))
            diagnostic_line = scan_exc.line if scan_exc is not None else None
            if "missing_module" in ce.fields:
                issues.append(IssueRef(code="unauthorized_diagnostic_field", section="utility", severity="fail", source=ce.source, record=ce.record, line=diagnostic_line))
            if ce.fields.get("message") not in (None, "[REMOVED]"):
                issues.append(IssueRef(code="traceback_message_not_removed", section="utility", severity="fail", source=ce.source, record=ce.record, line=diagnostic_line))

    if cand_excs and scan.exceptions:
        if cand_excs[-1].fields.get("exception_type") != scan.exceptions[-1].exception_type:
            issues.append(
                IssueRef(
                    code="traceback_terminal_exception_changed",
                    section="utility",
                    severity="fail",
                    source=cand_excs[-1].source,
                    record=cand_excs[-1].record,
                    line=(scan_exc_by_chain.get(cand_excs[-1].fields.get("chain_index")).line if scan_exc_by_chain.get(cand_excs[-1].fields.get("chain_index")) is not None else None),
                )
            )

    if any(i.severity == "error" for i in issues):
        status = SectionStatus.ERROR
        reason_codes = tuple(dict.fromkeys(i.code for i in issues))
    elif any(i.severity == "fail" for i in issues):
        status = SectionStatus.FAIL
        reason_codes = tuple(dict.fromkeys(i.code for i in issues))
    elif any(i.severity == "review" for i in issues):
        status = SectionStatus.REVIEW
        reason_codes = tuple(dict.fromkeys(i.code for i in issues))
    elif (
        parsed_src.status is not SectionStatus.PASS
        or scan.dangling_connector
        or scan.incomplete
    ):
        status = SectionStatus.REVIEW
        codes = list(parsed_src.reason_codes)
        if scan.dangling_connector:
            codes.append("dangling_exception_connector")
        if not codes:
            codes.append("incomplete_source_traceback")
        reason_codes = tuple(dict.fromkeys(codes))
    else:
        status = SectionStatus.PASS
        reason_codes = ("traceback_chain_preserved",)

    return TracebackVerificationResult(
        section=SectionResult(
            name="utility",
            status=status,
            reason_codes=reason_codes,
            checked_count=compared_frames + compared_excs,
            issue_count=len(issues),
        ),
        request_correlation_status=SectionStatus.NA,
        issues=tuple(issues),
        compared_frames=compared_frames,
        compared_exceptions=compared_excs,
        matched_count=matched_count,
        missing_match_count=missing_count,
        extra_match_count=extra_count,
    )
