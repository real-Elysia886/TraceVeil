"""Independently verify traceback structure, redaction and missing-module evidence."""

from __future__ import annotations

import ast
import builtins
from collections import Counter
from collections.abc import Iterator, Mapping, Sequence
from dataclasses import dataclass, field, replace
import io
import json
import keyword
import re
import tokenize
from typing import Any, NamedTuple
import unicodedata
import warnings

from .adapter_traceback import ParsedTracebackResult, parse_python_traceback
from .candidate_parser import ParsedCandidateRecord, ParsedExternalCandidate
from .contracts import (
    physical_lines,
    IssueRef,
    LocalDiagnosticQuery,
    QueryKind,
    RecordKind,
    SectionResult,
    SectionStatus,
    Source,
)
from .detect_entities import canonical_file_path

_TRACEBACK_HEADER = "Traceback (most recent call last):"
_CONNECTORS = {
    "The above exception was the direct cause of the following exception:": "cause",
    "During handling of the above exception, another exception occurred:": "context",
}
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
_MODULE_ERRORS = ("ModuleNotFoundError", "builtins.ModuleNotFoundError")
_MODULE_MESSAGE = re.compile(r'''No module named (?:'([^']*)'|"([^"]*)")''')


@dataclass(frozen=True, slots=True)
class _FrameRun:
    chain_index: int
    first_frame_index: int
    count: int
    path_key: str = field(repr=False)
    line: int | None
    function: str
    source_line: int


@dataclass(frozen=True, slots=True)
class _ExpectedException:
    chain_index: int
    relation: str
    exception_type: str
    message: str | None = field(repr=False)
    line: int
    frames_before: int

    @property
    def missing_module(self) -> str | None:
        if self.exception_type in _MODULE_ERRORS:
            return _module_name(self.message)
        return None


@dataclass(frozen=True, slots=True)
class _OriginalTracebackScan:
    frame_runs: tuple[_FrameRun, ...]
    frame_count: int
    exceptions: tuple[_ExpectedException, ...]
    dangling_connector: bool
    incomplete: bool
    invalid_number_line: int | None


def scan_original_traceback(source: Source) -> _OriginalTracebackScan:
    """Count exact frame runs directly from text, independently of adapter expansion limits."""
    runs: list[_FrameRun] = []
    exceptions: list[_ExpectedException] = []
    frame_count = frame_index = 0
    chain_index = -1
    relation = "primary"
    in_traceback = dangling = incomplete = False
    invalid_number_line = None

    for line_number, line in enumerate(physical_lines(source.raw_text), 1):
        if not line.strip():
            continue
        if line == _TRACEBACK_HEADER:
            if in_traceback:
                incomplete = True
            in_traceback = True
            chain_index += 1
            frame_index = 0
            continue
        if line in _CONNECTORS:
            if in_traceback or not exceptions or relation != "primary":
                dangling = True
            relation = _CONNECTORS[line]
            continue
        frame = _INDEPENDENT_FRAME_RE.fullmatch(line)
        if not in_traceback:
            if relation != "primary":
                dangling = True
                relation = "primary"
            if frame:
                incomplete = True
            continue

        if frame:
            frame_index += 1
            frame_count += 1
            path = canonical_file_path(frame["path"])
            try:
                frame_line = int(frame["line"]) if frame["line"] is not None else None
            except ValueError:
                # The privacy verifier still needs exception text after a number
                # that exceeds Python's decimal conversion limit.
                invalid_number_line = invalid_number_line or line_number
                frame_line = None
            runs.append(_FrameRun(
                chain_index, frame_index, 1, path, frame_line, (frame["func"] or "<unknown>").strip(), line_number,
            ))
            continue

        repeat = _INDEPENDENT_REPEAT_RE.fullmatch(line)
        if repeat and frame_index:
            try:
                count = int(repeat["count"])
            except ValueError:
                invalid_number_line = invalid_number_line or line_number
                continue
            runs[-1] = replace(runs[-1], count=runs[-1].count + count)
            frame_index += count
            frame_count += count
            continue

        exception = _INDEPENDENT_EXCEPTION_RE.fullmatch(line)
        if exception:
            if not frame_index:
                incomplete = True
            exceptions.append(_ExpectedException(
                chain_index, relation, exception["exc"], exception["msg"], line_number, frame_count,
            ))
            in_traceback = False
            relation = "primary"

    return _OriginalTracebackScan(
        tuple(runs), frame_count, tuple(exceptions),
        dangling or relation != "primary",
        incomplete or in_traceback or not frame_count or not exceptions,
        invalid_number_line,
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


def _code_fragments(text: str) -> Iterator[str]:
    """Traceback snippets may end mid-expression. Keep the tokens decoded so far."""
    try:
        for item in tokenize.generate_tokens(io.StringIO(text).readline):
            if item.type == tokenize.NAME and _is_sensitive_identifier(item.string):
                yield item.string
            elif item.type == tokenize.STRING:
                try:
                    with warnings.catch_warnings():
                        # Literal escape diagnostics in pasted code vary by Python
                        # version and must not echo source fragments to stderr.
                        warnings.filterwarnings("ignore", message=r"invalid (?:octal )?escape sequence")
                        literal = ast.literal_eval(item.string)
                except (SyntaxError, ValueError):
                    continue
                if type(literal) is str:
                    yield literal
    except (tokenize.TokenError, SyntaxError):
        return


def _segment_residual_fragments(text: str, kind: str, normalized: str) -> set[str]:
    fragments = set()
    if kind == "source_code_line":
        fragments.add(normalized)
        fragments.update(_normalize_residual_text(value) for value in _code_fragments(text))
    else:
        if len(normalized) >= 8:
            fragments.add(normalized)
        for match in re.finditer(r"['\"]([^'\"\r\n]+)['\"]", text):
            fragments.add(_normalize_residual_text(match[1]))
        for identifier in _IDENTIFIER_RE.findall(text):
            if _is_sensitive_identifier(identifier):
                fragments.add(_normalize_residual_text(identifier))
        fragments.update(re.findall(r"(?<!\w)\d{6,}(?!\w)", text))

    for match in _SENSITIVE_IDENTIFIER_RE.finditer(text):
        value = _normalize_residual_text(match[0])
        if value not in _SENSITIVE_STOP_WORDS:
            fragments.add(value)
    fragments.discard("")
    return fragments


def _module_name(message: str | None) -> str | None:
    match = _MODULE_MESSAGE.fullmatch((message or "").strip())
    if match is None:
        return None
    return match[1] or match[2] or None


def _source_safe_field_values(parsed: ParsedTracebackResult) -> dict[str, set[str]]:
    """Only ignore values in the diagnostic fields that intentionally retain them."""
    return {
        "file": {frame.basename for frame in parsed.frames if frame.basename},
        "function": {frame.function for frame in parsed.frames if frame.function},
        "exception_type": {exc.exception_type for exc in parsed.exceptions if exc.exception_type},
        "relation": {exc.relation for exc in parsed.exceptions if exc.relation},
        "missing_module": {name for exc in parsed.exceptions if (name := _module_name(exc.raw_message))},
    }


def _decoded_candidate_text(
    raw_text: str,
    safe: Mapping[str, set[str]],
    *,
    whole_document: bool = False,
) -> set[str] | None:
    """Inspect nested JSON keys and values once, including formatted bundles."""
    values = set()
    documents = [raw_text] if whole_document else physical_lines(raw_text)
    for line in documents:
        candidate_line = line.strip()
        if not candidate_line or candidate_line[0] not in "[{\"":
            continue
        try:
            document = json.loads(candidate_line)
        except (RecursionError, ValueError):
            continue

        pending: list[tuple[Any, str | None]] = [(document, None)]
        visited = 0
        while pending:
            if visited >= 200_000:
                return None  # Unscanned text cannot establish successful redaction.
            current, name = pending.pop()
            visited += 1
            if type(current) is dict:
                for key, child in current.items():
                    if key not in _STRUCTURAL_JSON_KEYS:
                        values.add(_normalize_residual_text(key))
                    pending.append((child, key))
            elif type(current) is list:
                pending.extend((child, name) for child in current)
            elif type(current) is str:
                if name not in safe or current not in safe[name]:
                    values.add(_normalize_residual_text(current))
    return values


def _residual_issues(
    parsed: ParsedTracebackResult,
    raw_text: str | None,
    *,
    whole_document: bool = False,
) -> Iterator[IssueRef]:
    if not raw_text or not parsed.pending_segments:
        return
    normalized_raw = _normalize_residual_text(raw_text)
    decoded = _decoded_candidate_text(
        raw_text,
        _source_safe_field_values(parsed),
        whole_document=whole_document,
    )
    for segment in parsed.pending_segments:
        if segment.kind not in {"source_code_line", "exception_message"} or not segment.raw_text:
            continue
        normalized = _normalize_residual_text(segment.raw_text)
        fragments = _segment_residual_fragments(segment.raw_text, segment.kind, normalized)
        if (
            decoded is None
            or (normalized in fragments and normalized in normalized_raw)
            or any(_residual_fragment_matches(fragment, value) for fragment in fragments for value in decoded)
        ):
            loc = segment.location
            yield IssueRef(
                "traceback_source_code_residual", "utility", "fail", parsed.source_id, loc.record, loc.line,
            )


@dataclass(frozen=True, slots=True)
class _CandidateException:
    entry: ParsedCandidateRecord
    chain_index: int | None
    frames_before: int
    source_line: int | None

    @property
    def fields(self) -> Mapping[str, Any]:
        return self.entry.fields

    def failure(self, code: str) -> IssueRef:
        return IssueRef(code, "utility", "fail", self.entry.source, self.entry.record, self.source_line)


def _trace_records(
    source_id: int, records: Sequence[ParsedCandidateRecord], scan: _OriginalTracebackScan,
) -> tuple[list[ParsedCandidateRecord], list[_CandidateException]]:
    lines = {exc.chain_index: exc.line for exc in scan.exceptions}
    frames = []
    exceptions = []
    for rec in records:
        if rec.source != source_id:
            continue
        if rec.kind == RecordKind.TRACEBACK_FRAME:
            frames.append(rec)
        elif rec.kind == RecordKind.TRACEBACK_EXCEPTION:
            chain = rec.fields.get("chain_index")
            # Native and mapped field values are untrusted. In particular False
            # must not resolve to the source line of chain zero.
            if type(chain) is not int:
                chain = None
            exceptions.append(_CandidateException(rec, chain, len(frames), lines.get(chain)))
    return frames, exceptions


def _file_conflict(fields: Mapping[str, Any], path_key: str) -> bool:
    for name in ("file", "file_id"):
        if name not in fields:
            continue
        value = fields[name]
        if type(value) is not str or "/" in value or "\\" in value or re.match(r"^[A-Za-z]:", value):
            return True
    if "file" in fields and "file_id" in fields:
        return fields["file"] not in (fields["file_id"], path_key.rsplit("/", 1)[-1])
    return False


def _frame_changes(
    run: _FrameRun,
    frame_index: int,
    fields: Mapping[str, Any],
    forward: dict[str, str],
    reverse: dict[str, str],
) -> Iterator[str]:
    for name, expected, code in (
        ("chain_index", run.chain_index, "traceback_chain_index_changed"),
        ("frame_index", frame_index, "traceback_frame_order_changed"),
        ("line", run.line, "traceback_line_changed"),
        ("function", run.function, "traceback_function_changed"),
    ):
        value = fields.get(name)
        if type(value) is not type(expected) or value != expected:
            yield code
    if "code" in fields and fields["code"] != "[REMOVED]":
        yield "traceback_source_code_not_removed"
    if _file_conflict(fields, run.path_key):
        yield "traceback_file_identity_conflict"

    alias = fields.get("file_id")
    if type(alias) is not str or not alias:
        alias = fields.get("file")
    if type(alias) is not str or not alias:
        yield "traceback_file_identity_missing"
        return
    if forward.setdefault(run.path_key, alias) != alias:
        yield "traceback_file_identity_split"
    if reverse.setdefault(alias, run.path_key) != run.path_key:
        yield "traceback_file_identity_merged"


def _frame_issues(
    source_id: int, scan: _OriginalTracebackScan, frames: Sequence[ParsedCandidateRecord],
) -> Iterator[IssueRef]:
    # Never expand a compressed source run beyond the actual candidate size.
    if len(frames) != scan.frame_count:
        yield IssueRef("traceback_frame_count_mismatch", "utility", "fail", source_id)
        return
    forward: dict[str, str] = {}
    reverse: dict[str, str] = {}
    candidates = iter(frames)
    for run in scan.frame_runs:
        for index in range(run.first_frame_index, run.first_frame_index + run.count):
            frame = next(candidates)
            for code in _frame_changes(run, index, frame.fields, forward, reverse):
                yield IssueRef(code, "utility", "fail", frame.source, frame.record, frame.line_number)


def _exception_issues(
    source_id: int,
    expected: Sequence[_ExpectedException],
    actual: Sequence[_CandidateException],
    frame_count: int,
) -> Iterator[IssueRef]:
    # Comparing frame and exception lists separately would miss frames moved
    # across an exception boundary, even if all record numbers were renumbered.
    count_changed = len(expected) != len(actual)
    order_changed = count_changed or frame_count != (expected[-1].frames_before if expected else 0)
    changes = []
    for original, candidate in zip(expected, actual):
        if original.frames_before != candidate.frames_before:
            order_changed = True
        if original.chain_index != candidate.chain_index:
            order_changed = True
            changes.append(candidate.failure("traceback_chain_index_changed"))
        if original.relation != candidate.fields.get("relation"):
            order_changed = True
            changes.append(candidate.failure("traceback_exception_relation_changed"))
        if original.exception_type != candidate.fields.get("exception_type"):
            changes.append(candidate.failure("traceback_exception_type_changed"))
    if order_changed:
        yield IssueRef("traceback_record_order_changed", "utility", "fail", source_id)
    if count_changed:
        yield IssueRef("traceback_exception_count_mismatch", "utility", "fail", source_id)
    yield from changes


_ModuleEvidence = tuple[int, str, str, str]


class _ModuleCounts(NamedTuple):
    matched: int = 0
    missing: int = 0
    extra: int = 0


def _candidate_evidence(exc: _CandidateException) -> _ModuleEvidence | None:
    kind = exc.fields.get("exception_type")
    relation = exc.fields.get("relation")
    name = exc.fields["missing_module"]
    if (
        exc.chain_index is None or kind not in _MODULE_ERRORS
        or relation not in ("primary", "cause", "context") or type(name) is not str
    ):
        return None
    return exc.chain_index, relation, kind, name


def _module_mismatches(
    parsed: ParsedTracebackResult,
    frames: Sequence[ParsedCandidateRecord],
    exceptions: Sequence[_CandidateException],
    expected: Mapping[_ModuleEvidence, _ExpectedException],
    issues: list[IssueRef],
) -> _ModuleCounts:
    items = [
        (exc, _candidate_evidence(exc)) for exc in exceptions if "missing_module" in exc.fields
    ]
    actual = Counter(item for _, item in items)
    mismatches = [
        IssueRef("missing_module_mismatch", "utility", "fail", frame.source, frame.record, frame.line_number)
        for frame in frames if "missing_module" in frame.fields
    ]
    for exc, item in items:
        if item not in expected or actual[item] > 1:
            mismatches.append(exc.failure("missing_module_mismatch"))

    # Each source chain has exactly one terminal exception. Candidate duplicates
    # still count as extras and every affected record receives a diagnostic.
    records = {exc.chain_index: exc.record for exc in parsed.exceptions}
    missing = 0
    for item, original in expected.items():
        if item not in actual:
            missing += 1
            mismatches.append(IssueRef(
                "missing_module_mismatch", "utility", "fail", parsed.source_id,
                records.get(original.chain_index, 1), original.line,
            ))
    issues.extend(dict.fromkeys(mismatches))
    matched = len(expected) - missing
    return _ModuleCounts(matched, missing, len(items) - matched)


def _check_exception_payloads(
    parsed: ParsedTracebackResult,
    scan: _OriginalTracebackScan,
    frames: Sequence[ParsedCandidateRecord],
    exceptions: Sequence[_CandidateException],
    allowed_modules: frozenset[str] | None,
    issues: list[IssueRef],
) -> _ModuleCounts:
    expected = {}
    if allowed_modules is not None:
        invalid = None
        for exc in scan.exceptions:
            if exc.exception_type not in _MODULE_ERRORS:
                continue
            name = exc.missing_module
            if name is None or name not in allowed_modules:
                if invalid is None:
                    invalid = exc
            else:
                expected[exc.chain_index, exc.relation, exc.exception_type, name] = exc
        if invalid is not None:
            record = next((item.record for item in parsed.exceptions if item.chain_index == invalid.chain_index), None)
            issues.append(IssueRef("query_evidence_missing", "utility", "review", parsed.source_id, record, invalid.line))
        elif scan.incomplete or scan.dangling_connector or not expected:
            issues.append(IssueRef("query_evidence_missing", "utility", "review", parsed.source_id))

    for candidate in exceptions:
        if allowed_modules is None and "missing_module" in candidate.fields:
            issues.append(candidate.failure("unauthorized_diagnostic_field"))
        if candidate.fields.get("message") not in (None, "[REMOVED]"):
            issues.append(candidate.failure("traceback_message_not_removed"))

    if allowed_modules is None:
        return _ModuleCounts()
    return _module_mismatches(parsed, frames, exceptions, expected, issues)


def _unavailable(issue: IssueRef, checked: int = 0) -> TracebackVerificationResult:
    return TracebackVerificationResult(
        section=SectionResult("utility", SectionStatus(issue.severity), (issue.code,), checked, 1),
        request_correlation_status=SectionStatus.NA,
        issues=(issue,),
        compared_frames=0,
        compared_exceptions=0,
    )


def _verdict(
    parsed: ParsedTracebackResult, scan: _OriginalTracebackScan, issues: Sequence[IssueRef],
) -> tuple[SectionStatus, tuple[str, ...]]:
    if issues:
        failed = any(issue.severity == "fail" for issue in issues)
        status = SectionStatus.FAIL if failed else SectionStatus.REVIEW
        return status, tuple(dict.fromkeys(issue.code for issue in issues))
    if parsed.status is not SectionStatus.PASS or scan.dangling_connector or scan.incomplete:
        codes = list(parsed.reason_codes)
        if scan.dangling_connector:
            codes.append("dangling_exception_connector")
        return SectionStatus.REVIEW, tuple(dict.fromkeys(codes)) or ("incomplete_source_traceback",)
    return SectionStatus.PASS, ("traceback_chain_preserved",)


def verify_traceback_chain(
    source: Source,
    parsed_candidate: ParsedExternalCandidate,
    *,
    query: LocalDiagnosticQuery | None = None,
) -> TracebackVerificationResult:
    """Compare the original traceback and the candidate without generator state."""
    source_id = source.source_id
    if parsed_candidate.status is SectionStatus.ERROR:
        return _unavailable(IssueRef("candidate_unreadable", "utility", "error"))
    if parsed_candidate.envelope_format is None and not parsed_candidate.external_mapped:
        return _unavailable(IssueRef("unsupported_candidate_format", "utility", "review", source_id))

    allowed_modules = (
        query.allowed_modules if query is not None and query.kind is QueryKind.MISSING_MODULE else None
    )
    scan = scan_original_traceback(source)
    if scan.invalid_number_line is not None:
        return _unavailable(IssueRef(
            "invalid_traceback_number", "utility", "error", source_id, line=scan.invalid_number_line,
        ))
    parsed = parse_python_traceback(source)
    if parsed.status is SectionStatus.ERROR:
        return _unavailable(replace(parsed.issues[0], section="utility"))
    # A dangling connector or an explicit query can still expose altered evidence.
    if scan.incomplete and not scan.dangling_connector and allowed_modules is None:
        return _unavailable(
            IssueRef("incomplete_source_traceback", "utility", "review", source_id), scan.frame_count,
        )

    frames, exceptions = _trace_records(source_id, parsed_candidate.records, scan)
    issues = list(
        _residual_issues(
            parsed,
            parsed_candidate.raw_text,
            whole_document=parsed_candidate.mapping_version == "external-bundle-v1",
        )
    )
    issues.extend(_frame_issues(source_id, scan, frames))
    issues.extend(_exception_issues(source_id, scan.exceptions, exceptions, len(frames)))
    counts = _check_exception_payloads(parsed, scan, frames, exceptions, allowed_modules, issues)
    if exceptions and scan.exceptions:
        if exceptions[-1].fields.get("exception_type") != scan.exceptions[-1].exception_type:
            issues.append(exceptions[-1].failure("traceback_terminal_exception_changed"))

    status, reasons = _verdict(parsed, scan, issues)
    compared_frames = min(scan.frame_count, len(frames))
    compared_exceptions = min(len(scan.exceptions), len(exceptions))
    return TracebackVerificationResult(
        section=SectionResult(
            "utility", status, reasons, compared_frames + compared_exceptions, len(issues),
        ),
        request_correlation_status=SectionStatus.NA,
        issues=tuple(issues),
        compared_frames=compared_frames,
        compared_exceptions=compared_exceptions,
        matched_count=counts.matched,
        missing_match_count=counts.missing,
        extra_match_count=counts.extra,
    )
