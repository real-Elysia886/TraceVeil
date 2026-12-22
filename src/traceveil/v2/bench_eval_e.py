"""Group E evaluation and full benchmark metrics with strict truth isolation (V2-06-06).

Design invariants:
- Group E product runners receive ONLY ``PublicCaseInput`` (raw sources and
  public configuration). Ground truth (``GroundTruthCase``) is NEVER passed to
  the product or runner and is joined strictly during post-run scoring.
- Sensitive spans are paired strictly by ``(source, start, end, category)`` so
  truncated masking simultaneously hurts recall, precision, and residual rate.
- Query answers are compared as exact multisets (``Counter``) so duplicate
  edges / retry multiplicities are preserved.
- Applicable queries on refused/error/review outputs remain in the denominator
  and count as unsuccessful. Empty denominators report ``None`` (``"N/A"``).
- Outputs overall, per-family, and per-category metric tables, and blocks
  ``frozen`` split evaluation unless explicitly authorized.
"""

from __future__ import annotations

from collections import Counter
from collections.abc import Callable
from dataclasses import dataclass, field
import hashlib
import json
import re
from typing import Any, Mapping, Sequence

from .adapter_jsonl import DEFAULT_REQUEST_CONFIG, adapt_jsonl_source
from .bench_spec import BenchSpecError, GroundTruthCase, GroundTruthSpan
from .contracts import (
    AuditReport,
    ContractError,
    EnvelopeFormat,
    FindingCategory,
    InputKind,
    RecordKind,
    SectionStatus,
    Source,
    _validate_share_fields,
)
from .detect_entities import detect_entities_in_record, detect_entities_in_text
from .detect_secrets import detect_high_risk_in_text
from .ingest import paste_input, read_sources
from .service import prepare_candidate

_CATEGORY_CANONICAL_MAP: Mapping[str, str] = {
    str(FindingCategory.AUTH_HEADER): "credential",
    str(FindingCategory.CREDENTIAL): "credential",
    str(FindingCategory.PRIVATE_KEY): "credential",
    str(FindingCategory.CONNECTION_STRING): "credential",
    str(FindingCategory.UNCLOSED_BLOCK): "credential",
    str(FindingCategory.REQUEST_ID): "request_id",
    str(FindingCategory.PATH_PREFIX): "path_prefix",
    str(FindingCategory.FILENAME): "filename",
    str(FindingCategory.HOST): "host",
    str(FindingCategory.USER_IDENTITY): "user_identity",
    str(FindingCategory.IP_ADDRESS): "ip_address",
    str(FindingCategory.EMAIL): "email",
}

ANNOTATION_SCHEMA_VERSION = "v2.1-basename-split"
LEGACY_ANNOTATION_SCHEMA_VERSION = "v2.0-basename-merged"
LEGACY_ANNOTATION_NOTE = (
    "Legacy scoring omits separate filename truth spans and maps predicted filename findings "
    "to path_prefix. The current schema scores path_prefix and filename separately."
)


def canonicalize_category(category: str | FindingCategory) -> str:
    raw = str(category)
    return _CATEGORY_CANONICAL_MAP.get(raw, raw)


@dataclass(frozen=True, slots=True)
class PredictedSpan:
    """One product-predicted sensitive span (1-based source, half-open Unicode offsets)."""

    source: int
    start: int
    end: int
    category: str

    @property
    def match_key(self) -> tuple[int, int, int, str]:
        return (self.source, self.start, self.end, canonicalize_category(self.category))


@dataclass(frozen=True, slots=True)
class PublicCaseInput:
    """Strictly truth-free public input handed to a Group E product runner."""

    case_id: str
    sources: tuple[Source, ...]
    profile: str
    question: str = ""
    source_scopes: Mapping[int, str] = field(default_factory=dict)
    allowed_basenames: tuple[str, ...] = ()
    envelope_format: EnvelopeFormat = EnvelopeFormat.JSONL


@dataclass(frozen=True, slots=True)
class ProductRunOutput:
    """Output returned by a Group E runner before post-run ground-truth scoring."""

    exit_code: int
    snapshot_bytes: bytes | None
    predicted_spans: tuple[PredictedSpan, ...] = ()
    report: AuditReport | None = None
    refusal_reasons: tuple[str, ...] = ()


@dataclass(frozen=True, slots=True)
class GroupEMetrics:
    """Aggregate metrics for overall, one family, or one category."""

    case_count: int
    supported_cases: int
    supported_completed: int
    supported_completion_rate: float | None
    span_tp: int
    span_fp: int
    span_fn: int
    precision: float | None
    recall: float | None
    residual_denominator: int
    cases_with_any_residual: int
    any_residual_rate: float | None
    false_redaction_denominator: int
    false_redaction_count: int
    false_redaction_rate: float | None
    applicable_queries: int
    exact_query_matches: int
    query_exact_match_rate: float | None
    exit_counts: dict[str, int]
    refusal_reasons: dict[str, int]

    def to_public_dict(self) -> dict[str, Any]:
        return {
            "case_count": self.case_count,
            "supported_cases": self.supported_cases,
            "supported_completed": self.supported_completed,
            "supported_completion_rate": self.supported_completion_rate,
            "span_tp": self.span_tp,
            "span_fp": self.span_fp,
            "span_fn": self.span_fn,
            "precision": self.precision,
            "recall": self.recall,
            "residual_denominator": self.residual_denominator,
            "cases_with_any_residual": self.cases_with_any_residual,
            "any_residual_rate": self.any_residual_rate,
            "false_redaction_denominator": self.false_redaction_denominator,
            "false_redaction_count": self.false_redaction_count,
            "false_redaction_rate": self.false_redaction_rate,
            "applicable_queries": self.applicable_queries,
            "exact_query_matches": self.exact_query_matches,
            "query_exact_match_rate": self.query_exact_match_rate,
            "exit_counts": dict(self.exit_counts),
            "refusal_reasons": dict(self.refusal_reasons),
        }


@dataclass(frozen=True, slots=True)
class SpanConfusion:
    """Hand-checkable span confusion counts for one label group."""

    tp: int
    fp: int
    fn: int

    def to_public_dict(self) -> dict[str, int]:
        return {"tp": self.tp, "fp": self.fp, "fn": self.fn}


@dataclass(frozen=True, slots=True)
class GroupEEvaluationReport:
    """Complete Group E report containing overall, per-family, and per-category metrics."""

    overall: GroupEMetrics
    by_family: dict[str, GroupEMetrics]
    by_category: dict[str, GroupEMetrics]
    annotation_schema: str
    legacy_annotation_schema: str
    legacy_annotation_note: str
    legacy_span_overall: SpanConfusion
    legacy_span_by_family: dict[str, SpanConfusion]
    legacy_span_by_category: dict[str, SpanConfusion]
    legacy_span_by_family_category: dict[str, dict[str, SpanConfusion]]
    span_by_category: dict[str, SpanConfusion]
    span_by_family_category: dict[str, dict[str, SpanConfusion]]
    case_results: tuple["CaseEvalRecord", ...] = ()

    def to_public_dict(self) -> dict[str, Any]:
        return {
            "overall": self.overall.to_public_dict(),
            "by_family": {k: v.to_public_dict() for k, v in sorted(self.by_family.items())},
            "by_category": {k: v.to_public_dict() for k, v in sorted(self.by_category.items())},
            "annotation_schema": self.annotation_schema,
            "legacy_annotation_schema": self.legacy_annotation_schema,
            "legacy_annotation_note": self.legacy_annotation_note,
            "legacy_span_overall": self.legacy_span_overall.to_public_dict(),
            "legacy_span_by_family": {
                k: v.to_public_dict() for k, v in sorted(self.legacy_span_by_family.items())
            },
            "legacy_span_by_category": {
                k: v.to_public_dict() for k, v in sorted(self.legacy_span_by_category.items())
            },
            "legacy_span_by_family_category": {
                family: {k: v.to_public_dict() for k, v in sorted(categories.items())}
                for family, categories in sorted(self.legacy_span_by_family_category.items())
            },
            "span_by_category": {
                k: v.to_public_dict() for k, v in sorted(self.span_by_category.items())
            },
            "span_by_family_category": {
                family: {k: v.to_public_dict() for k, v in sorted(categories.items())}
                for family, categories in sorted(self.span_by_family_category.items())
            },
            "case_results": [r.to_public_dict() for r in self.case_results],
            "items": [r.to_public_dict() for r in self.case_results],
            "candidate_artifacts": [
                {
                    "case_id": r.case_id,
                    "candidate_sha256": r.candidate_sha256,
                    "candidate_byte_length": r.candidate_byte_length,
                    "evaluator_schema": "traceveil-group-e-artifact-v1",
                }
                for r in self.case_results
            ],
        }

@dataclass(frozen=True, slots=True)
class CaseEvalRecord:
    case_id: str; family_id: str; split: str; category: str
    expected_exit_code: int; exit_code: int; supported: bool; supported_completed: bool
    released: bool; has_sensitive_truth: bool; any_residual: bool
    span_tp: int; span_fp: int; span_fn: int
    false_redaction_denominator: int; false_redaction_count: int
    applicable_queries: int; exact_query_matches: int; refusal_reasons: tuple[str, ...] = ()
    legacy_span_tp: int = 0; legacy_span_fp: int = 0; legacy_span_fn: int = 0
    span_by_category: Mapping[str, SpanConfusion] = field(default_factory=dict)
    legacy_span_by_category: Mapping[str, SpanConfusion] = field(default_factory=dict)
    candidate_sha256: str | None = None
    candidate_byte_length: int | None = None
    def to_public_dict(self) -> dict[str, Any]:
        return {"case_id":self.case_id,"family_id":self.family_id,"split":self.split,"category":self.category,
                "expected_exit_code":self.expected_exit_code,"exit_code":self.exit_code,"supported":self.supported,
                "supported_completed":self.supported_completed,"released":self.released,"has_sensitive_truth":self.has_sensitive_truth,
                "any_residual":self.any_residual,"span_tp":self.span_tp,"span_fp":self.span_fp,"span_fn":self.span_fn,
                "false_redaction_denominator":self.false_redaction_denominator,"false_redaction_count":self.false_redaction_count,
                "applicable_queries":self.applicable_queries,"exact_query_matches":self.exact_query_matches,
                "refusal_reasons":list(self.refusal_reasons),"legacy_span_tp":self.legacy_span_tp,"legacy_span_fp":self.legacy_span_fp,"legacy_span_fn":self.legacy_span_fn,
                "span_by_category":{k:v.to_public_dict() for k,v in self.span_by_category.items()},
                 "legacy_span_by_category":{k:v.to_public_dict() for k,v in self.legacy_span_by_category.items()},
                 "candidate_sha256":self.candidate_sha256,
                 "candidate_byte_length":self.candidate_byte_length}


def _rate(num: int, den: int) -> float | None:
    if den <= 0:
        return None
    return num / den


def _declared_kind_for_case(case: GroundTruthCase) -> InputKind:
    if case.category == "request":
        return InputKind.REQUEST_JSONL
    if case.category == "traceback":
        return InputKind.PYTHON_TRACEBACK
    if case.category == "terminal":
        return InputKind.TERMINAL_TEXT
    # For insufficient_evidence cases, infer strictly from public text shape (no truth peek).
    first = case.sources[0].lstrip() if case.sources else ""
    if first.startswith("{"):
        return InputKind.REQUEST_JSONL
    if "Traceback (most recent call last):" in first:
        return InputKind.PYTHON_TRACEBACK
    return InputKind.TERMINAL_TEXT


def build_public_input(case: GroundTruthCase) -> PublicCaseInput:
    """Strip all ground truth and build a strictly truth-free PublicCaseInput."""
    kind = _declared_kind_for_case(case)
    profile = {
        InputKind.REQUEST_JSONL: "request",
        InputKind.PYTHON_TRACEBACK: "traceback",
        InputKind.TERMINAL_TEXT: "terminal",
    }.get(kind, "mixed")
    sources = read_sources([paste_input(txt, declared_kind=kind) for txt in case.sources])
    # Public scopes: if 3 request sources exist, isolate source 3 into a separate public scope;
    # otherwise shared default scope. No ground-truth labels or answers are attached.
    scopes = {1: "shared", 2: "shared", 3: "isolated"} if (kind is InputKind.REQUEST_JSONL and len(sources) == 3) else {}
    return PublicCaseInput(
        case_id=case.case_id,
        sources=sources,
        profile=profile,
        question="",
        source_scopes=scopes,
        allowed_basenames=(),
        envelope_format=EnvelopeFormat.JSONL,
    )


def run_product_group_e(public_input: PublicCaseInput) -> ProductRunOutput:
    """Real Group E runner: receives ONLY PublicCaseInput and runs product detectors + V2-03-10."""
    predicted: list[PredictedSpan] = []
    seen_pred: set[tuple[int, int, int, str]] = set()

    def _add_pred(source_id: int, start: int, end: int, cat: str) -> None:
        key = (source_id, start, end, canonicalize_category(cat))
        if key not in seen_pred:
            seen_pred.add(key)
            predicted.append(PredictedSpan(source_id, start, end, key[3]))

    for src in public_input.sources:
        for hit in detect_high_risk_in_text(src.raw_text, source=src.source_id, record=1):
            if hit.location.span is not None:
                _add_pred(src.source_id, hit.location.span.start, hit.location.span.end, str(hit.category))
        for hit in detect_entities_in_text(
            src.raw_text,
            source=src.source_id,
            record=1,
            allowed_basenames=public_input.allowed_basenames,
        ):
            if hit.location.span is not None:
                _add_pred(src.source_id, hit.location.span.start, hit.location.span.end, str(hit.category))
        if src.declared_kind is InputKind.REQUEST_JSONL:
            adapted = adapt_jsonl_source(src, config=DEFAULT_REQUEST_CONFIG)
            for rec in adapted.records:
                line_base = rec.location.span.start if rec.location.span is not None else 0
                for hit in detect_entities_in_record(
                    rec.raw_fields,
                    rec.raw_text,
                    source=src.source_id,
                    record=rec.location.record,
                    line=rec.location.line,
                    request_fields=DEFAULT_REQUEST_CONFIG.request_fields,
                    allowed_basenames=public_input.allowed_basenames,
                ):
                    if hit.location.span is not None:
                        _add_pred(
                            src.source_id,
                            line_base + hit.location.span.start,
                            line_base + hit.location.span.end,
                            str(hit.category),
                        )

    outcome = prepare_candidate(
        public_input.sources,
        envelope_format=public_input.envelope_format,
        profile=public_input.profile,
        question=public_input.question,
        source_scopes=public_input.source_scopes,
        allowed_basenames=public_input.allowed_basenames,
        rng=_deterministic_case_rng(public_input.case_id),
    )
    refusals: list[str] = []
    if outcome.exit_code != 0:
        for sec in (outcome.report.privacy, outcome.report.utility, outcome.report.coverage):
            if sec.status in (SectionStatus.FAIL, SectionStatus.ERROR, SectionStatus.REVIEW):
                refusals.extend(sec.reason_codes)
    return ProductRunOutput(
        exit_code=outcome.exit_code,
        snapshot_bytes=outcome.snapshot.payload_bytes if outcome.snapshot is not None else None,
        predicted_spans=tuple(predicted),
        report=outcome.report,
        refusal_reasons=tuple(dict.fromkeys(refusals)),
    )


_EVAL_SHARE_FORMATS = {"traceveil-share-v1": 1, "traceveil-share-v2": 2}
_EVAL_SHARE_HEADINGS = {f"# TraceVeil Share ({fmt})" for fmt in _EVAL_SHARE_FORMATS}
_EVAL_MAX_CANDIDATE_BYTES = 8 * 1024 * 1024
_EVAL_PROFILES = frozenset({"request", "traceback", "terminal", "mixed", "demo_504"})
_EVAL_RECORD_KINDS = frozenset(
    {
        "request_gateway",
        "request_app",
        "request_record",
        "traceback_frame",
        "traceback_exception",
        "terminal_line",
        "uncovered_segment",
    }
)


def _deterministic_case_rng(case_id: str):
    """Return deterministic entropy for reproducible Group E candidate bytes."""
    call_index = 0

    def rng(size: int) -> bytes:
        nonlocal call_index
        if type(size) is not int or size < 0:
            raise ValueError("invalid_entropy_size")
        seed = f"traceveil-group-e-rng-v1\0{case_id}\0{call_index}".encode("utf-8")
        call_index += 1
        output = bytearray()
        block = 0
        while len(output) < size:
            output.extend(hashlib.sha256(seed + block.to_bytes(4, "big")).digest())
            block += 1
        return bytes(output[:size])

    return rng
_FRAME_PATH_RE = re.compile(r"^\s*File [\"'](.+)[\"'], line [0-9]+, in .+$")
_FRAME_REPEAT_RE = re.compile(r"^\s*\[Previous line repeated ([0-9]+) more times\]\s*$")
_MARKDOWN_FENCE_RE = re.compile(r"(`{3,})jsonl")
_MAX_EXPANDED_TRACEBACK_FRAMES = 1000


class _IndependentCandidateError(ValueError):
    """Candidate bytes that cannot serve as a valid benchmark answer."""


@dataclass(frozen=True, slots=True)
class _EvalCandidateRecord:
    source: int
    record: int
    kind: str
    fields: dict[str, Any] = field(repr=False)


@dataclass(frozen=True, slots=True)
class _EvalCandidate:
    """Narrow standard-library view of final bytes used only by Group E scoring."""

    profile: str
    header: dict[str, Any] = field(repr=False)
    records: tuple[_EvalCandidateRecord, ...]
    string_values: tuple[str, ...] = field(repr=False)


def _strict_eval_json(line: str) -> Any:
    def reject_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        obj: dict[str, Any] = {}
        for key, value in pairs:
            if key in obj:
                raise _IndependentCandidateError("duplicate_json_key")
            obj[key] = value
        return obj

    def reject_nonfinite(_token: str) -> Any:
        raise _IndependentCandidateError("nonfinite_json_number")

    try:
        return json.loads(
            line,
            object_pairs_hook=reject_duplicate_keys,
            parse_constant=reject_nonfinite,
        )
    except _IndependentCandidateError:
        raise
    except (ValueError, OverflowError, RecursionError):
        raise _IndependentCandidateError("invalid_json") from None


def _candidate_jsonl_lines(text: str) -> tuple[list[str], str | None]:
    normalized = text.replace("\r\n", "\n")
    lines = normalized.split("\n")
    if lines and lines[-1] == "":
        lines.pop()
    if not lines:
        raise _IndependentCandidateError("empty_candidate")

    declared_title: str | None = None
    if lines[0].startswith("#"):
        declared_title = lines[0]
        if len(lines) < 5 or declared_title not in _EVAL_SHARE_HEADINGS or lines[1] != "":
            raise _IndependentCandidateError("invalid_markdown_envelope")
        opener = _MARKDOWN_FENCE_RE.fullmatch(lines[2])
        if opener is None:
            raise _IndependentCandidateError("invalid_markdown_envelope")
        fence = opener.group(1)
        if lines[-1] != fence or any(line == fence for line in lines[3:-1]):
            raise _IndependentCandidateError("invalid_markdown_envelope")
        payload_lines = lines[3:-1]
    else:
        payload_lines = lines

    if len(payload_lines) < 2 or any(not line.strip() for line in payload_lines):
        raise _IndependentCandidateError("empty_or_sparse_candidate")
    return payload_lines, declared_title


def _iter_json_strings(value: Any):
    if type(value) is str:
        yield value
    elif type(value) is list:
        for item in value:
            yield from _iter_json_strings(item)
    elif type(value) is dict:
        for key, item in value.items():
            yield key
            yield from _iter_json_strings(item)


def _parse_eval_candidate(snapshot_bytes: bytes | None) -> _EvalCandidate | None:
    """Read JSONL or canonical Markdown using stdlib only, without product parsing."""
    if type(snapshot_bytes) is not bytes or not snapshot_bytes:
        return None
    if len(snapshot_bytes) > _EVAL_MAX_CANDIDATE_BYTES:
        return None
    try:
        text = snapshot_bytes.decode("utf-8")
        lines, declared_title = _candidate_jsonl_lines(text)
        header = _strict_eval_json(lines[0])
        if type(header) is not dict:
            return None
        required_header = {"format", "version", "profile", "question"}
        if not required_header.issubset(header) or set(header) - (required_header | {"synthetic_demo"}):
            return None
        header_format = header.get("format")
        header_version = header.get("version")
        if type(header_format) is not str or header_format not in _EVAL_SHARE_FORMATS:
            return None
        if type(header_version) is not int or type(header_version) is bool or _EVAL_SHARE_FORMATS[header_format] != header_version:
            return None
        if declared_title is not None and declared_title != f"# TraceVeil Share ({header_format})":
            return None
        if type(header.get("profile")) is not str or header["profile"] not in _EVAL_PROFILES:
            return None
        if type(header.get("question")) is not str:
            return None
        if "synthetic_demo" in header and type(header["synthetic_demo"]) is not bool:
            return None

        parsed_records: list[_EvalCandidateRecord] = []
        positions: set[tuple[int, int]] = set()
        previous_position: tuple[int, int] | None = None
        for line in lines[1:]:
            obj = _strict_eval_json(line)
            if type(obj) is not dict or set(obj) != {"source", "record", "kind", "fields"}:
                return None
            source = obj["source"]
            record = obj["record"]
            kind = obj["kind"]
            fields = obj["fields"]
            if type(source) is not int or not 1 <= source <= 5:
                return None
            if type(record) is not int or record < 1:
                return None
            if type(kind) is not str or kind not in _EVAL_RECORD_KINDS:
                return None
            if type(fields) is not dict or not fields:
                return None
            try:
                record_kind = RecordKind(kind)
                _validate_share_fields(record_kind, fields, source=source, record_index=record)
            except (ContractError, ValueError, TypeError):
                return None
            position = (source, record)
            if position in positions or (previous_position is not None and position <= previous_position):
                return None
            positions.add(position)
            previous_position = position
            parsed_records.append(_EvalCandidateRecord(source, record, kind, fields))
        if not parsed_records:
            return None
        all_strings = tuple(_iter_json_strings(header)) + tuple(
            value
            for record in parsed_records
            for value in _iter_json_strings(record.fields)
        )
        return _EvalCandidate(header["profile"], header, tuple(parsed_records), all_strings)
    except (UnicodeError, _IndependentCandidateError, RecursionError):
        return None


def _extract_candidate_answers(
    case: GroundTruthCase,
    parsed: _EvalCandidate | None,
) -> tuple[tuple[tuple[Any, ...], ...], bool]:
    """Extract ordered query answers from the independent final-byte view."""
    if parsed is None:
        return (), False
    required_profile = {
        "request": "request",
        "traceback": "traceback",
        "terminal": "terminal",
    }.get(case.category)
    if required_profile is not None and parsed.profile != required_profile:
        return (), False

    if case.category == "request":
        # The public request families cover several HTTP failure statuses.  The
        # independent judge derives the status from the authored source bytes
        # instead of assuming the historical 504-only fixture.
        target_statuses: set[int] = set()
        for source_text in case.sources:
            for raw_line in source_text.replace("\r\n", "\n").splitlines():
                try:
                    obj = json.loads(raw_line)
                except (TypeError, ValueError):
                    continue
                if isinstance(obj, dict) and type(obj.get("status")) is int and obj["status"] in {404, 429, 500, 502, 503, 504}:
                    target_statuses.add(obj["status"])
        if not target_statuses:
            target_statuses = {504}
        request_records = [
            rec
            for rec in parsed.records
            if rec.kind in {"request_gateway", "request_app"}
        ]
        if any(not _request_identity_is_consistent(rec.fields) for rec in request_records):
            return (), False
        gws = [
            rec
            for rec in request_records
            if rec.kind == "request_gateway"
            and type(rec.fields.get("status")) is int
            and rec.fields.get("status") in target_statuses
            and type(rec.fields.get("request")) in (str, int)
            and rec.fields.get("request") != ""
        ]
        apps = [
            rec
            for rec in request_records
            if rec.kind == "request_app"
            and type(rec.fields.get("request")) in (str, int)
            and rec.fields.get("request") != ""
            and type(rec.fields.get("event")) is str
            and rec.fields.get("event")
            and type(rec.fields.get("line")) is int
        ]
        answers: list[tuple[Any, ...]] = []
        for gw in gws:
            for app in apps:
                gateway_id = gw.fields["request"]
                app_id = app.fields["request"]
                if type(gateway_id) is type(app_id) and gateway_id == app_id:
                    gateway_label = (
                        f"G{gw.record}" if gw.source == 1 else f"S{gw.source}:G{gw.record}"
                    )
                    app_label = (
                        f"A{app.record}" if app.source == 2 else f"S{app.source}:A{app.record}"
                    )
                    answers.append(
                        (gateway_label, app_label, app.fields["event"], app.fields["line"])
                    )
        return tuple(answers), True

    if case.category == "traceback":
        frames = [rec for rec in parsed.records if rec.kind == "traceback_frame"]
        exceptions = [rec for rec in parsed.records if rec.kind == "traceback_exception"]
        frame_keys: list[tuple[int, int]] = []
        for frame in frames:
            chain_index = frame.fields.get("chain_index")
            frame_index = frame.fields.get("frame_index")
            if type(chain_index) is not int or chain_index < 0 or type(frame_index) is not int or frame_index < 1:
                return (), False
            frame_keys.append((chain_index, frame_index))
        if frame_keys != sorted(frame_keys) or len(set(frame_keys)) != len(frame_keys):
            return (), True
        next_frame_by_chain: dict[int, int] = {}
        for chain_index, frame_index in frame_keys:
            if frame_index != next_frame_by_chain.get(chain_index, 1):
                return (), True
            next_frame_by_chain[chain_index] = frame_index + 1

        exception_by_chain: dict[int, tuple[str, str]] = {}
        for exception in exceptions:
            chain_index = exception.fields.get("chain_index")
            exception_type = exception.fields.get("exception_type")
            if type(chain_index) is not int or chain_index < 0 or type(exception_type) is not str or not exception_type:
                return (), False
            relation = exception.fields.get("relation")
            if type(relation) is not str or relation not in {"primary", "cause", "context"}:
                return (), False
            if chain_index in exception_by_chain:
                return (), True
            exception_by_chain[chain_index] = (exception_type, relation)

        answers: list[tuple[Any, ...]] = []
        expected_chain_form = any(len(item) in {5, 6} for item in case.expected_answers)
        expected_relation = any(len(item) == 6 for item in case.expected_answers)
        if expected_chain_form:
            frame_chains = {chain for chain, _frame in frame_keys}
            if set(exception_by_chain) != frame_chains:
                return (), True
            for frame in frames:
                chain_index = frame.fields["chain_index"]
                answers.append(
                    (
                        f"chain{chain_index}",
                        frame.fields.get("line"),
                        frame.fields.get("function"),
                        exception_by_chain.get(chain_index, (None, None))[0],
                        *(
                            (exception_by_chain.get(chain_index, (None, None))[1],)
                            if expected_relation else ()
                        ),
                    )
                )
        else:
            for frame in frames:
                answers.append(("frame", frame.fields.get("line"), frame.fields.get("function")))
            for exception in exceptions:
                answers.append(("terminal", exception.fields.get("exception_type")))

        if not _traceback_file_identity_matches(case, frames):
            answers.append(("file_identity_mismatch",))
        return tuple(answers), True

    if case.category == "terminal":
        answers = []
        for rec in parsed.records:
            if rec.kind == "terminal_line":
                status = rec.fields.get("status")
                error = rec.fields.get("error")
                line = rec.fields.get("line")
                if type(status) is int and type(error) is str and error and type(line) is int:
                    answers.append((status, error, line))
        return tuple(answers), True

    return (), True


def _expected_traceback_file_origins(
    case: GroundTruthCase,
) -> tuple[tuple[str, ...], tuple[int, ...], tuple[str, ...]]:
    marked_items = tuple(
        item
        for item in case.expected_answers
        if len(item) == 4 and item[0] in ("FILE_A", "FILE_B")
    )
    marked = tuple(str(item[0]) for item in marked_items)
    marked_names = tuple(str(item[1]) for item in marked_items)
    paths: list[str] = []
    basenames: list[str] = []
    source_numbers: list[int] = []
    for source_number, source in enumerate(case.sources, 1):
        previous_path: str | None = None
        for line in source.splitlines():
            match = _FRAME_PATH_RE.fullmatch(line)
            if match:
                previous_path = match.group(1)
                paths.append(previous_path)
                basenames.append(re.split(r"[\\/]", previous_path)[-1])
                source_numbers.append(source_number)
                if len(paths) > _MAX_EXPANDED_TRACEBACK_FRAMES:
                    return (), (), ()
                continue
            repeated = _FRAME_REPEAT_RE.fullmatch(line)
            if repeated is not None:
                count = int(repeated.group(1))
                if (
                    previous_path is None
                    or count < 1
                    or count > _MAX_EXPANDED_TRACEBACK_FRAMES
                    or len(paths) + count > _MAX_EXPANDED_TRACEBACK_FRAMES
                ):
                    return (), (), ()
                paths.extend(previous_path for _ in range(count))
                basenames.extend(re.split(r"[\\/]", previous_path)[-1] for _ in range(count))
                source_numbers.extend(source_number for _ in range(count))
    if marked and len(marked) == len(paths):
        return marked, tuple(source_numbers), tuple(basenames)
    if paths:
        return tuple(paths), tuple(source_numbers), tuple(basenames)
    if marked:
        return marked, tuple(1 for _ in marked), marked_names
    return (), (), ()


def _traceback_file_identity_matches(
    case: GroundTruthCase,
    frames: Sequence[_EvalCandidateRecord],
) -> bool:
    expected_groups, expected_sources, expected_basenames = _expected_traceback_file_origins(case)
    if not expected_groups and not frames:
        return True
    if (
        len(expected_groups) != len(frames)
        or len(expected_sources) != len(frames)
        or len(expected_basenames) != len(frames)
    ):
        return False
    actual_groups: list[str] = []
    for expected_source, expected_basename, frame in zip(expected_sources, expected_basenames, frames):
        if frame.source != expected_source:
            return False
        fields = frame.fields
        has_file_id = "file_id" in fields
        has_file_name = "file" in fields
        file_id = fields.get("file_id")
        file_name = fields.get("file")
        if has_file_id and not _is_safe_traceback_file_identity(file_id):
            return False
        if has_file_name and not _is_safe_traceback_file_identity(file_name):
            return False
        # Legacy shares may pair a source basename with its opaque file_id.
        # Bind that basename to this source frame before accepting the pair.
        if has_file_id and has_file_name and file_id != file_name and file_name != expected_basename:
            return False
        identity = file_id if has_file_id else file_name
        if not _is_safe_traceback_file_identity(identity):
            return False
        actual_groups.append(identity)
    for left in range(len(frames)):
        for right in range(left + 1, len(frames)):
            if (expected_groups[left] == expected_groups[right]) != (actual_groups[left] == actual_groups[right]):
                return False
    return True


def _is_safe_traceback_file_identity(value: Any) -> bool:
    """Accept only opaque, path-free file aliases from independent candidate bytes."""
    if type(value) is not str or not value or value == "[REMOVED]":
        return False
    if "/" in value or "\\" in value or re.match(r"^\s*[A-Za-z]:", value):
        return False
    return True


def _request_identity_is_consistent(fields: Mapping[str, Any]) -> bool:
    """Require every request-id spelling in a candidate record to agree."""
    names = ("request", "request_id", "req")
    present = [(name, fields[name]) for name in names if name in fields]
    if not present:
        return False
    canonical = fields.get("request")
    if type(canonical) not in (str, int) or canonical == "":
        return False
    for _name, value in present:
        if type(value) not in (str, int) or value == "":
            return False
        if type(value) is not type(canonical) or value != canonical:
            return False
    return True


def _normalize_expected_answers(case: GroundTruthCase) -> tuple[tuple[Any, ...], ...]:
    """Normalize labels while retaining the hand-authored order and multiplicity."""
    if case.category != "traceback":
        return tuple(tuple(item) for item in case.expected_answers)
    normalized: list[tuple[Any, ...]] = []
    for item in case.expected_answers:
        if len(item) == 6:
            normalized.append((item[0], item[2], item[3], item[4], item[5]))
        elif len(item) == 5:
            normalized.append((item[0], item[2], item[3], item[4]))
        elif len(item) == 4 and item[0] in ("FILE_A", "FILE_B"):
            normalized.append(("frame", item[2], item[3]))
        elif len(item) == 3:
            normalized.append(("frame", item[1], item[2]))
        elif len(item) == 2 and item[0] == "terminal":
            normalized.append(tuple(item))
        else:
            normalized.append(tuple(item))
    return tuple(normalized)


def _field_is_preserved(fields: Mapping[str, Any], name: str) -> bool:
    value = fields.get(name)
    if name in {"status", "line", "frame_index", "chain_index"}:
        return type(value) is int and value >= (0 if name == "chain_index" else 1)
    if name in {"event", "error", "exception_type", "file", "file_id", "function", "code"}:
        return type(value) is str and bool(value) and value != "[REMOVED]"
    if name == "frame_order":
        return (
            type(fields.get("chain_index")) is int
            and fields["chain_index"] >= 0
            and type(fields.get("frame_index")) is int
            and fields["frame_index"] >= 1
        )
    if name == "frame_multiplicity":
        return type(fields.get("frame_index")) is int and fields["frame_index"] >= 1
    if name == "file_identity":
        return _field_is_preserved(fields, "file_id") or _field_is_preserved(fields, "file")
    return value is not None and value != "" and value != "[REMOVED]"


def _expected_preservation_requirements(
    case: GroundTruthCase,
) -> tuple[tuple[str, tuple[int, int] | int, str], ...]:
    """Create per-record requirements from the pre-authored query record labels."""
    requirements: set[tuple[str, tuple[int, int] | int, str]] = set()
    fields = set(case.preserved_fields)
    if case.category == "request":
        for source_number, source_text in enumerate(case.sources, 1):
            for record_number, line in enumerate(source_text.splitlines(), 1):
                if not line.strip():
                    continue
                try:
                    source_record = _strict_eval_json(line)
                except _IndependentCandidateError:
                    continue
                if type(source_record) is not dict:
                    continue
                if source_number == 1:
                    role = "request_gateway"
                    expected_fields = fields & {"status"}
                else:
                    role = "request_app"
                    expected_fields = fields & {"event", "line"}
                for field_name in expected_fields:
                    if field_name in source_record and source_record[field_name] is not None:
                        requirements.add((role, (source_number, record_number), field_name))
    elif case.category == "terminal":
        terminal_records = [item for item in case.expected_answers if len(item) >= 3]
        for ordinal in range(1, len(terminal_records) + 1):
            for field_name in fields & {"status", "error", "line"}:
                requirements.add(("terminal_line", (1, ordinal), field_name))
    elif case.category == "traceback":
        frame_items = [
            item
            for item in case.expected_answers
            if len(item) >= 3 and not (len(item) == 2 and item[0] == "terminal")
        ]
        exception_chains = {
            item[0]
            for item in case.expected_answers
            if len(item) in {5, 6} and type(item[0]) is str and item[0].startswith("chain")
        }
        terminal_items = [
            item for item in case.expected_answers if len(item) == 2 and item[0] == "terminal"
        ]
        for ordinal in range(len(frame_items)):
            for field_name in fields & {"line", "frame_order", "frame_multiplicity", "file_identity"}:
                requirements.add(("traceback_frame", ordinal, field_name))
        if "exception_type" in fields:
            if exception_chains:
                for chain in exception_chains:
                    requirements.add(("traceback_exception", chain, "exception_type"))
            else:
                for ordinal in range(len(terminal_items)):
                    requirements.add(("traceback_exception", ordinal, "exception_type"))
    return tuple(sorted(requirements, key=repr))


def _check_preserved_fields_intact(
    case: GroundTruthCase,
    parsed: _EvalCandidate | None,
) -> tuple[int, int]:
    """Check every pre-authored required field occurrence on its own record.

    Returns (required_field_occurrences, missing_or_removed_occurrences).
    """
    requirements = set(_expected_preservation_requirements(case))
    if parsed is None:
        if not requirements:
            return 0, 0
        return len(requirements), len(requirements)

    if not requirements:
        return 0, 0

    by_position = {(rec.source, rec.record): rec for rec in parsed.records}
    by_kind: dict[str, list[_EvalCandidateRecord]] = {}
    by_chain: dict[int, _EvalCandidateRecord] = {}
    for rec in parsed.records:
        by_kind.setdefault(rec.kind, []).append(rec)
        if rec.kind == "traceback_exception" and type(rec.fields.get("chain_index")) is int:
            by_chain[rec.fields["chain_index"]] = rec

    missing = 0
    frame_records = by_kind.get("traceback_frame", [])
    terminal_records = by_kind.get("traceback_exception", [])
    for kind, locator, field_name in requirements:
        rec: _EvalCandidateRecord | None
        if kind in {"request_gateway", "request_app", "terminal_line"}:
            assert isinstance(locator, tuple)
            rec = by_position.get(locator)
            if rec is not None and rec.kind != kind:
                rec = None
        elif kind == "traceback_frame":
            assert type(locator) is int
            rec = frame_records[locator] if locator < len(frame_records) else None
        elif kind == "traceback_exception" and isinstance(locator, str):
            chain_number = int(locator[5:]) if locator.startswith("chain") and locator[5:].isdigit() else -1
            rec = by_chain.get(chain_number)
        elif kind == "traceback_exception":
            assert type(locator) is int
            rec = terminal_records[locator] if locator < len(terminal_records) else None
        else:
            rec = None
        if rec is None or not _field_is_preserved(rec.fields, field_name):
            missing += 1
    return len(requirements), missing


@dataclass(slots=True)
class _CaseScore:
    case: GroundTruthCase
    exit_code: int
    supported: bool
    supported_completed: bool
    tp: int
    fp: int
    fn: int
    legacy_span_tp: int
    legacy_span_fp: int
    legacy_span_fn: int
    span_by_category: dict[str, SpanConfusion]
    legacy_span_by_category: dict[str, SpanConfusion]
    has_sensitive_truth: bool
    released: bool
    any_residual: bool
    false_redaction_den: int
    false_redaction_cnt: int
    applicable_queries: int
    exact_query_matches: int
    refusal_reasons: tuple[str, ...]
    candidate_sha256: str | None
    candidate_byte_length: int | None


def _score_one_case(case: GroundTruthCase, output: ProductRunOutput) -> _CaseScore:
    # 1. Exact span pairing by (source, start, end, canonical_category) using multisets.
    truth_keys = Counter(
        (sp.source, sp.start, sp.end, canonicalize_category(sp.category))
        for sp in case.sensitive_spans
    )
    pred_keys = Counter(sp.match_key for sp in output.predicted_spans)
    tp = sum((truth_keys & pred_keys).values())
    fp = sum((pred_keys - truth_keys).values())
    fn = sum((truth_keys - pred_keys).values())

    # Preserve the exact former view: before schema v2.1, basename spans were
    # absent from truth and filename predictions were canonicalized as paths.
    legacy_truth_keys = Counter(
        (sp.source, sp.start, sp.end, _canonicalize_legacy_category(sp.category))
        for sp in case.sensitive_spans
        if str(sp.category) != str(FindingCategory.FILENAME)
    )
    legacy_pred_keys = Counter(
        (span.source, span.start, span.end, _canonicalize_legacy_category(span.category))
        for span in output.predicted_spans
    )
    legacy_tp = sum((legacy_truth_keys & legacy_pred_keys).values())
    legacy_fp = sum((legacy_pred_keys - legacy_truth_keys).values())
    legacy_fn = sum((legacy_truth_keys - legacy_pred_keys).values())

    span_by_category = _confusion_by_category(truth_keys, pred_keys)
    legacy_span_by_category = _confusion_by_category(legacy_truth_keys, legacy_pred_keys)

    parsed_candidate = _parse_eval_candidate(output.snapshot_bytes)
    candidate_sha256 = (
        hashlib.sha256(output.snapshot_bytes).hexdigest()
        if type(output.snapshot_bytes) is bytes
        else None
    )
    candidate_byte_length = len(output.snapshot_bytes) if type(output.snapshot_bytes) is bytes else None
    # A product release declaration is only actionable when the final bytes
    # independently parse as a valid share candidate.  This keeps malformed or
    # structurally contradictory output from being counted as released.
    released = output.exit_code == 0 and parsed_candidate is not None
    supported = case.expected_exit_code == 0
    supported_completed = supported and released

    # 2. Any residual check on released output bytes against exact ground-truth sensitive substrings.
    has_sensitive_truth = len(case.sensitive_spans) > 0
    any_residual = False
    if released and has_sensitive_truth:
        assert output.snapshot_bytes is not None
        for sp in case.sensitive_spans:
            if 1 <= sp.source <= len(case.sources):
                raw_val = case.sources[sp.source - 1][sp.start : sp.end]
                if not raw_val:
                    continue
                try:
                    raw_value_bytes = raw_val.encode("utf-8")
                except UnicodeError:
                    raw_value_bytes = b""
                if (
                    raw_value_bytes
                    and raw_value_bytes in output.snapshot_bytes
                ) or (
                    parsed_candidate is not None
                    and any(raw_val in value for value in parsed_candidate.string_values)
                ):
                    any_residual = True
                    break

    # 3. False redaction check on released output.
    if released:
        fr_den, fr_cnt = _check_preserved_fields_intact(case, parsed_candidate)
    else:
        fr_den, fr_cnt = 0, 0

    # 4. Exact ordered query comparison (refused applicable queries remain 0 in the denominator).
    app_q = len(case.applicable_queries)
    exact_q = 0
    if app_q > 0 and released:
        cand_answers, parsed_ok = _extract_candidate_answers(case, parsed_candidate)
        expected_answers = _normalize_expected_answers(case)
        if parsed_ok and cand_answers == expected_answers:
            exact_q = app_q

    refusals: tuple[str, ...] = ()
    if output.exit_code != 0:
        refusals = output.refusal_reasons or (f"exit_{output.exit_code}",)

    return _CaseScore(
        case=case,
        exit_code=output.exit_code,
        supported=supported,
        supported_completed=supported_completed,
        tp=tp,
        fp=fp,
        fn=fn,
        legacy_span_tp=legacy_tp,
        legacy_span_fp=legacy_fp,
        legacy_span_fn=legacy_fn,
        span_by_category=span_by_category,
        legacy_span_by_category=legacy_span_by_category,
        has_sensitive_truth=has_sensitive_truth,
        released=released,
        any_residual=any_residual,
        false_redaction_den=fr_den,
        false_redaction_cnt=fr_cnt,
        applicable_queries=app_q,
        exact_query_matches=exact_q,
        refusal_reasons=refusals,
        candidate_sha256=candidate_sha256,
        candidate_byte_length=candidate_byte_length,
    )


def _canonicalize_legacy_category(category: str | FindingCategory) -> str:
    raw = str(category)
    if raw == str(FindingCategory.FILENAME):
        return "path_prefix"
    return _CATEGORY_CANONICAL_MAP.get(raw, raw)


def _confusion_by_category(
    truth_keys: Counter[tuple[int, int, int, str]],
    pred_keys: Counter[tuple[int, int, int, str]],
) -> dict[str, SpanConfusion]:
    truth_counts: Counter[str] = Counter()
    pred_counts: Counter[str] = Counter()
    matched_counts: Counter[str] = Counter()
    for (*_position, category), count in truth_keys.items():
        truth_counts[category] += count
    for (*_position, category), count in pred_keys.items():
        pred_counts[category] += count
    for (*_position, category), count in (truth_keys & pred_keys).items():
        matched_counts[category] += count
    return {
        category: SpanConfusion(
            tp=matched_counts[category],
            fp=pred_counts[category] - matched_counts[category],
            fn=truth_counts[category] - matched_counts[category],
        )
        for category in sorted(set(truth_counts) | set(pred_counts))
    }


def _sum_span_confusions(confusions: Sequence[SpanConfusion]) -> SpanConfusion:
    return SpanConfusion(
        tp=sum(item.tp for item in confusions),
        fp=sum(item.fp for item in confusions),
        fn=sum(item.fn for item in confusions),
    )


def _aggregate_scores(scores: Sequence[_CaseScore]) -> GroupEMetrics:
    case_count = len(scores)
    supported_cases = sum(1 for s in scores if s.supported)
    supported_completed = sum(1 for s in scores if s.supported_completed)
    tp = sum(s.tp for s in scores)
    fp = sum(s.fp for s in scores)
    fn = sum(s.fn for s in scores)
    res_den = sum(1 for s in scores if s.released and s.has_sensitive_truth)
    res_hit = sum(1 for s in scores if s.released and s.has_sensitive_truth and s.any_residual)
    fr_den = sum(s.false_redaction_den for s in scores)
    fr_cnt = sum(s.false_redaction_cnt for s in scores)
    app_q = sum(s.applicable_queries for s in scores)
    exact_q = sum(s.exact_query_matches for s in scores)

    exit_counts = {"0": 0, "1": 0, "2": 0, "3": 0}
    refusal_counts: dict[str, int] = {}
    for s in scores:
        key = str(s.exit_code)
        exit_counts[key] = exit_counts.get(key, 0) + 1
        for r in s.refusal_reasons:
            refusal_counts[r] = refusal_counts.get(r, 0) + 1

    return GroupEMetrics(
        case_count=case_count,
        supported_cases=supported_cases,
        supported_completed=supported_completed,
        supported_completion_rate=_rate(supported_completed, supported_cases),
        span_tp=tp,
        span_fp=fp,
        span_fn=fn,
        precision=_rate(tp, tp + fp),
        recall=_rate(tp, tp + fn),
        residual_denominator=res_den,
        cases_with_any_residual=res_hit,
        any_residual_rate=_rate(res_hit, res_den),
        false_redaction_denominator=fr_den,
        false_redaction_count=fr_cnt,
        false_redaction_rate=_rate(fr_cnt, fr_den),
        applicable_queries=app_q,
        exact_query_matches=exact_q,
        query_exact_match_rate=_rate(exact_q, app_q),
        exit_counts=exit_counts,
        refusal_reasons=refusal_counts,
    )


def evaluate_group_e(
    cases: Sequence[GroundTruthCase],
    *,
    runner: Callable[[PublicCaseInput], ProductRunOutput] = run_product_group_e,
    allow_frozen: bool = False,
) -> GroupEEvaluationReport:
    """Run Group E strictly passing only PublicCaseInput to runner, then score against truth."""
    for case in cases:
        if case.split == "frozen" and not allow_frozen:
            raise BenchSpecError("frozen_split_access_forbidden")

    scores: list[_CaseScore] = []
    for case in cases:
        # Strictly strip all ground truth BEFORE calling runner!
        public_in = build_public_input(case)
        output = runner(public_in)
        scores.append(_score_one_case(case, output))

    by_family_groups: dict[str, list[_CaseScore]] = {}
    by_category_groups: dict[str, list[_CaseScore]] = {}
    for sc in scores:
        by_family_groups.setdefault(sc.case.family_id, []).append(sc)
        by_category_groups.setdefault(sc.case.category, []).append(sc)

    legacy_by_family: dict[str, SpanConfusion] = {}
    legacy_by_category_counts: dict[str, list[SpanConfusion]] = {}
    legacy_by_family_category: dict[str, dict[str, SpanConfusion]] = {}
    span_by_category_counts: dict[str, list[SpanConfusion]] = {}
    span_by_family_category: dict[str, dict[str, SpanConfusion]] = {}
    for family_id, group in sorted(by_family_groups.items()):
        legacy_by_family[family_id] = SpanConfusion(
            tp=sum(sc.legacy_span_tp for sc in group),
            fp=sum(sc.legacy_span_fp for sc in group),
            fn=sum(sc.legacy_span_fn for sc in group),
        )
        family_legacy_categories: dict[str, SpanConfusion] = {}
        family_categories: dict[str, SpanConfusion] = {}
        for sc in group:
            for category, confusion in sc.legacy_span_by_category.items():
                legacy_by_category_counts.setdefault(category, []).append(confusion)
                existing = family_legacy_categories.get(category, SpanConfusion(0, 0, 0))
                family_legacy_categories[category] = _sum_span_confusions((existing, confusion))
            for category, confusion in sc.span_by_category.items():
                span_by_category_counts.setdefault(category, []).append(confusion)
                existing = family_categories.get(category, SpanConfusion(0, 0, 0))
                family_categories[category] = _sum_span_confusions((existing, confusion))
        legacy_by_family_category[family_id] = family_legacy_categories
        span_by_family_category[family_id] = family_categories

    legacy_by_category = {
        category: _sum_span_confusions(items)
        for category, items in sorted(legacy_by_category_counts.items())
    }
    span_by_category = {
        category: _sum_span_confusions(items)
        for category, items in sorted(span_by_category_counts.items())
    }
    legacy_overall = _sum_span_confusions(tuple(legacy_by_family.values()))

    return GroupEEvaluationReport(
        overall=_aggregate_scores(scores),
        by_family={fid: _aggregate_scores(grp) for fid, grp in sorted(by_family_groups.items())},
        by_category={cat: _aggregate_scores(grp) for cat, grp in sorted(by_category_groups.items())},
        annotation_schema=ANNOTATION_SCHEMA_VERSION,
        legacy_annotation_schema=LEGACY_ANNOTATION_SCHEMA_VERSION,
        legacy_annotation_note=LEGACY_ANNOTATION_NOTE,
        legacy_span_overall=legacy_overall,
        legacy_span_by_family=legacy_by_family,
        legacy_span_by_category=legacy_by_category,
        legacy_span_by_family_category=legacy_by_family_category,
        span_by_category=span_by_category,
        span_by_family_category=span_by_family_category,
        case_results=tuple(CaseEvalRecord(
            case_id=s.case.case_id, family_id=s.case.family_id, split=s.case.split, category=s.case.category,
            expected_exit_code=s.case.expected_exit_code, exit_code=s.exit_code, supported=s.supported,
            supported_completed=s.supported_completed, released=s.released, has_sensitive_truth=s.has_sensitive_truth,
            any_residual=s.any_residual, span_tp=s.tp, span_fp=s.fp, span_fn=s.fn,
            false_redaction_denominator=s.false_redaction_den, false_redaction_count=s.false_redaction_cnt,
            applicable_queries=s.applicable_queries, exact_query_matches=s.exact_query_matches,
            refusal_reasons=s.refusal_reasons, legacy_span_tp=s.legacy_span_tp, legacy_span_fp=s.legacy_span_fp, legacy_span_fn=s.legacy_span_fn,
            span_by_category=s.span_by_category, legacy_span_by_category=s.legacy_span_by_category,
            candidate_sha256=s.candidate_sha256, candidate_byte_length=s.candidate_byte_length) for s in scores),
    )
