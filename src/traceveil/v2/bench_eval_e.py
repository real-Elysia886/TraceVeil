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
from typing import Any, Mapping, Sequence

from .adapter_jsonl import DEFAULT_REQUEST_CONFIG, adapt_jsonl_source
from .bench_spec import BenchSpecError, GroundTruthCase, GroundTruthSpan
from .candidate_parser import parse_external_candidate
from .contracts import (
    AuditReport,
    EnvelopeFormat,
    FindingCategory,
    InputKind,
    RecordKind,
    SectionStatus,
    Source,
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
    str(FindingCategory.FILENAME): "path_prefix",
    str(FindingCategory.HOST): "host",
    str(FindingCategory.USER_IDENTITY): "user_identity",
    str(FindingCategory.IP_ADDRESS): "ip_address",
    str(FindingCategory.EMAIL): "email",
}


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
class GroupEEvaluationReport:
    """Complete Group E report containing overall, per-family, and per-category metrics."""

    overall: GroupEMetrics
    by_family: dict[str, GroupEMetrics]
    by_category: dict[str, GroupEMetrics]

    def to_public_dict(self) -> dict[str, Any]:
        return {
            "overall": self.overall.to_public_dict(),
            "by_family": {k: v.to_public_dict() for k, v in sorted(self.by_family.items())},
            "by_category": {k: v.to_public_dict() for k, v in sorted(self.by_category.items())},
        }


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


def _extract_candidate_answers(
    case: GroundTruthCase,
    snapshot_bytes: bytes,
) -> tuple[Counter[tuple[Any, ...]], bool]:
    """Independently compute answer multiset from released candidate bytes for scoring."""
    parsed = parse_external_candidate(snapshot_bytes)
    if parsed.status is SectionStatus.ERROR or parsed.envelope_format is None:
        return Counter(), False

    if case.category == "request":
        gws = [
            rec
            for rec in parsed.records
            if rec.kind == str(RecordKind.REQUEST_GATEWAY)
            and rec.fields.get("status") == 504
            and type(rec.fields.get("request")) in (str, int)
            and rec.fields.get("request") != ""
        ]
        apps = [
            rec
            for rec in parsed.records
            if rec.kind == str(RecordKind.REQUEST_APP)
            and type(rec.fields.get("request")) in (str, int)
            and rec.fields.get("request") != ""
            and type(rec.fields.get("event")) is str
            and type(rec.fields.get("line")) is int
        ]
        ans: Counter[tuple[Any, ...]] = Counter()
        for gw in gws:
            for app in apps:
                if (
                    type(gw.fields["request"]) is type(app.fields["request"])
                    and gw.fields["request"] == app.fields["request"]
                ):
                    ans[(f"G{gw.record}", f"A{app.record}", app.fields["event"], app.fields["line"])] += 1
        return ans, True

    if case.category == "traceback":
        frames = [rec for rec in parsed.records if rec.kind == str(RecordKind.TRACEBACK_FRAME)]
        excs = [rec for rec in parsed.records if rec.kind == str(RecordKind.TRACEBACK_EXCEPTION)]
        exc_by_chain = {e.fields.get("chain_index"): e.fields.get("exception_type") for e in excs}
        # Normalize traceback expected/candidate multisets by structural shape without peeking raw paths.
        ans = Counter()
        exp_shapes = {len(t) for t in case.expected_answers}
        if 5 in exp_shapes:
            # Chain-joined form: (chain_label, line, function, exception_type)
            for f in frames:
                ci = f.fields.get("chain_index")
                ans[(f"chain{ci}", f.fields.get("line"), f.fields.get("function"), exc_by_chain.get(ci))] += 1
        else:
            # Frame + terminal exception form (preserving exact multiplicity and distinct file_id counts)
            for f in frames:
                ans[("frame", f.fields.get("line"), f.fields.get("function"))] += 1
            if excs:
                ans[("terminal", excs[-1].fields.get("exception_type"))] += 1
            # If expected answers distinguish FILE_A vs FILE_B, enforce distinct file_id identities!
            if any(len(t) == 4 and t[0] == "FILE_A" for t in case.expected_answers):
                fids = [f.fields.get("file_id") or f.fields.get("file") for f in frames]
                if len(fids) >= 2 and len(set(fids)) < 2:
                    ans[("file_identity_collapsed",)] += 1
        return ans, True

    if case.category == "terminal":
        ans = Counter()
        for rec in parsed.records:
            if rec.kind == str(RecordKind.TERMINAL_LINE):
                status = rec.fields.get("status")
                err = rec.fields.get("error")
                line = rec.fields.get("line")
                if status is not None and err is not None and line is not None:
                    ans[(status, err, line)] += 1
        return ans, True

    return Counter(), True


_PRESERVED_FIELD_ALIASES: Mapping[str, tuple[str, ...]] = {
    "frame_order": ("frame_index", "chain_index"),
    "file_identity": ("file_id", "file"),
    "frame_multiplicity": ("frame_index",),
}


def _normalize_expected_answers(case: GroundTruthCase) -> Counter[tuple[Any, ...]]:
    if case.category != "traceback":
        return Counter(case.expected_answers)
    norm: Counter[tuple[Any, ...]] = Counter()
    for item in case.expected_answers:
        if len(item) == 5:
            # ("chain0", "repo.py", line, func, exc) -> strip raw basename since file is aliased when not allowlisted
            norm[(item[0], item[2], item[3], item[4])] += 1
        elif len(item) == 4 and item[0] in ("FILE_A", "FILE_B"):
            norm[("frame", item[2], item[3])] += 1
        elif len(item) == 3:
            norm[("frame", item[1], item[2])] += 1
        elif len(item) == 2 and item[0] == "terminal":
            norm[item] += 1
        else:
            norm[item] += 1
    return norm


def _check_preserved_fields_intact(
    case: GroundTruthCase,
    snapshot_bytes: bytes,
) -> tuple[int, int]:
    """Check whether required preserved fields exist on released candidate records.

    Returns (denominator_count, false_redaction_count).
    """
    if not case.preserved_fields:
        return 0, 0
    parsed = parse_external_candidate(snapshot_bytes)
    if parsed.status is SectionStatus.ERROR or not parsed.records:
        return len(case.preserved_fields), len(case.preserved_fields)

    present_keys: set[str] = set()
    for rec in parsed.records:
        for k, v in rec.fields.items():
            if v is not None and v != "[REMOVED]":
                present_keys.add(k)

    missing = 0
    for req_field in case.preserved_fields:
        candidates = (req_field,) + _PRESERVED_FIELD_ALIASES.get(req_field, ())
        if not any(c in present_keys for c in candidates):
            missing += 1
    return len(case.preserved_fields), missing


@dataclass(slots=True)
class _CaseScore:
    case: GroundTruthCase
    exit_code: int
    supported: bool
    supported_completed: bool
    tp: int
    fp: int
    fn: int
    has_sensitive_truth: bool
    released: bool
    any_residual: bool
    false_redaction_den: int
    false_redaction_cnt: int
    applicable_queries: int
    exact_query_matches: int
    refusal_reasons: tuple[str, ...]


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

    released = output.exit_code == 0 and output.snapshot_bytes is not None
    supported = case.expected_exit_code == 0
    supported_completed = supported and released

    # 2. Any residual check on released output bytes against exact ground-truth sensitive substrings.
    has_sensitive_truth = len(case.sensitive_spans) > 0
    any_residual = False
    if released and has_sensitive_truth:
        assert output.snapshot_bytes is not None
        cand_text = output.snapshot_bytes.decode("utf-8", errors="replace")
        for sp in case.sensitive_spans:
            if 1 <= sp.source <= len(case.sources):
                raw_val = case.sources[sp.source - 1][sp.start : sp.end]
                if raw_val and raw_val in cand_text:
                    any_residual = True
                    break

    # 3. False redaction check on released output.
    if released:
        assert output.snapshot_bytes is not None
        fr_den, fr_cnt = _check_preserved_fields_intact(case, output.snapshot_bytes)
    else:
        fr_den, fr_cnt = 0, 0

    # 4. Exact multiset query comparison (refused applicable queries remain in denominator as 0!).
    app_q = len(case.applicable_queries)
    exact_q = 0
    if app_q > 0 and released:
        assert output.snapshot_bytes is not None
        cand_answers, parsed_ok = _extract_candidate_answers(case, output.snapshot_bytes)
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
        has_sensitive_truth=has_sensitive_truth,
        released=released,
        any_residual=any_residual,
        false_redaction_den=fr_den,
        false_redaction_cnt=fr_cnt,
        applicable_queries=app_q,
        exact_query_matches=exact_q,
        refusal_reasons=refusals,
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

    return GroupEEvaluationReport(
        overall=_aggregate_scores(scores),
        by_family={fid: _aggregate_scores(grp) for fid, grp in sorted(by_family_groups.items())},
        by_category={cat: _aggregate_scores(grp) for cat, grp in sorted(by_category_groups.items())},
    )
