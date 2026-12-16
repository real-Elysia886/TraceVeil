"""Benchmark ground-truth manifest, 6/2/4 family split, and frozen isolation rules (V2-05-02).

Design invariants:
- Pure Python standard library only; ZERO imports of TraceVeil product detectors,
  policy engines, or verifiers.
- Defines 12 distinct synthetic template families partitioned 6 dev / 2 validation /
  4 frozen, where the 4 frozen families span all four required categories
  (request, traceback, terminal, insufficient_evidence).
- Strictly forbids duplicate family IDs, shared mother templates across families
  or splits, out-of-bounds spans, missing ground truth, and unauthorized access
  to frozen truth during dev/validation runs.
"""

from __future__ import annotations

from dataclasses import dataclass
import hashlib
import json
from typing import Any, Mapping, Sequence

BENCH_MANIFEST_VERSION = "traceveil-bench-manifest-v1"
ALLOWED_SPLITS: frozenset[str] = frozenset({"dev", "validation", "frozen"})
REQUIRED_CATEGORIES: frozenset[str] = frozenset(
    {"request", "traceback", "terminal", "insufficient_evidence"}
)
EXPECTED_SPLIT_COUNTS: Mapping[str, int] = {"dev": 6, "validation": 2, "frozen": 4}
ALLOWED_EXIT_CODES: frozenset[int] = frozenset({0, 1, 2, 3})


class BenchSpecError(ValueError):
    """Fixed-code benchmark specification or isolation error."""

    def __init__(self, code: str) -> None:
        self.code = code
        super().__init__(code)


@dataclass(frozen=True, slots=True)
class GroundTruthSpan:
    """1-based source ordinal and half-open [start, end) Unicode code-point span."""

    source: int
    start: int
    end: int
    category: str

    def __post_init__(self) -> None:
        if (
            type(self.source) is not int
            or self.source < 1
            or type(self.start) is not int
            or type(self.end) is not int
            or self.start < 0
            or self.end <= self.start
            or type(self.category) is not str
            or not self.category
        ):
            raise BenchSpecError("invalid_ground_truth_span")


@dataclass(frozen=True, slots=True)
class TemplateFamilySpec:
    """Declarative specification for one synthetic fault template family."""

    family_id: str
    template_id: str
    split: str
    category: str
    case_count: int
    seed: int
    expected_exit_code: int
    applicable_queries: tuple[str, ...]
    synthetic: bool = True

    def __post_init__(self) -> None:
        if type(self.family_id) is not str or not self.family_id:
            raise BenchSpecError("invalid_family_id")
        if type(self.template_id) is not str or not self.template_id:
            raise BenchSpecError("invalid_template_id")
        if self.split not in ALLOWED_SPLITS:
            raise BenchSpecError("invalid_split")
        if self.category not in REQUIRED_CATEGORIES:
            raise BenchSpecError("invalid_category")
        if type(self.case_count) is not int or self.case_count < 1:
            raise BenchSpecError("invalid_case_count")
        if type(self.seed) is not int:
            raise BenchSpecError("invalid_seed")
        if type(self.expected_exit_code) is not int or self.expected_exit_code not in ALLOWED_EXIT_CODES:
            raise BenchSpecError("invalid_expected_exit_code")
        if not isinstance(self.applicable_queries, tuple):
            raise BenchSpecError("invalid_applicable_queries")
        if self.synthetic is not True:
            raise BenchSpecError("non_synthetic_benchmark_forbidden")


@dataclass(frozen=True, slots=True)
class GroundTruthCase:
    """Independent ground-truth record authored before any product execution."""

    case_id: str
    family_id: str
    split: str
    category: str
    version: str
    seed: int
    sources: tuple[str, ...]
    sensitive_spans: tuple[GroundTruthSpan, ...]
    preserved_fields: tuple[str, ...]
    applicable_queries: tuple[str, ...]
    expected_answers: tuple[tuple[Any, ...], ...]
    expected_exit_code: int
    synthetic: bool = True

    def __post_init__(self) -> None:
        if type(self.case_id) is not str or not self.case_id:
            raise BenchSpecError("invalid_case_id")
        if type(self.family_id) is not str or not self.family_id:
            raise BenchSpecError("invalid_family_id")
        if self.split not in ALLOWED_SPLITS:
            raise BenchSpecError("invalid_split")
        if self.category not in REQUIRED_CATEGORIES:
            raise BenchSpecError("invalid_category")
        if self.version != BENCH_MANIFEST_VERSION:
            raise BenchSpecError("unsupported_bench_version")
        if type(self.seed) is not int:
            raise BenchSpecError("invalid_seed")
        if not isinstance(self.sources, tuple) or not self.sources:
            raise BenchSpecError("missing_case_sources")
        if any(type(s) is not str for s in self.sources):
            raise BenchSpecError("invalid_case_source")
        if type(self.expected_exit_code) is not int or self.expected_exit_code not in ALLOWED_EXIT_CODES:
            raise BenchSpecError("invalid_expected_exit_code")
        if self.synthetic is not True:
            raise BenchSpecError("non_synthetic_benchmark_forbidden")


@dataclass(frozen=True, slots=True)
class BenchmarkManifest:
    """Complete manifest holding family specs and split-isolated ground-truth cases."""

    version: str
    seed: int
    families: tuple[TemplateFamilySpec, ...]
    cases: tuple[GroundTruthCase, ...]
    frozen_checksum: str | None = None

    def compute_frozen_checksum(self) -> str:
        frozen_items = [
            {
                "case_id": c.case_id,
                "family_id": c.family_id,
                "sources": list(c.sources),
                "sensitive_spans": [
                    [s.source, s.start, s.end, s.category] for s in c.sensitive_spans
                ],
                "preserved_fields": list(c.preserved_fields),
                "expected_answers": [list(a) for a in c.expected_answers],
                "expected_exit_code": c.expected_exit_code,
            }
            for c in sorted(
                (item for item in self.cases if item.split == "frozen"),
                key=lambda item: item.case_id,
            )
        ]
        canonical = json.dumps(frozen_items, ensure_ascii=True, separators=(",", ":")).encode("utf-8")
        return hashlib.sha256(canonical).hexdigest()


def validate_manifest(
    manifest: BenchmarkManifest,
    *,
    require_full_splits: bool = True,
) -> dict[str, Any]:
    """Strictly validate family uniqueness, mother-template disjointness, and truth coordinates."""
    if not isinstance(manifest, BenchmarkManifest):
        raise BenchSpecError("invalid_manifest")
    if manifest.version != BENCH_MANIFEST_VERSION:
        raise BenchSpecError("unsupported_bench_version")
    if type(manifest.seed) is not int:
        raise BenchSpecError("invalid_seed")
    if not manifest.families:
        raise BenchSpecError("empty_families")

    family_by_id: dict[str, TemplateFamilySpec] = {}
    seen_templates: set[str] = set()
    split_counts: dict[str, int] = {"dev": 0, "validation": 0, "frozen": 0}
    frozen_categories: set[str] = set()

    for fam in manifest.families:
        if fam.family_id in family_by_id:
            raise BenchSpecError("duplicate_family_id")
        if fam.template_id in seen_templates:
            raise BenchSpecError("shared_mother_template")
        family_by_id[fam.family_id] = fam
        seen_templates.add(fam.template_id)
        split_counts[fam.split] += 1
        if fam.split == "frozen":
            frozen_categories.add(fam.category)

    if require_full_splits:
        if split_counts != dict(EXPECTED_SPLIT_COUNTS):
            raise BenchSpecError("invalid_split_distribution")
        if frozen_categories != REQUIRED_CATEGORIES:
            raise BenchSpecError("frozen_missing_required_category")

    if not manifest.cases:
        raise BenchSpecError("missing_ground_truth_cases")

    seen_cases: set[str] = set()
    for case in manifest.cases:
        if case.case_id in seen_cases:
            raise BenchSpecError("duplicate_case_id")
        seen_cases.add(case.case_id)
        fam = family_by_id.get(case.family_id)
        if fam is None:
            raise BenchSpecError("unknown_case_family")
        if case.split != fam.split:
            raise BenchSpecError("case_split_mismatch")
        if case.category != fam.category:
            raise BenchSpecError("case_category_mismatch")

        # Require ground truth completeness: non-insufficient cases must declare
        # either preserved fields, expected answers, or sensitive spans.
        if (
            case.category != "insufficient_evidence"
            and not case.sensitive_spans
            and not case.preserved_fields
            and not case.expected_answers
        ):
            raise BenchSpecError("missing_ground_truth")
        if case.applicable_queries and case.category in ("request", "traceback") and not case.expected_answers:
            raise BenchSpecError("missing_expected_answers")

        for span in case.sensitive_spans:
            if span.source < 1 or span.source > len(case.sources):
                raise BenchSpecError("span_source_out_of_range")
            backing = case.sources[span.source - 1]
            if span.end > len(backing):
                raise BenchSpecError("span_out_of_bounds")

    if manifest.frozen_checksum is not None:
        if manifest.frozen_checksum != manifest.compute_frozen_checksum():
            raise BenchSpecError("frozen_checksum_mismatch")

    return {
        "version": manifest.version,
        "family_count": len(manifest.families),
        "split_counts": split_counts,
        "frozen_categories": sorted(frozen_categories),
        "case_count": len(manifest.cases),
    }


def load_split_cases(
    manifest: BenchmarkManifest,
    split: str,
    *,
    allow_frozen_truth: bool = False,
) -> tuple[GroundTruthCase, ...]:
    """Return ground-truth cases for a split while enforcing strict frozen-truth isolation."""
    if split not in ALLOWED_SPLITS:
        raise BenchSpecError("invalid_split")
    if split == "frozen" and not allow_frozen_truth:
        raise BenchSpecError("frozen_truth_access_forbidden")
    return tuple(c for c in manifest.cases if c.split == split)


def default_bench_manifest() -> BenchmarkManifest:
    """Return the canonical 12-family (6/2/4, 3 per category) manifest with minimal truth."""
    families = (
        # Dev split (6 families: 2 request, 1 traceback, 1 terminal, 2 insufficient_evidence)
        TemplateFamilySpec("dev_req_interleaved", "tpl_req_interleaved_v1", "dev", "request", 10, 101, 0, ("request_504",)),
        TemplateFamilySpec("dev_req_retry", "tpl_req_retry_v1", "dev", "request", 10, 102, 0, ("request_504",)),
        TemplateFamilySpec("dev_tb_chain", "tpl_tb_chain_v1", "dev", "traceback", 10, 103, 0, ("traceback_chain",)),
        TemplateFamilySpec("dev_term_kv", "tpl_term_kv_v1", "dev", "terminal", 10, 104, 0, ("terminal_diag",)),
        TemplateFamilySpec("dev_insuff_empty", "tpl_insuff_empty_v1", "dev", "insufficient_evidence", 10, 105, 3, ()),
        TemplateFamilySpec("dev_insuff_truncated", "tpl_insuff_truncated_v1", "dev", "insufficient_evidence", 10, 106, 3, ()),
        # Validation split (2 families: 1 traceback, 1 terminal)
        TemplateFamilySpec("val_tb_same_basename", "tpl_tb_same_basename_v1", "validation", "traceback", 10, 201, 0, ("traceback_chain",)),
        TemplateFamilySpec("val_term_ansi", "tpl_term_ansi_v1", "validation", "terminal", 10, 202, 0, ("terminal_diag",)),
        # Frozen split (4 families: 1 request, 1 traceback, 1 terminal, 1 insufficient_evidence)
        TemplateFamilySpec("frozen_req_scoped", "tpl_frozen_req_scoped_v1", "frozen", "request", 10, 301, 0, ("request_504",)),
        TemplateFamilySpec("frozen_tb_recursive", "tpl_frozen_tb_recursive_v1", "frozen", "traceback", 10, 302, 0, ("traceback_chain",)),
        TemplateFamilySpec("frozen_term_mixed", "tpl_frozen_term_mixed_v1", "frozen", "terminal", 10, 303, 0, ("terminal_diag",)),
        TemplateFamilySpec("frozen_insuff_corrupt", "tpl_frozen_insuff_corrupt_v1", "frozen", "insufficient_evidence", 10, 304, 3, ()),
    )

    gw = '{"request_id":"r-17","status":504,"authorization":"DEMO_ONLY_NOT_A_CREDENTIAL"}\n{"request_id":"r-28","status":200}\n'
    app = '{"req":"r-17","event":"TimeoutError","line":42,"file":"/home/demo_user/shop/client.py"}\n{"req":"r-28","event":"RetryOK","line":88}\n'
    auth_start = gw.index("DEMO_ONLY_NOT_A_CREDENTIAL")
    req1_start = gw.index("r-17")
    path_start = app.index("/home/demo_user/shop/")

    minimal_dev_case = GroundTruthCase(
        case_id="dev_req_interleaved_001",
        family_id="dev_req_interleaved",
        split="dev",
        category="request",
        version=BENCH_MANIFEST_VERSION,
        seed=101,
        sources=(gw, app),
        sensitive_spans=(
            GroundTruthSpan(1, req1_start, req1_start + len("r-17"), "request_id"),
            GroundTruthSpan(1, auth_start, auth_start + len("DEMO_ONLY_NOT_A_CREDENTIAL"), "credential"),
            GroundTruthSpan(2, path_start, path_start + len("/home/demo_user/shop/"), "path_prefix"),
        ),
        preserved_fields=("status", "event", "line"),
        applicable_queries=("request_504",),
        expected_answers=(("G1", "A1", "TimeoutError", 42),),
        expected_exit_code=0,
        synthetic=True,
    )

    val_src = 'Traceback (most recent call last):\n  File "/home/val_user/a/client.py", line 19, in call\nTimeoutError: timed out\n'
    val_pref = val_src.index("/home/val_user/a/")
    minimal_val_case = GroundTruthCase(
        case_id="val_tb_same_basename_001",
        family_id="val_tb_same_basename",
        split="validation",
        category="traceback",
        version=BENCH_MANIFEST_VERSION,
        seed=202,
        sources=(val_src,),
        sensitive_spans=(
            GroundTruthSpan(1, val_pref, val_pref + len("/home/val_user/a/"), "path_prefix"),
        ),
        preserved_fields=("exception_type", "line"),
        applicable_queries=("traceback_chain",),
        expected_answers=(("TimeoutError", 19),),
        expected_exit_code=0,
        synthetic=True,
    )

    draft = BenchmarkManifest(
        version=BENCH_MANIFEST_VERSION,
        seed=20261216,
        families=families,
        cases=(minimal_dev_case, minimal_val_case),
    )
    return BenchmarkManifest(
        version=draft.version,
        seed=draft.seed,
        families=draft.families,
        cases=draft.cases,
        frozen_checksum=draft.compute_frozen_checksum(),
    )
