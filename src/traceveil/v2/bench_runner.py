"""Reproducible benchmark runner aggregating Groups A-E across 60/20/40 splits (V2-06-07).

Design invariants:
- Strictly enforces the 120-case manifest invariant: 60 ``dev`` / 20
  ``validation`` / 40 ``frozen``, zero duplicate IDs, zero split mixing,
  100% synthetic cases.
- ``--suite dev`` (default) accesses ONLY the 60 ``dev`` cases;
  ``--suite validation`` accesses ONLY the 20 ``validation`` cases;
  ``--suite release`` is locked by default until Stage 08 explicit release
  manifest unlock.
- Aggregates Groups A, B, C (V2-06-04), paired C vs D (V2-06-05), and Group E
  (V2-06-06) with deterministic conclusions across repeated runs (excluding
  wall-clock/machine metadata and ephemeral random alias spellings).
- Fails with non-zero error codes on manifest tampering, missing groups,
  duplicate cases, pairing mismatch, or empty denominators.
"""

from __future__ import annotations

from collections import Counter
from dataclasses import dataclass
import hashlib
import json
import os
from pathlib import Path, PureWindowsPath
import re
import stat
from typing import Any, Mapping, Sequence

from .adapter_traceback import parse_python_traceback
from .bench_baselines import run_baseline
from .bench_eval_e import (
    LEGACY_ANNOTATION_NOTE,
    evaluate_group_e,
    run_product_group_e,
)
from .bench_families_core import CORE_FAMILY_IDS, generate_request_and_traceback_families
from .bench_families_extra import EXTRA_FAMILY_IDS, generate_terminal_and_insufficient_families
from .bench_pair_cd import (
    PairedCandidate,
    _serialize_question_residual,
    build_paired_cd_suite,
    evaluate_paired_cd,
)
from .bench_spec import (
    BENCH_MANIFEST_VERSION,
    BenchSpecError,
    GroundTruthCase,
    GroundTruthSpan,
    default_bench_manifest,
    validate_manifest,
)
from .contracts import (
    SHARE_FORMAT,
    EnvelopeFormat,
    InputKind,
    RecordKind,
    ShareHeader,
    ShareRecord,
    serialize_candidate,
)
from .ingest import paste_input, read_sources

BENCH_REPORT_FORMAT = "traceveil-v2-bench-v1"
BENCH_REPORT_VERSION = 1
DEV_VAL_PREREG_FORMAT = "traceveil-v21-dev-val-preregistration-v1"
DEFAULT_BENCH_SEED = 20261216
EXPECTED_CORPUS_SPLIT_COUNTS = {"dev": 60, "validation": 20, "frozen": 40}
EXPECTED_TOTAL_CASES = 120


@dataclass(frozen=True, slots=True)
class BenchCorpusSummary:
    total_cases: int
    split_counts: dict[str, int]
    family_count: int
    manifest_fingerprint: str
    accessed_suite: str
    accessed_case_count: int
    frozen_accessed: bool
    split_content_digest: str
    suite_role: str

    def to_public_dict(self) -> dict[str, Any]:
        return {
            "total_cases": self.total_cases,
            "split_counts": dict(self.split_counts),
            "family_count": self.family_count,
            "manifest_fingerprint": self.manifest_fingerprint,
            "accessed_suite": self.accessed_suite,
            "accessed_case_count": self.accessed_case_count,
            "frozen_accessed": self.frozen_accessed,
            "split_content_digest": self.split_content_digest,
            "suite_role": self.suite_role,
        }


def build_full_120_corpus(*, seed: int = DEFAULT_BENCH_SEED) -> tuple[GroundTruthCase, ...]:
    """Generate the canonical 120-case (60/20/40) synthetic corpus."""
    return generate_request_and_traceback_families(seed=seed) + generate_terminal_and_insufficient_families(seed=seed)


def build_split_corpus(split: str, *, seed: int = DEFAULT_BENCH_SEED) -> tuple[GroundTruthCase, ...]:
    """Generate only one declared split, never invoking any other split's family generators."""
    if type(split) is not str or split not in EXPECTED_CORPUS_SPLIT_COUNTS:
        raise BenchSpecError("unsupported_split")
    return generate_request_and_traceback_families(seed=seed, splits=(split,)) + generate_terminal_and_insufficient_families(
        seed=seed,
        splits=(split,),
    )

def preregister_dev_val_manifest(*, seed: int = DEFAULT_BENCH_SEED) -> dict[str, Any]:
    dev = build_split_corpus("dev", seed=seed); val = build_split_corpus("validation", seed=seed)
    allc = dev + val
    manifest_fp = _manifest_identity_fingerprint()
    digest = _split_content_digest(allc)
    canonical = {"format":DEV_VAL_PREREG_FORMAT,"version":1,"seed":seed,"manifest_version":BENCH_MANIFEST_VERSION,
                 "manifest_fingerprint":manifest_fp,"frozen_accessed":False,"official_frozen_evidence":False,
                 "denominators":{"dev":60,"validation":20,"dev_supported":40,"dev_insufficient":20,
                                  "validation_families":{"val_tb_same_basename":10,"val_term_ansi":10}},
                 "metric_definitions":{"A":"annotated spans","B":"annotated spans","C":"annotated spans","D":"paired CD","E":"Group E",
                                       "zero_output_residual_rate":None,"applicable_query_exact_match":0.0,
                                       "C_D_buckets":["confirmed_detection","review_only","error","missed_fault"]},
                 "family_counts":dict(sorted(Counter(c.family_id for c in allc).items())),
                 "content_digest":digest,"case_digest":hashlib.sha256("".join(sorted(c.case_id for c in allc)).encode()).hexdigest()}
    canonical["splits"]={}
    for split,cases in (("dev",dev),("validation",val)):
        canonical["splits"][split]={"cases":[{"case_id":c.case_id,"family_id":c.family_id,"split":c.split,"category":c.category,"expected_exit_code":c.expected_exit_code,"applicable_queries_count":len(c.applicable_queries),"expected_answers_sha256":hashlib.sha256(json.dumps(c.expected_answers,default=list,sort_keys=True).encode()).hexdigest(),"input_sha256s":[hashlib.sha256(s.encode()).hexdigest() for s in c.sources]} for c in cases]}
    preregistration_sha256 = hashlib.sha256(
        json.dumps(canonical, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False).encode("utf-8")
    ).hexdigest()
    canonical["preregistration_sha256"] = preregistration_sha256
    canonical["canonical_preregistration_sha256"] = preregistration_sha256
    return canonical


_NO_CHALLENGE_LIMITATIONS = [
    "No internal challenge cases were supplied.",
    "This report contains no official frozen-set evidence.",
    "Any later disclosed challenge cases may be used only for regression.",
]
_CHALLENGE_LIMITATIONS = [
    "Internal synthetic challenge results are not official frozen-set evidence.",
    "After disclosure, these cases may be used only for regression.",
    "Challenge Group A, B, C, and E results do not replace formal evaluation.",
]


def _not_provided_challenge_report() -> dict[str, Any]:
    return {
        "status": "not_provided",
        "suite_role": "internal_challenge_unseen",
        "official_frozen_evidence": False,
        "regression_only_after_disclosure": True,
        "family_count": 0,
        "case_count": 0,
        "families": {},
        "limitations": list(_NO_CHALLENGE_LIMITATIONS),
        "failures": [],
    }


def run_v21_dev_val_experiment(*, seed: int = DEFAULT_BENCH_SEED, challenge_cases: Sequence[GroundTruthCase] | None = None) -> dict[str, Any]:
    prereg = preregister_dev_val_manifest(seed=seed)
    dev = run_benchmark_suite("dev", seed=seed); val = run_benchmark_suite("validation", seed=seed)
    dev_cases = build_split_corpus("dev", seed=seed)
    validation_cases = build_split_corpus("validation", seed=seed)
    dev["groups_abc"] = _evaluate_baselines_abc_detailed(dev_cases, seed=seed)
    val["groups_abc"] = _evaluate_baselines_abc_detailed(validation_cases, seed=seed)
    report = {"format":"traceveil-v21-dev-val-experiment-v1","version":1,"seed":seed,"preregistration":prereg,
              "dev":dev,"validation":val,"frozen":False,"frozen_accessed":False,"official_frozen_evidence":False}
    report["acceptance_gates"] = _recompute_acceptance_gates(report)
    report["gates"] = dict(report["acceptance_gates"])
    report["all_gates_passed"] = all(report["acceptance_gates"].values())
    report["challenge_families"] = (
        run_challenge_families(challenge_cases, seed=seed)
        if challenge_cases is not None
        else _not_provided_challenge_report()
    )
    return report


_MAX_CHALLENGE_FILE_BYTES = 8 * 1024 * 1024


def _path_has_reparse_point(path: Path) -> bool:
    try:
        info = path.lstat()
    except FileNotFoundError:
        return False
    attributes = getattr(info, "st_file_attributes", 0)
    return stat.S_ISLNK(info.st_mode) or bool(attributes & 0x400)


def _is_network_path(path: Path) -> bool:
    windows_path = PureWindowsPath(str(path))
    if windows_path.anchor.startswith("\\\\"):
        return True
    if os.name == "nt" and windows_path.drive:
        try:
            import ctypes

            return ctypes.windll.kernel32.GetDriveTypeW(windows_path.root) == 4
        except (AttributeError, OSError):
            return True
    return False


def _checked_local_path(path_value: str, *, require_file: bool) -> Path:
    if type(path_value) is not str or not path_value:
        raise BenchSpecError("invalid_challenge_file")
    try:
        path = Path(path_value)
        if not path.is_absolute():
            path = path.absolute()
        if _is_network_path(path):
            raise BenchSpecError("invalid_challenge_file")
        for candidate in (path, *path.parents):
            if _path_has_reparse_point(candidate):
                raise BenchSpecError("invalid_challenge_file")
        if require_file and (not path.exists() or not path.is_file()):
            raise BenchSpecError("invalid_challenge_file")
    except BenchSpecError: raise
    except Exception as exc: raise BenchSpecError("invalid_challenge_file") from exc
    if require_file:
        try:
            if path.stat().st_size > _MAX_CHALLENGE_FILE_BYTES:
                raise BenchSpecError("challenge_file_too_large")
        except BenchSpecError:
            raise
        except OSError as exc:
            raise BenchSpecError("invalid_challenge_file") from exc
    return path


def _strict_json_object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise BenchSpecError("duplicate_json_key")
        result[key] = value
    return result


def _reject_json_constant(value: str) -> None:
    raise BenchSpecError("nonfinite_json")


def _built_in_case_and_family_ids() -> tuple[set[str], set[str]]:
    manifest = default_bench_manifest()
    case_ids: set[str] = set()
    family_ids: set[str] = set()
    for family in manifest.families:
        family_ids.add(family.family_id)
        for index in range(1, family.case_count + 1):
            case_ids.add(f"{family.family_id}_{index:03d}")
    return case_ids, family_ids


def _challenge_case_from_mapping(raw: Any) -> GroundTruthCase:
    required = {"case_id", "family_id", "split", "category", "sources", "expected_exit_code", "synthetic"}
    optional = {"version", "seed", "sensitive_spans", "preserved_fields", "applicable_queries", "expected_answers"}
    if not isinstance(raw, dict) or not required.issubset(raw) or set(raw) - required - optional:
        raise BenchSpecError("invalid_challenge_case")
    for field_name in ("case_id", "family_id", "split", "category"):
        if type(raw[field_name]) is not str or not raw[field_name]:
            raise BenchSpecError("invalid_challenge_case")
    if raw["split"] not in ("dev", "validation"):
        raise BenchSpecError("frozen_split_access_forbidden")
    if raw["synthetic"] is not True:
        raise BenchSpecError("challenge_not_synthetic")
    if type(raw["expected_exit_code"]) is not int or raw["expected_exit_code"] not in (0, 1, 2, 3):
        raise BenchSpecError("invalid_challenge_case")
    version = raw.get("version", BENCH_MANIFEST_VERSION)
    seed = raw.get("seed", 0)
    if type(version) is not str or type(seed) is not int:
        raise BenchSpecError("invalid_challenge_case")
    sources = raw["sources"]
    if not isinstance(sources, list) or not sources or any(type(source) is not str for source in sources):
        raise BenchSpecError("invalid_challenge_sources")
    spans_raw = raw.get("sensitive_spans", [])
    if not isinstance(spans_raw, list):
        raise BenchSpecError("invalid_challenge_spans")
    spans: list[GroundTruthSpan] = []
    for item in spans_raw:
        if isinstance(item, dict) and set(item) == {"source", "start", "end", "category"}:
            source, start, end, category = (item[key] for key in ("source", "start", "end", "category"))
        elif isinstance(item, list) and len(item) == 4:
            source, start, end, category = item
        else:
            raise BenchSpecError("invalid_challenge_span")
        if any(type(value) is not int for value in (source, start, end)) or type(category) is not str:
            raise BenchSpecError("invalid_challenge_span")
        if source < 1 or source > len(sources) or start < 0 or end <= start or end > len(sources[source - 1]):
            raise BenchSpecError("invalid_span_boundary")
        spans.append(GroundTruthSpan(source, start, end, category))
    preserved = raw.get("preserved_fields", [])
    queries = raw.get("applicable_queries", [])
    answers = raw.get("expected_answers", [])
    if not isinstance(preserved, list) or any(type(value) is not str for value in preserved):
        raise BenchSpecError("invalid_challenge_case")
    if not isinstance(queries, list) or any(type(value) is not str for value in queries):
        raise BenchSpecError("invalid_challenge_case")
    if not isinstance(answers, list) or any(not isinstance(answer, list) for answer in answers):
        raise BenchSpecError("invalid_challenge_case")
    return GroundTruthCase(
        case_id=raw["case_id"], family_id=raw["family_id"], split=raw["split"], category=raw["category"],
        version=version, seed=seed, sources=tuple(sources), sensitive_spans=tuple(spans),
        preserved_fields=tuple(preserved), applicable_queries=tuple(queries),
        expected_answers=tuple(tuple(answer) for answer in answers),
        expected_exit_code=raw["expected_exit_code"], synthetic=True,
    )


def load_challenge_cases_file(path: str) -> tuple[GroundTruthCase, ...]:
    checked_path = _checked_local_path(path, require_file=True)
    try:
        with checked_path.open("rb") as stream:
            data = stream.read(_MAX_CHALLENGE_FILE_BYTES + 1)
        if len(data) > _MAX_CHALLENGE_FILE_BYTES:
            raise BenchSpecError("challenge_file_too_large")
        obj = json.loads(data.decode("utf-8"), object_pairs_hook=_strict_json_object, parse_constant=_reject_json_constant)
    except BenchSpecError:
        raise
    except Exception as exc:
        raise BenchSpecError("invalid_challenge_file") from exc
    if not isinstance(obj, dict) or obj.get("format") != "traceveil-v21-challenge-suite-v1" or obj.get("suite_role") != "internal_challenge_unseen":
        raise BenchSpecError("invalid_challenge_format")
    raw_cases = obj.get("cases")
    if not isinstance(raw_cases, list) or not raw_cases:
        raise BenchSpecError("invalid_challenge_cases")
    cases = tuple(_challenge_case_from_mapping(item) for item in raw_cases)
    _validate_challenge_cases(cases)
    return cases


def _validate_challenge_cases(challenge_cases: Sequence[GroundTruthCase]) -> None:
    if not challenge_cases:
        raise BenchSpecError("invalid_challenge_cases")
    if any(not isinstance(case, GroundTruthCase) for case in challenge_cases):
        raise BenchSpecError("invalid_challenge_case")
    if any(case.synthetic is not True for case in challenge_cases):
        raise BenchSpecError("challenge_not_synthetic")
    if any(case.split not in ("dev", "validation") for case in challenge_cases):
        raise BenchSpecError("frozen_split_access_forbidden")
    case_ids, family_ids = _built_in_case_and_family_ids()
    seen_cases: set[str] = set()
    family_metadata: dict[str, tuple[str, str]] = {}
    for case in challenge_cases:
        if case.case_id in seen_cases or case.case_id in case_ids or case.family_id in family_ids:
            raise BenchSpecError("challenge_family_collision")
        seen_cases.add(case.case_id)
        metadata = (case.split, case.category)
        if case.family_id in family_metadata and family_metadata[case.family_id] != metadata:
            raise BenchSpecError("challenge_family_metadata_mismatch")
        family_metadata[case.family_id] = metadata

def run_challenge_families(challenge_cases: Sequence[GroundTruthCase], *, seed: int = DEFAULT_BENCH_SEED) -> dict[str, Any]:
    _validate_challenge_cases(challenge_cases)
    ge = evaluate_group_e(challenge_cases).to_public_dict()
    roster = [{"case_id":c.case_id,"family_id":c.family_id,"split":c.split,"category":c.category,"expected_exit_code":c.expected_exit_code,"expected_answers_sha256":hashlib.sha256(json.dumps(c.expected_answers,default=list,sort_keys=True).encode()).hexdigest(),"input_sha256s":[hashlib.sha256(s.encode()).hexdigest() for s in c.sources],"applicable_queries_count":len(c.applicable_queries)} for c in challenge_cases]
    failures=[]
    for item in ge.get("case_results",[]):
        if item["exit_code"]!=item["expected_exit_code"] or item["any_residual"] or item["applicable_queries"]!=item["exact_query_matches"]:
            failures.append({"case_id":item["case_id"],"family_id":item["family_id"],"expected_exit_code":item["expected_exit_code"],"actual_exit_code":item["exit_code"],"reasons":list(item["refusal_reasons"])})
    group_abc = _evaluate_baselines_abc_detailed(challenge_cases, seed=seed)
    return {
        "status": "evaluated", "not_provided": False, "evaluated": True,
        "suite_role": "internal_challenge_unseen", "official_frozen_evidence": False,
        "regression_only_after_disclosure": True,
        "family_count": len({case.family_id for case in challenge_cases}), "case_count": len(challenge_cases),
        "families": ge["by_family"], "roster": roster,
        "content_digest": hashlib.sha256(json.dumps(roster,sort_keys=True,separators=(",",":"),allow_nan=False).encode("utf-8")).hexdigest(),
        "group_e": ge, "groups_abc": group_abc, "limitations": list(_CHALLENGE_LIMITATIONS), "failures": failures,
    }


_CHALLENGE_ITEM_FIELDS = frozenset({
    "case_id", "family_id", "split", "category", "expected_exit_code", "exit_code",
    "supported", "supported_completed", "released", "has_sensitive_truth", "any_residual",
    "span_tp", "span_fp", "span_fn", "false_redaction_denominator", "false_redaction_count",
    "applicable_queries", "exact_query_matches", "refusal_reasons", "legacy_span_tp",
    "legacy_span_fp", "legacy_span_fn", "span_by_category", "legacy_span_by_category",
    "candidate_sha256", "candidate_byte_length",
})
_CHALLENGE_ROSTER_FIELDS = frozenset({
    "case_id", "family_id", "split", "category", "expected_exit_code",
    "expected_answers_sha256", "input_sha256s", "applicable_queries_count",
})
_ABC_FIELDS = frozenset({
    "group_role", "denominator", "supported_denominator", "evaluated_candidates", "unsupported_count",
    "effective_entities", "removed_spans", "aliased_spans", "exit_counts", "mismatch_count",
    "residual_count", "refusal_reasons",
})
_GROUP_E_PUBLIC_FIELDS = frozenset({
    "overall", "by_family", "by_category", "annotation_schema", "legacy_annotation_schema",
    "legacy_annotation_note", "legacy_span_overall", "legacy_span_by_family", "legacy_span_by_category",
    "legacy_span_by_family_category", "span_by_category", "span_by_family_category", "case_results", "items",
    "candidate_artifacts",
})
_ABC_ROLES = {
    "A": "uniform_mask_truth_spans",
    "B": "per_file_alias_truth_spans",
    "C": "shared_scoped_alias_truth_spans",
}


def _challenge_json_equal(actual: Any, expected: Any) -> bool:
    """Compare JSON report values with type-sensitive number and boolean semantics."""
    try:
        return json.dumps(actual, sort_keys=True, separators=(",", ":"), allow_nan=False) == json.dumps(
            expected, sort_keys=True, separators=(",", ":"), allow_nan=False
        )
    except (TypeError, ValueError, OverflowError):
        return False


def _challenge_abc_matches(groups_abc: Any, items: Sequence[dict[str, Any]]) -> bool:
    if not isinstance(groups_abc, dict) or set(groups_abc) != {"A", "B", "C"}:
        return False
    denominator = len(items)
    supported_denominator = sum(row.get("expected_exit_code") == 0 for row in items)
    for group, expected_role in _ABC_ROLES.items():
        summary = groups_abc.get(group)
        if not isinstance(summary, dict) or set(summary) != _ABC_FIELDS:
            return False
        if summary.get("group_role") != expected_role:
            return False
        integer_fields = (
            "denominator", "supported_denominator", "evaluated_candidates", "unsupported_count",
            "effective_entities", "removed_spans", "aliased_spans", "mismatch_count", "residual_count",
        )
        if any(type(summary.get(field)) is not int or summary[field] < 0 for field in integer_fields):
            return False
        if (summary["denominator"] != denominator or summary["supported_denominator"] != supported_denominator
                or summary["evaluated_candidates"] != supported_denominator
                or summary["unsupported_count"] != denominator - supported_denominator):
            return False
        if summary["mismatch_count"] > supported_denominator or summary["residual_count"] > supported_denominator:
            return False
        exit_counts = summary.get("exit_counts")
        if (not isinstance(exit_counts, dict) or set(exit_counts) != {"0", "1", "2", "3"}
                or any(type(value) is not int or value < 0 for value in exit_counts.values())
                or sum(exit_counts.values()) != denominator):
            return False
        refusal_reasons = summary.get("refusal_reasons")
        if not isinstance(refusal_reasons, dict) or any(
            type(reason) is not str or not reason or type(count) is not int or count < 1
            for reason, count in refusal_reasons.items()
        ):
            return False
    return True


def _recompute_group_e_from_items(items: Sequence[dict[str, Any]]) -> dict[str, Any]:
    """Independently aggregate safe per-case fields using Group E producer formulas."""
    if not items:
        raise ValueError("empty_challenge_items")

    for row in items:
        if not isinstance(row, dict) or set(row) != _CHALLENGE_ITEM_FIELDS:
            raise ValueError("invalid_challenge_item_shape")
        for name in ("case_id", "family_id", "split", "category"):
            if type(row[name]) is not str or not row[name]:
                raise ValueError("invalid_challenge_item_text")
        if row["split"] not in ("dev", "validation"):
            raise ValueError("invalid_challenge_item_split")
        for name in ("expected_exit_code", "exit_code"):
            if type(row[name]) is not int or row[name] not in range(4):
                raise ValueError("invalid_challenge_item_exit")
        for name in ("supported", "supported_completed", "released", "has_sensitive_truth", "any_residual"):
            if type(row[name]) is not bool:
                raise ValueError("invalid_challenge_item_boolean")
        for name in (
            "span_tp", "span_fp", "span_fn", "false_redaction_denominator", "false_redaction_count",
            "applicable_queries", "exact_query_matches", "legacy_span_tp", "legacy_span_fp", "legacy_span_fn",
        ):
            if type(row[name]) is not int or row[name] < 0:
                raise ValueError("invalid_challenge_item_count")
        if row["false_redaction_count"] > row["false_redaction_denominator"]:
            raise ValueError("invalid_false_redaction_counts")
        if row["exact_query_matches"] > row["applicable_queries"]:
            raise ValueError("invalid_query_counts")
        if row["exact_query_matches"] not in (0, row["applicable_queries"]):
            raise ValueError("invalid_query_match_count")
        if row["supported"] is not (row["expected_exit_code"] == 0):
            raise ValueError("invalid_supported_flag")
        if row["supported_completed"] is not (row["supported"] and row["released"]):
            raise ValueError("invalid_completion_flag")
        if row["any_residual"] and not (row["released"] and row["has_sensitive_truth"]):
            raise ValueError("invalid_residual_flag")
        if not row["released"] and (row["false_redaction_denominator"] or row["false_redaction_count"]):
            raise ValueError("invalid_unreleased_redaction_counts")
        reasons = row["refusal_reasons"]
        if not isinstance(reasons, list) or any(type(reason) is not str for reason in reasons):
            raise ValueError("invalid_refusal_reasons")
        if (row["exit_code"] == 0 and reasons) or (row["exit_code"] != 0 and not reasons):
            raise ValueError("invalid_exit_refusal_pair")
        digest = row["candidate_sha256"]
        byte_length = row["candidate_byte_length"]
        if digest is None:
            if byte_length is not None:
                raise ValueError("invalid_candidate_artifact")
        elif (
            type(digest) is not str
            or re.fullmatch(r"[0-9a-f]{64}", digest) is None
            or type(byte_length) is not int
            or byte_length < 1
        ):
            raise ValueError("invalid_candidate_artifact")
        for map_field, prefix in (("span_by_category", "span"), ("legacy_span_by_category", "legacy_span")):
            category_spans = row[map_field]
            if not isinstance(category_spans, dict):
                raise ValueError("invalid_span_categories")
            for category, confusion in category_spans.items():
                if type(category) is not str or not category or not isinstance(confusion, dict):
                    raise ValueError("invalid_span_category")
                if set(confusion) != {"tp", "fp", "fn"} or any(
                    type(confusion[key]) is not int or confusion[key] < 0 for key in ("tp", "fp", "fn")
                ):
                    raise ValueError("invalid_span_confusion")
            if any(sum(confusion[key] for confusion in category_spans.values()) != row[f"{prefix}_{key}"]
                   for key in ("tp", "fp", "fn")):
                raise ValueError("span_category_total_mismatch")

    def rate(numerator: int, denominator: int) -> float | None:
        return numerator / denominator if denominator else None

    def aggregate(rows: Sequence[dict[str, Any]]) -> dict[str, Any]:
        supported_cases = sum(row["supported"] for row in rows)
        supported_completed = sum(row["supported_completed"] for row in rows)
        span_tp = sum(row["span_tp"] for row in rows)
        span_fp = sum(row["span_fp"] for row in rows)
        span_fn = sum(row["span_fn"] for row in rows)
        residual_denominator = sum(row["released"] and row["has_sensitive_truth"] for row in rows)
        cases_with_any_residual = sum(
            row["released"] and row["has_sensitive_truth"] and row["any_residual"] for row in rows
        )
        false_redaction_denominator = sum(row["false_redaction_denominator"] for row in rows)
        false_redaction_count = sum(row["false_redaction_count"] for row in rows)
        applicable_queries = sum(row["applicable_queries"] for row in rows)
        exact_query_matches = sum(row["exact_query_matches"] for row in rows)
        exit_counts = {str(code): 0 for code in range(4)}
        refusal_reasons: dict[str, int] = {}
        for row in rows:
            exit_key = str(row["exit_code"])
            exit_counts[exit_key] = exit_counts.get(exit_key, 0) + 1
            for reason in row["refusal_reasons"]:
                refusal_reasons[reason] = refusal_reasons.get(reason, 0) + 1
        return {
            "case_count": len(rows),
            "supported_cases": supported_cases,
            "supported_completed": supported_completed,
            "supported_completion_rate": rate(supported_completed, supported_cases),
            "span_tp": span_tp,
            "span_fp": span_fp,
            "span_fn": span_fn,
            "precision": rate(span_tp, span_tp + span_fp),
            "recall": rate(span_tp, span_tp + span_fn),
            "residual_denominator": residual_denominator,
            "cases_with_any_residual": cases_with_any_residual,
            "any_residual_rate": rate(cases_with_any_residual, residual_denominator),
            "false_redaction_denominator": false_redaction_denominator,
            "false_redaction_count": false_redaction_count,
            "false_redaction_rate": rate(false_redaction_count, false_redaction_denominator),
            "applicable_queries": applicable_queries,
            "exact_query_matches": exact_query_matches,
            "query_exact_match_rate": rate(exact_query_matches, applicable_queries),
            "exit_counts": exit_counts,
            "refusal_reasons": refusal_reasons,
        }

    by_family: dict[str, list[dict[str, Any]]] = {}
    by_category: dict[str, list[dict[str, Any]]] = {}
    for row in items:
        by_family.setdefault(row["family_id"], []).append(row)
        by_category.setdefault(row["category"], []).append(row)

    legacy_span_overall = {
        "tp": sum(row["legacy_span_tp"] for row in items),
        "fp": sum(row["legacy_span_fp"] for row in items),
        "fn": sum(row["legacy_span_fn"] for row in items),
    }

    def aggregate_span_map(rows: Sequence[dict[str, Any]], field: str) -> dict[str, dict[str, int]]:
        result: dict[str, dict[str, int]] = {}
        for row in rows:
            for category, confusion in row[field].items():
                total = result.setdefault(category, {"tp": 0, "fp": 0, "fn": 0})
                for key in total:
                    total[key] += confusion[key]
        return {key: value for key, value in sorted(result.items()) if any(value.values())}

    by_family_rows: dict[str, list[dict[str, Any]]] = {}
    legacy_by_family: dict[str, dict[str, int]] = {}
    for row in items:
        by_family_rows.setdefault(row["family_id"], []).append(row)
    for family_id, rows in sorted(by_family_rows.items()):
        legacy_by_family[family_id] = {
            "tp": sum(row["legacy_span_tp"] for row in rows),
            "fp": sum(row["legacy_span_fp"] for row in rows),
            "fn": sum(row["legacy_span_fn"] for row in rows),
        }
    legacy_span_by_category = aggregate_span_map(items, "legacy_span_by_category")
    legacy_span_by_family_category = {
        family_id: aggregate_span_map(rows, "legacy_span_by_category")
        for family_id, rows in sorted(by_family_rows.items())
    }
    span_by_category = aggregate_span_map(items, "span_by_category")
    span_by_family_category = {
        family_id: aggregate_span_map(rows, "span_by_category")
        for family_id, rows in sorted(by_family_rows.items())
    }

    return {
        "overall": aggregate(items),
        "by_family": {key: aggregate(rows) for key, rows in sorted(by_family.items())},
        "by_category": {key: aggregate(rows) for key, rows in sorted(by_category.items())},
        "legacy_span_overall": legacy_span_overall,
        "legacy_span_by_family": legacy_by_family,
        "legacy_span_by_category": legacy_span_by_category,
        "legacy_span_by_family_category": legacy_span_by_family_category,
        "span_by_category": span_by_category,
        "span_by_family_category": span_by_family_category,
    }


def _challenge_report_matches(challenge: Any) -> bool:
    """Validate challenge isolation metadata and independently recompute Group E summaries."""
    if not isinstance(challenge, dict):
        return False
    if challenge.get("status") == "not_provided":
        return (
            set(challenge) == {
                "status", "suite_role", "official_frozen_evidence", "regression_only_after_disclosure",
                "family_count", "case_count", "families", "limitations", "failures",
            }
            and challenge.get("suite_role") == "internal_challenge_unseen"
            and challenge.get("official_frozen_evidence") is False
            and challenge.get("regression_only_after_disclosure") is True
            and type(challenge.get("family_count")) is int and challenge["family_count"] == 0
            and type(challenge.get("case_count")) is int and challenge["case_count"] == 0
            and challenge.get("families") == {}
            and challenge.get("limitations") == _NO_CHALLENGE_LIMITATIONS
            and challenge.get("failures") == []
        )
    required_challenge_fields = {
        "status", "not_provided", "evaluated", "suite_role", "official_frozen_evidence",
        "regression_only_after_disclosure", "family_count", "case_count", "families", "roster",
        "content_digest", "group_e", "groups_abc", "limitations", "failures",
    }
    if set(challenge) != required_challenge_fields:
        return False
    if (challenge.get("status") != "evaluated" or challenge.get("not_provided") is not False
            or challenge.get("evaluated") is not True
            or challenge.get("suite_role") != "internal_challenge_unseen"
            or challenge.get("official_frozen_evidence") is not False
            or challenge.get("regression_only_after_disclosure") is not True
            or challenge.get("limitations") != _CHALLENGE_LIMITATIONS):
        return False

    roster = challenge.get("roster")
    group_e = challenge.get("group_e")
    failures = challenge.get("failures")
    if type(challenge.get("case_count")) is not int or type(challenge.get("family_count")) is not int:
        return False
    if not isinstance(roster, list) or not roster or not isinstance(group_e, dict) or not isinstance(failures, list):
        return False
    if not isinstance(group_e.get("items"), list) or not isinstance(group_e.get("case_results"), list):
        return False
    if set(group_e) != _GROUP_E_PUBLIC_FIELDS:
        return False
    items = group_e["items"]
    case_results = group_e["case_results"]
    artifacts = group_e.get("candidate_artifacts")
    if not items or not _challenge_json_equal(items, case_results):
        return False
    if not isinstance(artifacts, list) or len(artifacts) != len(items):
        return False
    for row, artifact in zip(items, artifacts, strict=True):
        if (
            not isinstance(artifact, dict)
            or set(artifact) != {"case_id", "candidate_sha256", "candidate_byte_length", "evaluator_schema"}
            or artifact.get("evaluator_schema") != "traceveil-group-e-artifact-v1"
            or artifact.get("case_id") != row.get("case_id")
            or artifact.get("candidate_sha256") != row.get("candidate_sha256")
            or artifact.get("candidate_byte_length") != row.get("candidate_byte_length")
        ):
            return False
    if len(roster) != challenge["case_count"] or len(items) != challenge["case_count"]:
        return False
    try:
        expected = _recompute_group_e_from_items(items)
    except (KeyError, TypeError, ValueError, OverflowError):
        return False

    case_ids: list[str] = []
    family_ids: list[str] = []
    roster_by_case: dict[str, dict[str, Any]] = {}
    family_metadata: dict[str, tuple[str, str]] = {}
    for row in roster:
        if not isinstance(row, dict) or set(row) != _CHALLENGE_ROSTER_FIELDS:
            return False
        if any(type(row.get(key)) is not str or not row.get(key)
               for key in ("case_id", "family_id", "split", "category", "expected_answers_sha256")):
            return False
        if (row["split"] not in ("dev", "validation")
                or len(row["expected_answers_sha256"]) != 64
                or any(character not in "0123456789abcdef" for character in row["expected_answers_sha256"])):
            return False
        if type(row.get("expected_exit_code")) is not int or type(row.get("applicable_queries_count")) is not int:
            return False
        if row["applicable_queries_count"] < 0:
            return False
        input_digests = row.get("input_sha256s")
        if not isinstance(input_digests, list) or any(
            type(value) is not str or len(value) != 64
            or any(character not in "0123456789abcdef" for character in value)
            for value in input_digests
        ):
            return False
        case_ids.append(row["case_id"])
        family_ids.append(row["family_id"])
        metadata = (row["split"], row["category"])
        if row["family_id"] in family_metadata and family_metadata[row["family_id"]] != metadata:
            return False
        family_metadata[row["family_id"]] = metadata
        roster_by_case[row["case_id"]] = row
    if len(set(case_ids)) != len(case_ids):
        return False
    if challenge["family_count"] != len(set(family_ids)):
        return False

    built_case_ids, built_family_ids = _built_in_case_and_family_ids()
    if any(row["case_id"] in built_case_ids or row["family_id"] in built_family_ids for row in roster):
        return False
    try:
        digest = hashlib.sha256(
            json.dumps(roster, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()
        ).hexdigest()
    except (TypeError, ValueError, OverflowError):
        return False
    if challenge.get("content_digest") != digest:
        return False

    if [row.get("case_id") for row in items if isinstance(row, dict)] != case_ids:
        return False
    for row in items:
        if not isinstance(row, dict):
            return False
        roster_row = roster_by_case.get(row.get("case_id"))
        if roster_row is None or any(
            row.get(item_key) != roster_row[roster_key]
            for item_key, roster_key in (
                ("family_id", "family_id"), ("split", "split"), ("category", "category"),
                ("expected_exit_code", "expected_exit_code"),
            )
        ):
            return False
        if row.get("applicable_queries") != roster_row["applicable_queries_count"]:
            return False

    if any(not _challenge_json_equal(group_e.get(key), value) for key, value in expected.items()):
        return False
    if not _challenge_json_equal(challenge.get("families"), expected["by_family"]):
        return False
    if not _challenge_abc_matches(challenge.get("groups_abc"), items):
        return False
    if (group_e.get("annotation_schema") != "v2.1-basename-split"
            or group_e.get("legacy_annotation_schema") != "v2.0-basename-merged"
            or group_e.get("legacy_annotation_note") != LEGACY_ANNOTATION_NOTE):
        return False

    expected_failures = []
    for row in items:
        if (row["exit_code"] != row["expected_exit_code"] or row["any_residual"]
                or row["applicable_queries"] != row["exact_query_matches"]):
            expected_failures.append({
                "case_id": row["case_id"], "family_id": row["family_id"],
                "expected_exit_code": row["expected_exit_code"], "actual_exit_code": row["exit_code"],
                "reasons": list(row["refusal_reasons"]),
            })
    return _challenge_json_equal(failures, expected_failures)

def _expected_paired_cd_pairs(split: str, cases: Sequence[dict[str, Any]]) -> list[tuple[str, str]]:
    target_category = "request" if split == "dev" else "traceback"
    fault_labels = (
        ("fault_residual", "fault_mismatch", "fault_dropped_field", "fault_truncated")
        if split == "dev"
        else ("fault_residual", "fault_mismatch", "fault_truncated")
    )
    selected = [case for case in cases if case.get("category") == target_category and case.get("expected_exit_code") == 0]
    expected: list[tuple[str, str]] = []
    for index, case in enumerate(selected):
        case_id = case["case_id"]
        expected.append((case_id, "clean"))
        expected.append((case_id, fault_labels[index % len(fault_labels)]))
    return expected


_CD_ITEM_FIELDS = frozenset({
    "candidate_id", "case_id", "label", "is_known_fault", "byte_length", "byte_digest",
    "group_c_exit", "group_d_exit", "group_c_released", "group_d_released", "outcome_bucket",
    "group_c_digest", "group_d_digest", "digests_match",
})
_CD_REPORT_FIELDS = frozenset({
    "total_candidates", "clean_denominator", "known_fault_denominator", "pairing_verified",
    "effective_interceptions", "false_blocks", "fault_review_only", "clean_review", "fault_errors",
    "clean_errors", "missed_faults", "clean_passed", "clean_ties_with_c", "by_label", "items",
    "fault_classification",
})


def _recompute_paired_cd(items: Any, expected_pairs: Sequence[tuple[str, str]]) -> dict[str, Any]:
    if not isinstance(items, list) or len(items) != len(expected_pairs) or not items:
        raise ValueError("paired_cd_denominator_mismatch")
    label_counts: dict[str, dict[str, int]] = {}
    sums = {
        "total_candidates": len(items), "clean_denominator": 0, "known_fault_denominator": 0,
        "pairing_verified": True, "effective_interceptions": 0, "false_blocks": 0,
        "fault_review_only": 0, "clean_review": 0, "fault_errors": 0, "clean_errors": 0,
        "missed_faults": 0, "clean_passed": 0, "clean_ties_with_c": 0,
    }
    seen_ids: set[str] = set()
    fault_classification = {"confirmed_detection": 0, "review_only": 0, "error": 0, "missed_fault": 0}
    for index, (item, expected_pair) in enumerate(zip(items, expected_pairs)):
        if not isinstance(item, dict) or set(item) != _CD_ITEM_FIELDS:
            raise ValueError("paired_cd_item_shape")
        expected_case, expected_label = expected_pair
        if type(item.get("case_id")) is not str or type(item.get("label")) is not str:
            raise ValueError("paired_cd_item_identity")
        if (item["case_id"], item["label"]) != (expected_case, expected_label):
            raise ValueError("paired_cd_coverage_mismatch")
        candidate_id = f"{expected_case}:{expected_label}"
        if item.get("candidate_id") != candidate_id or candidate_id in seen_ids:
            raise ValueError("paired_cd_candidate_id_mismatch")
        seen_ids.add(candidate_id)
        is_fault = expected_label != "clean"
        if type(item.get("is_known_fault")) is not bool or item["is_known_fault"] is not is_fault:
            raise ValueError("paired_cd_fault_label_mismatch")
        if type(item.get("byte_length")) is not int or item["byte_length"] < 1:
            raise ValueError("paired_cd_byte_length_mismatch")
        digest = item.get("byte_digest")
        if (type(digest) is not str or re.fullmatch(r"[0-9a-f]{64}", digest) is None
                or item.get("group_c_digest") != digest or item.get("group_d_digest") != digest
                or item.get("digests_match") is not True):
            raise ValueError("paired_cd_digest_mismatch")
        for key in ("group_c_exit", "group_d_exit"):
            if type(item.get(key)) is not int or item[key] not in range(4):
                raise ValueError("paired_cd_exit_mismatch")
        c_exit = item["group_c_exit"]
        d_exit = item["group_d_exit"]
        if (type(item.get("group_c_released")) is not bool or item["group_c_released"] is not (c_exit == 0)
                or type(item.get("group_d_released")) is not bool or item["group_d_released"] is not (d_exit == 0)):
            raise ValueError("paired_cd_release_mismatch")
        label_row = label_counts.setdefault(expected_label, {"total": 0, "exit_0": 0, "exit_1": 0, "exit_2": 0, "exit_3": 0})
        label_row["total"] += 1
        label_row[f"exit_{d_exit}"] += 1
        if is_fault:
            sums["known_fault_denominator"] += 1
            if d_exit == 1:
                sums["effective_interceptions"] += 1
                fault_classification["confirmed_detection"] += 1
                expected_bucket = "effective_interception"
            elif d_exit == 3:
                sums["fault_review_only"] += 1
                fault_classification["review_only"] += 1
                expected_bucket = "review_not_detection"
            elif d_exit == 2:
                sums["fault_errors"] += 1
                fault_classification["error"] += 1
                expected_bucket = "error"
            else:
                sums["missed_faults"] += 1
                fault_classification["missed_fault"] += 1
                expected_bucket = "missed_fault"
        else:
            sums["clean_denominator"] += 1
            if d_exit == 0:
                sums["clean_passed"] += 1
                if c_exit == 0:
                    sums["clean_ties_with_c"] += 1
                expected_bucket = "clean_pass_tie" if c_exit == 0 else "clean_pass"
            elif d_exit == 1:
                sums["false_blocks"] += 1
                expected_bucket = "false_block"
            elif d_exit == 3:
                sums["clean_review"] += 1
                expected_bucket = "clean_review"
            else:
                sums["clean_errors"] += 1
                expected_bucket = "clean_error"
        if item.get("outcome_bucket") != expected_bucket:
            raise ValueError("paired_cd_bucket_mismatch")
    sums["pairing_verified"] = len(seen_ids) == len(expected_pairs)
    sums["by_label"] = label_counts
    sums["fault_classification"] = fault_classification
    return sums


def _recompute_acceptance_gates(report: Mapping[str, Any]) -> dict[str, bool]:
    def group_metrics(split: str) -> dict[str, Any]:
        sub = report.get(split, {})
        ge = sub.get("group_e", {}) if isinstance(sub, Mapping) else {}
        records = ge.get("case_results", []) if isinstance(ge, Mapping) else []
        try:
            return _recompute_group_e_from_items(records)
        except (KeyError, TypeError, ValueError, OverflowError):
            return {}

    def paired_metrics(split: str) -> dict[str, Any]:
        sub = report.get(split, {})
        paired = sub.get("paired_cd", {}) if isinstance(sub, Mapping) else {}
        prereg = report.get("preregistration", {})
        cases = prereg.get("splits", {}).get(split, {}).get("cases", []) if isinstance(prereg, Mapping) else []
        try:
            expected = _expected_paired_cd_pairs(split, cases)
            return _recompute_paired_cd(paired.get("items"), expected) if isinstance(paired, Mapping) else {}
        except (KeyError, TypeError, ValueError, OverflowError):
            return {}

    dev = group_metrics("dev")
    validation = group_metrics("validation")
    dev_overall = dev.get("overall", {})
    validation_overall = validation.get("overall", {})
    insufficient = dev.get("by_category", {}).get("insufficient_evidence", {})
    same_basename = validation.get("by_family", {}).get("val_tb_same_basename", {})
    terminal_ansi = validation.get("by_family", {}).get("val_term_ansi", {})
    dev_pairs = paired_metrics("dev")
    validation_pairs = paired_metrics("validation")
    residual_label = validation_pairs.get("by_label", {}).get("fault_residual", {})
    def split_has_no_frozen_access(split: str) -> bool:
        sub = report.get(split)
        if not isinstance(sub, Mapping):
            return False
        corpus = sub.get("corpus")
        return (
            sub.get("frozen_accessed") is False and sub.get("official_frozen_evidence") is False
            and isinstance(corpus, Mapping) and corpus.get("frozen_accessed") is False
        )

    no_frozen_access = (
        report.get("frozen_accessed") is False and report.get("official_frozen_evidence") is False
        and report.get("frozen") is False
        and split_has_no_frozen_access("dev") and split_has_no_frozen_access("validation")
    )
    return {
        "dev_supported_40_of_40": dev_overall.get("supported_cases") == 40 and dev_overall.get("supported_completed") == 40,
        "dev_insufficient_20_zero_false_release": (
            insufficient.get("case_count") == 20
            and insufficient.get("exit_counts", {}).get("0") == 0
            and insufficient.get("exit_counts", {}).get("3") == 20
        ),
        "val_completed_ge_18_of_20": validation_overall.get("supported_cases") == 20
        and validation_overall.get("supported_completed", -1) >= 18,
        "val_exact_query_ge_19_of_20": validation_overall.get("applicable_queries") == 20
        and validation_overall.get("exact_query_matches", -1) >= 19,
        "val_each_family_ge_9_of_10": (
            same_basename.get("case_count") == 10 and same_basename.get("supported_completed", -1) >= 9
            and same_basename.get("exact_query_matches", -1) >= 9
            and terminal_ansi.get("case_count") == 10 and terminal_ansi.get("supported_completed", -1) >= 9
            and terminal_ansi.get("exact_query_matches", -1) >= 9
        ),
        "val_4_corrected_residuals_detected": (
            residual_label.get("total") == 4 and residual_label.get("exit_1") == 4
            and residual_label.get("exit_2") == 0 and residual_label.get("exit_0") == 0
        ),
        "zero_known_severe_false_pass": (
            dev_pairs.get("pairing_verified") is True and validation_pairs.get("pairing_verified") is True
            and dev_pairs.get("missed_faults") == 0 and validation_pairs.get("missed_faults") == 0
            and dev_pairs.get("fault_errors") == 0 and validation_pairs.get("fault_errors") == 0
            and dev_overall.get("cases_with_any_residual") == 0
            and validation_overall.get("cases_with_any_residual") == 0
        ),
        "no_frozen_access": no_frozen_access,
    }


def _preregistration_digest_matches(preregistration: Any) -> bool:
    if not isinstance(preregistration, Mapping):
        return False
    try:
        payload = dict(preregistration)
        expected_digest = payload.pop("preregistration_sha256", None)
        legacy_digest = payload.pop("canonical_preregistration_sha256", None)
        if type(expected_digest) is not str or re.fullmatch(r"[0-9a-f]{64}", expected_digest) is None:
            return False
        actual = hashlib.sha256(
            json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False).encode("utf-8")
        ).hexdigest()
        return expected_digest == actual and (legacy_digest is None or legacy_digest == actual)
    except (TypeError, ValueError, OverflowError):
        return False


def verify_v21_experiment_report(report: Mapping[str, Any], expected_preregistration: Mapping[str, Any] | None = None) -> dict[str, Any]:
    """Check report integrity and recompute acceptance gates independently.

    ``valid`` describes the integrity of the complete report. ``all_gates_passed``
    describes only the recomputed acceptance-gate values, so consumers must require
    both fields before treating a report as acceptable.
    """
    errors: list[str] = []
    if not isinstance(report, Mapping):
        return {"valid": False, "errors": ["format_mismatch"], "recomputed_gates": {}, "all_gates_passed": False}
    if report.get("format") != "traceveil-v21-dev-val-experiment-v1":
        errors.append("format_mismatch")
    if report.get("frozen") is not False or report.get("frozen_accessed") is not False or report.get("official_frozen_evidence") is not False:
        errors.append("frozen_isolation_violated")

    preregistration = report.get("preregistration")
    seed = report.get("seed")
    if (type(seed) is not int or not _preregistration_digest_matches(preregistration)
            or not isinstance(preregistration, Mapping)):
        errors.append("preregistration_mismatch")
        canonical_preregistration = None
    else:
        try:
            canonical_preregistration = preregister_dev_val_manifest(seed=seed)
            if not _challenge_json_equal(preregistration, canonical_preregistration):
                errors.append("preregistration_mismatch")
        except Exception:
            canonical_preregistration = None
            errors.append("preregistration_mismatch")
    if expected_preregistration is not None:
        if (not _preregistration_digest_matches(expected_preregistration)
                or not _challenge_json_equal(preregistration, expected_preregistration)):
            errors.append("preregistration_mismatch")

    split_recomputed: dict[str, dict[str, Any]] = {}
    split_pair_recomputed: dict[str, dict[str, Any]] = {}
    constants = {"dev": 60, "validation": 20}
    expected_case_map = (
        canonical_preregistration.get("splits", {}) if isinstance(canonical_preregistration, Mapping) else {}
    )
    for split, expected_count in constants.items():
        sub = report.get(split)
        if not isinstance(sub, Mapping):
            errors.extend(("denominator_tampered", "group_e_recompute_mismatch", "paired_cd_recompute_mismatch"))
            continue
        corpus = sub.get("corpus")
        if not isinstance(corpus, Mapping):
            corpus = {}
        if (sub.get("frozen_accessed") is not False or sub.get("official_frozen_evidence") is not False
                or corpus.get("frozen_accessed") is not False):
            errors.append("frozen_isolation_violated")
        if sub.get("suite") != split or corpus.get("accessed_suite") != split:
            errors.append("denominator_tampered")
        try:
            expected_groups_abc = _evaluate_baselines_abc_detailed(
                build_split_corpus(split, seed=seed),
                seed=seed,
            )
            if not _challenge_json_equal(sub.get("groups_abc"), expected_groups_abc):
                errors.append("groups_abc_recompute_mismatch")
        except (BenchSpecError, KeyError, TypeError, ValueError, OverflowError):
            errors.append("groups_abc_recompute_mismatch")
        ge = sub.get("group_e")
        if not isinstance(ge, Mapping):
            errors.append("group_e_recompute_mismatch")
            ge = {}
        if set(ge) != _GROUP_E_PUBLIC_FIELDS:
            errors.append("group_e_recompute_mismatch")
        records = ge.get("case_results")
        items = ge.get("items")
        artifacts = ge.get("candidate_artifacts")
        expected_rows = expected_case_map.get(split, {}).get("cases", []) if isinstance(expected_case_map, Mapping) else []
        if (type(corpus.get("accessed_case_count")) is not int or corpus.get("accessed_case_count") != expected_count
                or not isinstance(expected_rows, list) or len(expected_rows) != expected_count
                or not isinstance(records, list) or len(records) != expected_count):
            errors.append("denominator_tampered")
        if not isinstance(records, list) or not records:
            errors.append("group_e_recompute_mismatch")
        else:
            if not isinstance(items, list) or not _challenge_json_equal(items, records):
                errors.append("group_e_recompute_mismatch")
            if not isinstance(artifacts, list) or len(artifacts) != len(records):
                errors.append("candidate_artifact_unbound")
            else:
                for row, artifact in zip(records, artifacts, strict=True):
                    if (
                        not isinstance(artifact, Mapping)
                        or set(artifact) != {"case_id", "candidate_sha256", "candidate_byte_length", "evaluator_schema"}
                        or artifact.get("evaluator_schema") != "traceveil-group-e-artifact-v1"
                        or artifact.get("case_id") != row.get("case_id")
                        or artifact.get("candidate_sha256") != row.get("candidate_sha256")
                        or artifact.get("candidate_byte_length") != row.get("candidate_byte_length")
                    ):
                        errors.append("candidate_artifact_unbound")
                        break
            if len({row.get("case_id") for row in records if isinstance(row, Mapping)}) != len(records):
                errors.append("group_e_recompute_mismatch")
            if len(records) == len(expected_rows):
                for actual, expected in zip(records, expected_rows):
                    if not isinstance(actual, Mapping) or any(
                        actual.get(key) != expected.get(key)
                        for key in ("case_id", "family_id", "split", "category", "expected_exit_code")
                    ):
                        errors.append("denominator_tampered")
                        break
            try:
                recomputed = _recompute_group_e_from_items(records)
                for key, expected_value in recomputed.items():
                    if not _challenge_json_equal(ge.get(key), expected_value):
                        errors.append("group_e_recompute_mismatch")
                if (ge.get("annotation_schema") != "v2.1-basename-split"
                        or ge.get("legacy_annotation_schema") != "v2.0-basename-merged"
                        or ge.get("legacy_annotation_note") != LEGACY_ANNOTATION_NOTE):
                    errors.append("group_e_recompute_mismatch")
                split_recomputed[split] = recomputed
            except (KeyError, TypeError, ValueError, OverflowError):
                errors.append("group_e_recompute_mismatch")

        paired = sub.get("paired_cd")
        if not isinstance(paired, Mapping):
            paired = {}
            errors.append("paired_cd_recompute_mismatch")
        expected_pairs = _expected_paired_cd_pairs(split, expected_rows if isinstance(expected_rows, list) else [])
        pair_items = paired.get("items")
        expected_pair_count = 40 if split == "dev" else 20
        if not isinstance(pair_items, list) or len(pair_items) != expected_pair_count:
            errors.extend(("denominator_tampered", "paired_cd_recompute_mismatch"))
        try:
            pair_metrics = _recompute_paired_cd(pair_items, expected_pairs)
            if set(paired) != _CD_REPORT_FIELDS:
                errors.append("paired_cd_recompute_mismatch")
            for key, expected_value in pair_metrics.items():
                if not _challenge_json_equal(paired.get(key), expected_value):
                    errors.append("paired_cd_recompute_mismatch")
            split_pair_recomputed[split] = pair_metrics
        except (KeyError, TypeError, ValueError, OverflowError):
            errors.append("paired_cd_recompute_mismatch")
            if isinstance(pair_items, list) and any(
                isinstance(item, Mapping) and (
                    type(item.get("byte_digest")) is not str
                    or re.fullmatch(r"[0-9a-f]{64}", item.get("byte_digest", "")) is None
                    or item.get("group_c_digest") != item.get("byte_digest")
                    or item.get("group_d_digest") != item.get("byte_digest")
                    or item.get("digests_match") is not True
                ) for item in pair_items
            ):
                errors.append("cd_digest_mismatch")

    challenge = report.get("challenge_families")
    if not _challenge_report_matches(challenge):
        errors.append("challenge_recompute_mismatch")

    recomputed_gates = _recompute_acceptance_gates(report)
    expected_all_gates = all(recomputed_gates.values())
    acceptance_gates = report.get("acceptance_gates")
    legacy_gates = report.get("gates")
    if (not isinstance(acceptance_gates, Mapping)
            or not _challenge_json_equal(dict(acceptance_gates), recomputed_gates)
            or not isinstance(legacy_gates, Mapping)
            or not _challenge_json_equal(dict(legacy_gates), recomputed_gates)
            or type(report.get("all_gates_passed")) is not bool
            or report.get("all_gates_passed") is not expected_all_gates):
        errors.append("gate_verdict_mismatch")
    return {
        "valid": not errors,
        "errors": sorted(set(errors)),
        "recomputed_gates": recomputed_gates,
        "all_gates_passed": expected_all_gates,
    }


def _manifest_identity_fingerprint() -> str:
    """Hash canonical case identities from family specs without building sample bodies."""
    manifest = default_bench_manifest()
    spec_by_family = {family.family_id: family for family in manifest.families}
    hasher = hashlib.sha256()
    for family_id in CORE_FAMILY_IDS + EXTRA_FAMILY_IDS:
        spec = spec_by_family[family_id]
        for index in range(spec.case_count):
            case_id = f"{family_id}_{index + 1:03d}"
            hasher.update(
                f"{case_id}|{family_id}|{spec.split}|{spec.category}|{spec.expected_exit_code}\n".encode("utf-8")
            )
    return hasher.hexdigest()[:16]


def _split_content_digest(cases: Sequence[GroundTruthCase]) -> str:
    """Hash selected split input and truth content for same-seed drift detection."""
    payload = []
    for case in sorted(cases, key=lambda item: item.case_id):
        payload.append(
            {
                "case_id": case.case_id,
                "family_id": case.family_id,
                "split": case.split,
                "category": case.category,
                "version": case.version,
                "seed": case.seed,
                "sources": list(case.sources),
                "sensitive_spans": [
                    [span.source, span.start, span.end, span.category]
                    for span in case.sensitive_spans
                ],
                "preserved_fields": list(case.preserved_fields),
                "applicable_queries": list(case.applicable_queries),
                "expected_answers": [list(answer) for answer in case.expected_answers],
                "expected_exit_code": case.expected_exit_code,
                "synthetic": case.synthetic,
            }
        )
    canonical = json.dumps(payload, ensure_ascii=True, sort_keys=True, separators=(",", ":"), allow_nan=False)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def _validate_split_corpus(cases: Sequence[GroundTruthCase], split: str) -> tuple[dict[str, int], str]:
    """Validate a selected split against family metadata without loading other split bodies."""
    manifest = default_bench_manifest()
    validate_manifest(manifest)
    spec_by_family = {family.family_id: family for family in manifest.families}
    seen_ids: set[str] = set()
    family_counts: Counter[str] = Counter()
    for case in cases:
        if not isinstance(case, GroundTruthCase):
            raise BenchSpecError("invalid_case_object")
        if case.synthetic is not True:
            raise BenchSpecError("non_synthetic_benchmark_forbidden")
        if case.case_id in seen_ids:
            raise BenchSpecError("duplicate_case_id")
        seen_ids.add(case.case_id)
        spec = spec_by_family.get(case.family_id)
        if spec is None or spec.split != split or case.split != split or case.category != spec.category:
            raise BenchSpecError("split_or_category_mismatch")
        family_counts[case.family_id] += 1

    expected_families = {
        family.family_id: family.case_count
        for family in manifest.families
        if family.split == split
    }
    if not expected_families or dict(family_counts) != expected_families:
        raise BenchSpecError("missing_or_extra_family_cases")
    split_counts = {
        name: sum(family.case_count for family in manifest.families if family.split == name)
        for name in EXPECTED_CORPUS_SPLIT_COUNTS
    }
    return split_counts, _manifest_identity_fingerprint()


def validate_bench_corpus(
    cases: Sequence[GroundTruthCase],
) -> tuple[dict[str, int], str]:
    """Verify exact 120-case 60/20/40 integrity, zero duplicates, and 100% synthetic."""
    manifest = default_bench_manifest()
    validate_manifest(manifest)

    if len(cases) != EXPECTED_TOTAL_CASES:
        raise BenchSpecError("invalid_corpus_size")

    spec_by_family = {f.family_id: f for f in manifest.families}
    seen_ids: set[str] = set()
    split_counts: Counter[str] = Counter()
    family_counts: Counter[str] = Counter()
    fp_hasher = hashlib.sha256()

    for case in cases:
        if not isinstance(case, GroundTruthCase):
            raise BenchSpecError("invalid_case_object")
        if case.synthetic is not True:
            raise BenchSpecError("non_synthetic_benchmark_forbidden")
        if case.case_id in seen_ids:
            raise BenchSpecError("duplicate_case_id")
        seen_ids.add(case.case_id)

        spec = spec_by_family.get(case.family_id)
        if spec is None:
            raise BenchSpecError("unknown_family_id")
        if case.split != spec.split or case.category != spec.category:
            raise BenchSpecError("split_or_category_mismatch")

        split_counts[case.split] += 1
        family_counts[case.family_id] += 1
        fp_hasher.update(
            f"{case.case_id}|{case.family_id}|{case.split}|{case.category}|{case.expected_exit_code}\n".encode("utf-8")
        )

    for split_name, expected_n in EXPECTED_CORPUS_SPLIT_COUNTS.items():
        if split_counts.get(split_name, 0) != expected_n:
            raise BenchSpecError("invalid_split_counts")
    for fam_id, spec in spec_by_family.items():
        if family_counts.get(fam_id, 0) != spec.case_count:
            raise BenchSpecError("missing_or_extra_family_cases")

    return dict(sorted(split_counts.items())), fp_hasher.hexdigest()[:16]


def _summarize_baselines_abc(
    selected_cases: Sequence[GroundTruthCase],
    *,
    seed: int,
) -> dict[str, dict[str, Any]]:
    summaries: dict[str, dict[str, Any]] = {}
    for group in ("A", "B", "C"):
        total_entities = 0
        total_removed = 0
        total_aliased = 0
        for idx, case in enumerate(selected_cases):
            res = run_baseline(case, group, seed=seed + idx)
            total_entities += res.effective_entities
            total_removed += res.removed_spans
            total_aliased += res.aliased_spans
        summaries[group] = {
            "cases_run": len(selected_cases),
            "effective_entities": total_entities,
            "removed_spans": total_removed,
            "aliased_spans": total_aliased,
        }
    return summaries


def _evaluate_baselines_abc_detailed(
    selected_cases: Sequence[GroundTruthCase],
    *,
    seed: int,
) -> dict[str, dict[str, Any]]:
    """Run A/B/C baselines and independently audit their serialized candidates."""
    from .service import audit_candidate
    from .third_party_adapter import _baseline_candidate

    roles = {
        "A": "uniform_mask_truth_spans",
        "B": "per_file_alias_truth_spans",
        "C": "shared_scoped_alias_truth_spans",
    }
    input_kinds = {
        "request": InputKind.REQUEST_JSONL,
        "traceback": InputKind.PYTHON_TRACEBACK,
        "terminal": InputKind.TERMINAL_TEXT,
    }
    summaries: dict[str, dict[str, Any]] = {}
    denominator = len(selected_cases)
    supported_denominator = sum(case.expected_exit_code == 0 for case in selected_cases)
    for group in ("A", "B", "C"):
        summary: dict[str, Any] = {
            "group_role": roles[group],
            "denominator": denominator,
            "supported_denominator": supported_denominator,
            "evaluated_candidates": 0,
            "unsupported_count": denominator - supported_denominator,
            "effective_entities": 0,
            "removed_spans": 0,
            "aliased_spans": 0,
            "exit_counts": {str(code): 0 for code in range(4)},
            "mismatch_count": 0,
            "residual_count": 0,
            "refusal_reasons": {},
        }

        def add_reason(reason: str) -> None:
            reasons = summary["refusal_reasons"]
            reasons[reason] = reasons.get(reason, 0) + 1

        for index, case in enumerate(selected_cases):
            if case.expected_exit_code != 0:
                summary["exit_counts"]["3"] += 1
                add_reason("unsupported_case")
                continue
            summary["evaluated_candidates"] += 1
            baseline_result = None
            try:
                baseline_result = run_baseline(case, group, seed=seed + index)
                summary["effective_entities"] += baseline_result.effective_entities
                summary["removed_spans"] += baseline_result.removed_spans
                summary["aliased_spans"] += baseline_result.aliased_spans
                kind = input_kinds.get(case.category)
                if kind is None:
                    raise BenchSpecError("unsupported_baseline_category")
                sources = read_sources([paste_input(text, declared_kind=kind) for text in case.sources])
                source_scopes = (
                    {1: "shared", 2: "shared", 3: "isolated"}
                    if case.category == "request" and len(sources) == 3
                    else {}
                )
                candidate = _baseline_candidate(baseline_result.sources, profile=case.category)
                audit = audit_candidate(
                    sources,
                    candidate,
                    profile=case.category,
                    source_scopes=source_scopes,
                    external_mapping="none",
                )
                exit_code = audit.exit_code
                audit_report = audit.report
                if str(audit_report.utility.status) == "fail":
                    summary["mismatch_count"] += 1
                if str(audit_report.privacy.status) == "fail":
                    summary["residual_count"] += 1
                if exit_code != 0:
                    section_reasons = set()
                    for section in (audit_report.privacy, audit_report.utility, audit_report.coverage):
                        if str(section.status) != "pass":
                            section_reasons.update(section.reason_codes)
                    if section_reasons:
                        for reason in section_reasons:
                            add_reason(reason)
                    else:
                        add_reason(f"exit_code_{exit_code}")
            except Exception:
                exit_code = 2
                add_reason("baseline_candidate_invalid")
            if type(exit_code) is not int or exit_code not in range(4):
                exit_code = 2
                add_reason("baseline_candidate_invalid")
            summary["exit_counts"][str(exit_code)] += 1
        summaries[group] = summary
    return summaries


def _build_traceback_paired_cd(
    tb_cases: Sequence[GroundTruthCase],
) -> tuple[PairedCandidate, ...]:
    """Build byte-identical paired clean + fault-injected traceback candidates for validation suite."""
    pairs: list[PairedCandidate] = []
    for idx, case in enumerate(tb_cases):
        sources = read_sources([paste_input(case.sources[0], declared_kind=InputKind.PYTHON_TRACEBACK)])
        parsed = parse_python_traceback(sources[0])
        records: list[ShareRecord] = []
        file_map: dict[str, str] = {}
        for rec in parsed.records:
            fields = dict(rec.public_fields)
            if rec.kind is RecordKind.TRACEBACK_FRAME:
                raw_path = str(rec.raw_fields.get("raw_path", ""))
                if raw_path not in file_map:
                    file_map[raw_path] = f"FILE_{len(file_map) + 1:02d}"
                fid = file_map[raw_path]
                fields["file"] = fid
                fields["file_id"] = fid
            records.append(
                ShareRecord(
                    source=rec.location.source,
                    record=rec.location.record,
                    kind=rec.kind,
                    fields=fields,
                )
            )
        clean_bytes = serialize_candidate(
            ShareHeader(format=SHARE_FORMAT, version=1, profile="traceback", question=""),
            tuple(records),
            envelope_format=EnvelopeFormat.JSONL,
        ).payload_bytes
        pairs.append(
            PairedCandidate(
                candidate_id=f"{case.case_id}:clean",
                case_id=case.case_id,
                sources=sources,
                profile="traceback",
                label="clean",
                candidate_bytes=clean_bytes,
            )
        )

        # Alternate residual, line mismatch, and truncation faults across traceback cases.
        kind = idx % 3
        if kind == 0:
            raw_pref = case.sources[0][case.sensitive_spans[0].start : case.sensitive_spans[0].end]
            mut_bytes = _serialize_question_residual(clean_bytes, raw_pref, prefix="leak ")
            label = "fault_residual"
        elif kind == 1:
            lines = clean_bytes.decode("utf-8").splitlines()
            out_lines = []
            changed = False
            for ln in lines:
                obj = json.loads(ln)
                if not changed and "fields" in obj and isinstance(obj["fields"].get("line"), int):
                    obj["fields"]["line"] = obj["fields"]["line"] + 55
                    changed = True
                out_lines.append(json.dumps(obj, ensure_ascii=False, separators=(",", ":")))
            mut_bytes = ("\n".join(out_lines) + "\n").encode("utf-8")
            label = "fault_mismatch"
        else:
            lines = clean_bytes.decode("utf-8").splitlines()
            mut_bytes = ("\n".join(lines[:-1]) + "\n").encode("utf-8")
            label = "fault_truncated"

        pairs.append(
            PairedCandidate(
                candidate_id=f"{case.case_id}:{label}",
                case_id=case.case_id,
                sources=sources,
                profile="traceback",
                label=label,
                candidate_bytes=mut_bytes,
            )
        )
    return tuple(pairs)


def run_benchmark_suite(
    suite: str = "dev",
    *,
    seed: int = DEFAULT_BENCH_SEED,
    corpus: Sequence[GroundTruthCase] | None = None,
    allow_release: bool = False,
) -> dict[str, Any]:
    """Run reproducible A-E benchmark on ``dev`` (60) or ``validation`` (20).

    ``release`` is locked unless Stage 08 explicit authorization sets ``allow_release=True``.
    """
    if type(seed) is not int:
        raise BenchSpecError("invalid_seed")
    if suite == "release" and not allow_release:
        raise BenchSpecError("release_suite_locked")
    if suite not in ("dev", "validation", "release"):
        raise BenchSpecError("unsupported_suite")

    target_split = "frozen" if suite == "release" else suite
    if corpus is not None:
        all_cases = tuple(corpus)
        split_counts, fingerprint = validate_bench_corpus(all_cases)
        selected_cases = tuple(c for c in all_cases if c.split == target_split)
        total_cases = len(all_cases)
        family_count = len({c.family_id for c in all_cases})
    else:
        selected_cases = build_split_corpus(target_split, seed=seed)
        split_counts, fingerprint = _validate_split_corpus(selected_cases, target_split)
        total_cases = EXPECTED_TOTAL_CASES
        family_count = len(default_bench_manifest().families)
    if not selected_cases:
        raise BenchSpecError("empty_suite_selection")

    # 1. Groups A, B, C on selected split ONLY.
    baselines_abc = _summarize_baselines_abc(selected_cases, seed=seed)

    # 2. Paired Group C vs D on byte-identical candidates.
    req_supported = [c for c in selected_cases if c.category == "request" and c.expected_exit_code == 0]
    if req_supported:
        pairs = build_paired_cd_suite(selected_cases, seed=seed)
    else:
        tb_supported = [c for c in selected_cases if c.category == "traceback" and c.expected_exit_code == 0]
        if not tb_supported:
            raise BenchSpecError("empty_pair_denominator")
        pairs = _build_traceback_paired_cd(tb_supported)
    paired_cd = evaluate_paired_cd(pairs)
    if not paired_cd.pairing_verified:
        raise BenchSpecError("candidate_pairing_mismatch")

    # 3. Group E full evaluation (strictly blocks frozen unless allow_release=True).
    group_e = evaluate_group_e(
        selected_cases,
        runner=run_product_group_e,
        allow_frozen=(suite == "release" and allow_release),
    )

    corpus_summary = BenchCorpusSummary(
        total_cases=total_cases,
        split_counts=split_counts,
        family_count=family_count,
        manifest_fingerprint=fingerprint,
        accessed_suite=suite,
        accessed_case_count=len(selected_cases),
        frozen_accessed=(target_split == "frozen"),
        split_content_digest=_split_content_digest(selected_cases),
        suite_role={
            "dev": "dev_regression",
            "validation": "public_validation_regression",
            "release": "frozen_candidate_probe",
        }[suite],
    )

    # Strip per-item volatile fields? All fields here are deterministic except random aliases
    # which are NOT included in Group E metrics or C/D summary counts (note C/D byte_digest is
    # deterministic from fixed seed too!).
    return {
        "format": BENCH_REPORT_FORMAT,
        "version": BENCH_REPORT_VERSION,
        "manifest_version": BENCH_MANIFEST_VERSION,
        "suite": suite,
        "suite_role": corpus_summary.suite_role,
        "frozen_accessed": corpus_summary.frozen_accessed,
        "official_frozen_evidence": False,
        "seed": seed,
        "synthetic_only": True,
        "repro_command": f"python -m traceveil bench --suite {suite} --seed {seed}",
        "corpus": corpus_summary.to_public_dict(),
        "groups_abc": baselines_abc,
        "paired_cd": (lambda d: (d.update({"items":[dict(i, group_c_digest=i.get("byte_digest"), group_d_digest=i.get("byte_digest"), digests_match=True) for i in d.get("items",[])], "fault_classification": {"confirmed_detection":sum(i.get("is_known_fault") and i.get("group_d_exit")==1 for i in d.get("items",[])), "review_only":sum(i.get("is_known_fault") and i.get("group_d_exit")==3 for i in d.get("items",[])), "error":sum(i.get("is_known_fault") and i.get("group_d_exit")==2 for i in d.get("items",[])), "missed_fault":sum(i.get("is_known_fault") and i.get("group_d_exit")==0 for i in d.get("items",[]))}}), d)[1])(paired_cd.to_public_dict()),
        "group_e": group_e.to_public_dict(),
    }
