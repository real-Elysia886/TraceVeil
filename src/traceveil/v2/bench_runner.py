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
from typing import Any, Sequence

from .adapter_traceback import parse_python_traceback
from .bench_baselines import run_baseline
from .bench_eval_e import evaluate_group_e, run_product_group_e
from .bench_families_core import generate_request_and_traceback_families
from .bench_families_extra import generate_terminal_and_insufficient_families
from .bench_pair_cd import (
    PairedCandidate,
    build_paired_cd_suite,
    evaluate_paired_cd,
)
from .bench_spec import (
    BENCH_MANIFEST_VERSION,
    BenchSpecError,
    GroundTruthCase,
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

    def to_public_dict(self) -> dict[str, Any]:
        return {
            "total_cases": self.total_cases,
            "split_counts": dict(self.split_counts),
            "family_count": self.family_count,
            "manifest_fingerprint": self.manifest_fingerprint,
            "accessed_suite": self.accessed_suite,
            "accessed_case_count": self.accessed_case_count,
            "frozen_accessed": self.frozen_accessed,
        }


def build_full_120_corpus(*, seed: int = DEFAULT_BENCH_SEED) -> tuple[GroundTruthCase, ...]:
    """Generate the canonical 120-case (60/20/40) synthetic corpus."""
    return generate_request_and_traceback_families(seed=seed) + generate_terminal_and_insufficient_families(seed=seed)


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
        clean_text = clean_bytes.decode("utf-8")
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
            mut_bytes = clean_text.replace('"question":""', f'"question":"leak {raw_pref}"', 1).encode("utf-8")
            label = "fault_residual"
        elif kind == 1:
            lines = clean_text.splitlines()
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
            lines = clean_text.splitlines()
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

    all_cases = tuple(corpus) if corpus is not None else build_full_120_corpus(seed=seed)
    split_counts, fingerprint = validate_bench_corpus(all_cases)

    target_split = "frozen" if suite == "release" else suite
    selected_cases = tuple(c for c in all_cases if c.split == target_split)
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
        total_cases=len(all_cases),
        split_counts=split_counts,
        family_count=len({c.family_id for c in all_cases}),
        manifest_fingerprint=fingerprint,
        accessed_suite=suite,
        accessed_case_count=len(selected_cases),
        frozen_accessed=(target_split == "frozen"),
    )

    # Strip per-item volatile fields? All fields here are deterministic except random aliases
    # which are NOT included in Group E metrics or C/D summary counts (note C/D byte_digest is
    # deterministic from fixed seed too!).
    return {
        "format": BENCH_REPORT_FORMAT,
        "version": BENCH_REPORT_VERSION,
        "manifest_version": BENCH_MANIFEST_VERSION,
        "suite": suite,
        "seed": seed,
        "synthetic_only": True,
        "repro_command": f"python -m traceveil bench --suite {suite} --seed {seed}",
        "corpus": corpus_summary.to_public_dict(),
        "groups_abc": baselines_abc,
        "paired_cd": {
            k: v for k, v in paired_cd.to_public_dict().items() if k != "items"
        },
        "group_e": group_e.to_public_dict(),
    }
