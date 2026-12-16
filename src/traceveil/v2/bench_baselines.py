"""Independent A/B/C comparison baselines operating solely on pre-annotated spans (V2-06-04).

Design invariants:
- Pure Python standard library + ``bench_spec`` types only; ZERO imports of
  TraceVeil product detectors, policy resolvers, or product aliasers.
- All three baselines remove high-risk credentials (``[REMOVED]``) and local
  path prefixes (``""``), isolating the effect of entity renaming strategy:
  * ``A`` (uniform_mask): collapses all entities of a category to one constant token.
  * ``B`` (per_file_alias): allocates aliases independently per source file.
  * ``C`` (shared_scoped_alias): shares deterministic seeded aliases across
    sources within the SAME declared identity domain, never merging distinct
    declared tenants/domains.
- Applies non-overlapping pre-annotated span replacements back-to-front so
  source ordering and diagnostic fields remain strictly preserved.
"""

from __future__ import annotations

from dataclasses import dataclass
import random
from typing import Mapping, Sequence

from .bench_spec import BenchSpecError, GroundTruthCase, GroundTruthSpan

REMOVE_CATEGORIES: frozenset[str] = frozenset(
    {
        "credential",
        "secret",
        "auth_header",
        "private_key",
        "connection_string",
    }
)
STRIP_PREFIX_CATEGORIES: frozenset[str] = frozenset({"path_prefix"})
ALLOWED_BASELINES: frozenset[str] = frozenset({"A", "B", "C"})


@dataclass(frozen=True, slots=True)
class BaselineRunResult:
    """Output of running one independent baseline (A, B, or C) on a case."""

    baseline: str
    seed: int
    case_id: str
    sources: tuple[str, ...]
    effective_entities: int
    removed_spans: int
    aliased_spans: int


def _apply_replacements(text: str, edits: Sequence[tuple[int, int, str]]) -> str:
    ordered = sorted(edits, key=lambda item: (item[0], item[1]))
    for left, right in zip(ordered, ordered[1:]):
        if left[1] > right[0]:
            raise BenchSpecError("overlapping_baseline_spans")
    out = text
    for start, end, replacement in reversed(ordered):
        out = out[:start] + replacement + out[end:]
    return out


def _fresh_token(
    rng: random.Random,
    prefix: str,
    used_tokens: set[str],
    forbidden_originals: set[str],
) -> str:
    while True:
        suffix = f"{rng.randrange(16**6):06x}"
        candidate = f"{prefix}_{suffix}"
        if candidate not in used_tokens and candidate not in forbidden_originals:
            used_tokens.add(candidate)
            return candidate


def run_baseline(
    case: GroundTruthCase,
    baseline: str,
    *,
    seed: int | None = None,
    source_domains: Mapping[int, str] | None = None,
) -> BaselineRunResult:
    """Apply independent baseline A, B, or C using only pre-annotated GroundTruthSpans."""
    if baseline not in ALLOWED_BASELINES:
        raise BenchSpecError("unknown_baseline")
    run_seed = case.seed if seed is None else seed
    if type(run_seed) is not int:
        raise BenchSpecError("invalid_seed")

    rng = random.Random(f"{baseline}:{case.case_id}:{run_seed}")
    domains = source_domains or {}

    # Collect all original entity texts so generated aliases never collide with originals.
    originals: set[str] = set()
    for sp in case.sensitive_spans:
        if sp.source < 1 or sp.source > len(case.sources):
            raise BenchSpecError("span_source_out_of_range")
        src_text = case.sources[sp.source - 1]
        if sp.end > len(src_text):
            raise BenchSpecError("span_out_of_bounds")
        originals.add(src_text[sp.start : sp.end])

    # Sort spans deterministically by (source, start, end) before allocating aliases.
    sorted_spans = sorted(
        case.sensitive_spans,
        key=lambda sp: (sp.source, sp.start, sp.end, sp.category),
    )

    edits_by_source: dict[int, list[tuple[int, int, str]]] = {
        idx: [] for idx in range(1, len(case.sources) + 1)
    }
    alias_table: dict[tuple[str, str, str], str] = {}
    used_tokens: set[str] = set()
    removed_count = 0
    aliased_count = 0
    distinct_entities: set[tuple[str, str, str]] = set()

    for sp in sorted_spans:
        raw_val = case.sources[sp.source - 1][sp.start : sp.end]
        if sp.category in REMOVE_CATEGORIES:
            replacement = "[REMOVED]"
            removed_count += 1
        elif sp.category in STRIP_PREFIX_CATEGORIES:
            replacement = ""
            removed_count += 1
        elif baseline == "A":
            tag = sp.category.upper()
            replacement = f"MASK_{tag}"
            aliased_count += 1
            distinct_entities.add(("uniform", sp.category, raw_val))
        elif baseline == "B":
            scope_key = f"src_{sp.source}"
            key = (scope_key, sp.category, raw_val)
            distinct_entities.add(key)
            if key not in alias_table:
                alias_table[key] = _fresh_token(
                    rng, f"S{sp.source}_{sp.category.upper()}", used_tokens, originals
                )
            replacement = alias_table[key]
            aliased_count += 1
        else:
            # Baseline C: shared across sources ONLY within the same declared identity domain.
            domain = domains.get(sp.source, "shared")
            key = (domain, sp.category, raw_val)
            distinct_entities.add(key)
            if key not in alias_table:
                prefix = f"{domain.upper()}_{sp.category.upper()}"
                alias_table[key] = _fresh_token(rng, prefix, used_tokens, originals)
            replacement = alias_table[key]
            aliased_count += 1

        edits_by_source[sp.source].append((sp.start, sp.end, replacement))

    rendered_sources = tuple(
        _apply_replacements(case.sources[idx - 1], edits_by_source[idx])
        for idx in range(1, len(case.sources) + 1)
    )
    return BaselineRunResult(
        baseline=baseline,
        seed=run_seed,
        case_id=case.case_id,
        sources=rendered_sources,
        effective_entities=len(distinct_entities),
        removed_spans=removed_count,
        aliased_spans=aliased_count,
    )


def run_all_abc_baselines(
    case: GroundTruthCase,
    *,
    seed: int | None = None,
    source_domains: Mapping[int, str] | None = None,
) -> dict[str, BaselineRunResult]:
    """Run independent baselines A, B, and C on the exact same pre-annotated case."""
    return {
        mode: run_baseline(case, mode, seed=seed, source_domains=source_domains)
        for mode in ("A", "B", "C")
    }
