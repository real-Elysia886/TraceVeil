"""Screen matcher behavior across synthetic identifier distributions.

The templates and seed are fixed before timing. This is a matcher-only
experiment, so its timings do not represent complete TraceVeil commands.
"""

from __future__ import annotations

import hashlib
import itertools
import json
import random
import statistics
import sys
import time
import uuid
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
sys.path.insert(0, str(ROOT / "research/rust_jsonl_probe"))
sys.path.insert(0, str(ROOT / "research"))

from benchmark import _rust_privacy_match_indices
from matcher_pipeline_benchmark import _P0TargetAutomaton, _load_rust_routing
from traceveil.v2.contracts import FindingCategory
from traceveil.v2.verify_privacy import _SensitiveTarget, _TargetAutomaton

SEED = 20261224
TARGET_COUNT = 10_000
VIEW_BUDGETS = (4_096, 177_991, 2 * 1024 * 1024)
ROUNDS = 6


def _token(rng: random.Random, length: int = 24) -> str:
    alphabet = "0123456789abcdef"
    return "".join(rng.choice(alphabet) for _ in range(length))


def _patterns(template: str, rng: random.Random) -> tuple[str, ...]:
    values = []
    for index in range(TARGET_COUNT):
        if template == "fixed_prefix":
            value = f"req-{_token(rng)}-{index:05d}"
        elif template == "uuid":
            value = str(uuid.UUID(int=rng.getrandbits(128)))
        elif template == "shared_trace_prefix":
            value = f"trace-{_token(rng)}-{index:05d}"
        elif template in {
            "mixed_1pct", "mixed_length", "mixed_10pct", "mixed_50pct", "short_only"
        }:
            short_percent = {
                "mixed_1pct": 1,
                "mixed_length": 5,
                "mixed_10pct": 10,
                "mixed_50pct": 50,
                "short_only": 100,
            }[template]
            if index % 100 < short_percent:
                value = f"{chr(0x4E00 + index // 100)}{index % 100:02x}"
            else:
                value = f"req-{_token(rng, 8 + index % 25)}"
        elif template == "skewed_prefix":
            value = (
                f"trace-{_token(rng, 20)}-{index:05d}"
                if index % 10
                else str(uuid.UUID(int=rng.getrandbits(128)))
            )
        elif template == "holdout_w3c_traceparent":
            value = f"00-{_token(rng, 32)}-{_token(rng, 16)}-01"
        elif template in {"boundary64", "boundary65"}:
            groups = 64 if template == "boundary64" else 65
            value = f"{index % groups:04x}-{_token(rng, 16)}-{index:05d}"
        else:
            raise ValueError(template)
        values.append(value)
    if len(set(values)) != TARGET_COUNT:
        raise AssertionError((template, "duplicate_patterns"))
    return tuple(values)


def _targets(values: tuple[str, ...]) -> tuple[_SensitiveTarget, ...]:
    return tuple(
        _SensitiveTarget(value, FindingCategory.REQUEST_ID, "substring", 1, index + 1)
        for index, value in enumerate(values)
    )


def _text(budget: int, seed: int) -> str:
    rng = random.Random(seed)
    alphabet = "abcdefghijklmnopqrstuvwxyz0123456789 ,.:{}[]\"_-"
    block = "".join(rng.choice(alphabet) for _ in range(min(budget, 4096)))
    repeats = budget // len(block) + 1
    result = (block * repeats)[:budget]
    if len(result.encode("ascii")) != budget:
        raise AssertionError("text_budget_mismatch")
    return result


def _operation(mode: str, rust, targets, texts) -> tuple[int, ...]:
    if mode == "P0":
        matcher = _P0TargetAutomaton(targets)
        found = {index for text in texts for index in matcher.match_indices(text)}
        return tuple(sorted(found))
    if mode == "P1":
        matcher = _TargetAutomaton(targets)
        found = {index for text in texts for index in matcher.match_indices(text)}
        return tuple(sorted(found))
    return _rust_privacy_match_indices(rust, targets, texts)


def _case(rust, template: str, budget: int, hit_case: str, modes) -> dict[str, object]:
    template_seed = SEED + sum(template.encode("utf-8"))
    rng = random.Random(template_seed)
    values = _patterns(template, rng)
    targets = _targets(values)
    first = _text(budget // 2, template_seed + 1)
    second = _text(budget - budget // 2, template_seed + 2)
    if hit_case == "one":
        first += "\n" + values[0]
    elif hit_case == "dense_64":
        first += "\n" + "\n".join(values[-64:])
    elif hit_case != "zero":
        raise ValueError(hit_case)
    texts = (first, second)
    expected = _operation("P0", rust, targets, texts)
    if len(expected) != {"zero": 0, "one": 1, "dense_64": 64}[hit_case]:
        raise AssertionError((template, budget, hit_case, len(expected)))
    for mode in modes:
        if _operation(mode, rust, targets, texts) != expected:
            raise AssertionError(("semantic_mismatch", template, budget, hit_case, mode))

    observations = {mode: [] for mode in modes}
    orders = list(itertools.permutations(modes))
    for order in orders:
        for mode in order:
            started = time.perf_counter_ns()
            actual = _operation(mode, rust, targets, texts)
            observations[mode].append((time.perf_counter_ns() - started) / 1_000_000)
            if actual != expected:
                raise AssertionError(("semantic_mismatch", template, budget, hit_case, mode))
    return {
        "template": template,
        "template_seed": template_seed,
        "target_count": len(targets),
        "distinct_four_char_prefixes": len({value[:4] for value in values if len(value) >= 4}),
        "minimum_target_length": min(map(len, values)),
        "maximum_target_length": max(map(len, values)),
        "view_budget_bytes": budget,
        "actual_view_bytes": sum(len(text.encode("utf-8")) for text in texts),
        "view_sha256": hashlib.sha256("\n".join(texts).encode("utf-8")).hexdigest(),
        "hit_case": hit_case,
        "verified_hits": len(expected),
        "rounds_per_mode": len(orders),
        "order_balance": ["".join(order) for order in orders],
        "modes": {
            mode: {
                "median_ms": round(statistics.median(values), 3),
                "range_ms": [round(min(values), 3), round(max(values), 3)],
            }
            for mode, values in observations.items()
        },
        "rust_native_calls_per_round": 1,
    }


def main() -> None:
    if not __debug__:
        raise SystemExit("Run without -O")
    rust = _load_rust_routing()
    if sys.argv[1:] == ["--boundary-retune"]:
        templates = ("boundary64", "boundary65")
        modes = ("P1", "R")
        budgets = VIEW_BUDGETS[1:]
        hit_cases = ("zero",)
    elif sys.argv[1:] == ["--short-target-distribution"]:
        templates = (
            "mixed_1pct", "mixed_length", "mixed_10pct", "mixed_50pct", "short_only"
        )
        modes = ("P0", "P1", "R")
        budgets = VIEW_BUDGETS[:2]
        hit_cases = ("zero", "one", "dense_64")
    elif not sys.argv[1:]:
        templates = (
            "fixed_prefix",
            "uuid",
            "shared_trace_prefix",
            "mixed_length",
            "skewed_prefix",
            "holdout_w3c_traceparent",
            "boundary64",
            "boundary65",
        )
        modes = ("P0", "P1", "R")
        budgets = VIEW_BUDGETS
        hit_cases = ("zero", "one", "dense_64")
    else:
        raise SystemExit("Use no arguments, --short-target-distribution, or --boundary-retune")
    cases = (
        (template, budget, hit_case)
        for template in templates
        for budget in budgets
        for hit_case in hit_cases
    )
    for template, budget, hit_case in cases:
        print(json.dumps(_case(rust, template, budget, hit_case, modes), sort_keys=True), flush=True)


if __name__ == "__main__":
    main()
