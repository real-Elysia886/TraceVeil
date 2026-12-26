"""Find a practical crossover for direct short search and grouped find calls."""

from __future__ import annotations

import hashlib
import json
import random
import statistics
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
sys.path.insert(0, str(ROOT / "research"))

import traceveil.v2.verify_privacy as verify_privacy
from matcher_distribution_benchmark import TARGET_COUNT, _patterns, _targets, _text

THRESHOLDS = (0, 64, 128, 256, 512, 1_000_000)
TEMPLATES = ("mixed_1pct", "mixed_length", "mixed_10pct", "mixed_50pct", "short_only")
ROUNDS = 12


def _operation(threshold: int, targets, texts) -> tuple[int, ...]:
    previous = verify_privacy._SHORT_FIND_GROUP_MIN_TARGETS
    verify_privacy._SHORT_FIND_GROUP_MIN_TARGETS = threshold
    try:
        matcher = verify_privacy._TargetAutomaton(targets)
        found = {index for text in texts for index in matcher.match_indices(text)}
        return tuple(sorted(found))
    finally:
        verify_privacy._SHORT_FIND_GROUP_MIN_TARGETS = previous


def main() -> None:
    rng = random.Random(20261224)
    for template in TEMPLATES:
        seed = 20261224 + sum(template.encode("utf-8"))
        values = _patterns(template, random.Random(seed))
        targets = _targets(values)
        first = _text(177_991 // 2, seed + 1)
        second = _text(177_991 - 177_991 // 2, seed + 2)
        fingerprint = hashlib.sha256("\n".join((first, second)).encode("utf-8")).hexdigest()
        for case_name in ("zero", "one", "dense_64"):
            texts = (first, second)
            if case_name == "one":
                texts = (first + "\n" + values[0], second)
            elif case_name == "dense_64":
                texts = (first + "\n" + "\n".join(values[-64:]), second)
            expected = tuple(sorted({
                index for index, value in enumerate(values)
                if any(value in text for text in texts)
            }))
            observations = {threshold: [] for threshold in THRESHOLDS}
            for round_index in range(ROUNDS):
                order = list(THRESHOLDS)
                rng.shuffle(order)
                for threshold in order:
                    started = time.perf_counter_ns()
                    result = _operation(threshold, targets, texts)
                    elapsed_ms = (time.perf_counter_ns() - started) / 1_000_000
                    if result != expected:
                        raise AssertionError((template, case_name, threshold, "semantic_mismatch"))
                    observations[threshold].append(elapsed_ms)
            print(json.dumps({
                "template": template,
                "case": case_name,
                "source_text_sha256": fingerprint,
                "target_count": TARGET_COUNT,
                "short_target_count": sum(len(value) < 4 for value in values),
                "text_bytes": sum(len(text.encode("utf-8")) for text in texts),
                "matched_targets": len(expected),
                "rounds_per_threshold": ROUNDS,
                "thresholds": {
                    str(threshold): {
                        "median_ms": round(statistics.median(samples), 3),
                        "range_ms": [round(min(samples), 3), round(max(samples), 3)],
                    }
                    for threshold, samples in observations.items()
                },
            }, sort_keys=True), flush=True)


if __name__ == "__main__":
    main()
