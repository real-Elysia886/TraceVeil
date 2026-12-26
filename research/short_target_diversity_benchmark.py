"""Compare short-target search strategies with many distinct first characters."""

from __future__ import annotations

import json
import random
import statistics
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
sys.path.insert(0, str(ROOT / "research"))
sys.path.insert(0, str(ROOT / "research/rust_jsonl_probe"))

from benchmark import _rust_privacy_match_indices
from matcher_distribution_benchmark import _text, _targets
from matcher_pipeline_benchmark import _P0TargetAutomaton, _load_rust_routing
import traceveil.v2.verify_privacy as verify_privacy


def _operation(mode: str, rust, targets, texts) -> tuple[int, ...]:
    previous = verify_privacy._SHORT_FIND_GROUP_MIN_TARGETS
    try:
        if mode == "direct":
            verify_privacy._SHORT_FIND_GROUP_MIN_TARGETS = 1_000_000
            matcher = verify_privacy._TargetAutomaton(targets)
            found = {index for text in texts for index in matcher.match_indices(text)}
            return tuple(sorted(found))
        if mode == "grouped":
            verify_privacy._SHORT_FIND_GROUP_MIN_TARGETS = 128
            matcher = verify_privacy._TargetAutomaton(targets)
            found = {index for text in texts for index in matcher.match_indices(text)}
            return tuple(sorted(found))
        if mode == "present_filtered":
            values = {target.value: [index] for index, target in enumerate(targets)}
            first_characters = frozenset(value[0] for value in values)
            lengths = tuple(sorted({len(value) for value in values}))
            found = set()
            for text in texts:
                for first_character in first_characters.intersection(text):
                    position = text.find(first_character)
                    while position >= 0:
                        for length in lengths:
                            found.update(values.get(text[position : position + length], ()))
                        position = text.find(first_character, position + 1)
            return tuple(sorted(found))
        if mode == "python_automaton":
            matcher = _P0TargetAutomaton(targets)
            found = {index for text in texts for index in matcher.match_indices(text)}
            return tuple(sorted(found))
        return _rust_privacy_match_indices(rust, targets, texts)
    finally:
        verify_privacy._SHORT_FIND_GROUP_MIN_TARGETS = previous


def main() -> None:
    values = tuple(
        f"{chr(0x4E00 + index)}{index % 256:02x}"
        for index in range(10_000)
    )
    if len(set(values)) != len(values) or max(map(len, values)) != 3:
        raise AssertionError("unique_short_pattern_fixture_invalid")
    targets = _targets(values)
    first = _text(177_991 // 2, 20261225)
    second = _text(177_991 - 177_991 // 2, 20261226)
    cases = {"zero": (first, second)}
    for hit_count in (1, 64, 128, 256, 512, 1_024, 10_000):
        case_name = "one" if hit_count == 1 else f"dense_{hit_count}"
        cases[case_name] = (first + "\n" + "\n".join(values[-hit_count:]), second)
    rust = _load_rust_routing()
    modes = ("direct", "grouped", "present_filtered", "python_automaton", "rust")
    rng = random.Random(20261225)
    for case_name, texts in cases.items():
        expected = _operation("python_automaton", rust, targets, texts)
        observations = {mode: [] for mode in modes}
        for round_index in range(8):
            order = list(modes)
            rng.shuffle(order)
            for mode in order:
                started = time.perf_counter_ns()
                result = _operation(mode, rust, targets, texts)
                elapsed_ms = (time.perf_counter_ns() - started) / 1_000_000
                if result != expected:
                    raise AssertionError((case_name, mode, "semantic_mismatch"))
                observations[mode].append(elapsed_ms)
        print(json.dumps({
            "case": case_name,
            "target_count": len(targets),
            "distinct_first_characters": len({value[0] for value in values}),
            "view_bytes": sum(len(text.encode("utf-8")) for text in texts),
            "matched_targets": len(expected),
            "rounds_per_mode": 8,
            "modes": {
                mode: {
                    "median_ms": round(statistics.median(samples), 3),
                    "range_ms": [round(min(samples), 3), round(max(samples), 3)],
                }
                for mode, samples in observations.items()
            },
        }, sort_keys=True), flush=True)


if __name__ == "__main__":
    main()
