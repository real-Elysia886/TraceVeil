"""Measure candidate-index iteration against the prior full target scan."""

from __future__ import annotations

import hashlib
import json
import statistics
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
sys.path.insert(0, str(ROOT / "research/rust_jsonl_probe"))

from benchmark import _privacy_match_inputs
from matcher_pipeline_benchmark import _make_fixtures
from traceveil.v2.contracts import FindingCategory, InputKind, Source, SourceOrigin
from traceveil.v2.verify_privacy import _TargetAutomaton, _ascii_lower_view, _matches_in_text


class FullTargetScan:
    """Previous match_indices loop, sharing the current raw-hit algorithm."""

    def __init__(self, targets):
        self._matcher = _TargetAutomaton(targets)
        self._targets = self._matcher._targets

    def match_indices(self, text: str) -> list[int]:
        if not text or not self._targets:
            return []
        raw_hits = self._matcher._raw_hits(text)
        folded = None
        matched = []
        for index, target in enumerate(self._targets):
            if target.category in (FindingCategory.EMAIL, FindingCategory.HOST):
                if folded is None:
                    folded = _ascii_lower_view(text)
                if _matches_in_text(target, text, folded=folded):
                    matched.append(index)
            elif index in raw_hits and (
                target.strategy == "substring" or _matches_in_text(target, text)
            ):
                matched.append(index)
        return matched


def _operation(matcher_type, targets, texts) -> tuple[int, ...]:
    matcher = matcher_type(targets)
    found = set()
    for text in texts:
        found.update(matcher.match_indices(text))
    return tuple(sorted(found))


def main() -> None:
    for sample_name, payloads in _make_fixtures()[1:]:
        sources = tuple(
            Source(
                source_id=source_id,
                origin=SourceOrigin.PASTE,
                declared_kind=InputKind.REQUEST_JSONL,
                label=f"{sample_name}-{source_id}",
                raw_text=payload.decode("utf-8"),
                raw_bytes=payload,
                line_count=payload.count(b"\n"),
            )
            for source_id, payload in enumerate(payloads, 1)
        )
        targets, clean = _privacy_match_inputs(sources)
        cases = {
            "zero": clean,
            "one": (clean[0] + "\n" + targets[0].value, clean[1]),
            "dense_64": (
                clean[0] + "\n" + "\n".join(target.value for target in targets[:64]),
                clean[1],
            ),
        }
        source_hash = hashlib.sha256(b"".join(payloads)).hexdigest()
        for case_name, texts in cases.items():
            baseline = _operation(FullTargetScan, targets, texts)
            optimized = _operation(_TargetAutomaton, targets, texts)
            if optimized != baseline:
                raise AssertionError((sample_name, case_name, "initial_semantics_mismatch"))
            timings = {"full_scan": [], "candidate_loop": []}
            orders = ["full_scan", "candidate_loop"]
            for round_index in range(20):
                if round_index % 2:
                    orders.reverse()
                for mode in orders:
                    matcher_type = FullTargetScan if mode == "full_scan" else _TargetAutomaton
                    started = time.perf_counter_ns()
                    actual = _operation(matcher_type, targets, texts)
                    elapsed_ms = (time.perf_counter_ns() - started) / 1_000_000
                    if actual != baseline:
                        raise AssertionError((sample_name, case_name, mode, "semantics_mismatch"))
                    timings[mode].append(elapsed_ms)
                    print(json.dumps({
                        "sample": sample_name,
                        "source_sha256": source_hash,
                        "case": case_name,
                        "round": round_index,
                        "mode": mode,
                        "target_count": len(targets),
                        "text_bytes": sum(len(text.encode("utf-8")) for text in texts),
                        "matched_target_count": len(actual),
                        "elapsed_ms": round(elapsed_ms, 3),
                    }, sort_keys=True), flush=True)
            full_median = statistics.median(timings["full_scan"])
            candidate_median = statistics.median(timings["candidate_loop"])
            differences = [full - candidate for full, candidate in zip(
                timings["full_scan"], timings["candidate_loop"], strict=True
            )]
            print(json.dumps({
                "summary": sample_name,
                "case": case_name,
                "rounds": len(differences),
                "full_scan_median_ms": round(full_median, 3),
                "candidate_loop_median_ms": round(candidate_median, 3),
                "median_saving_ms": round(full_median - candidate_median, 3),
                "median_saving_pct": round((full_median - candidate_median) / full_median * 100, 2),
                "paired_wins": sum(value > 0 for value in differences),
                "paired_median_saving_ms": round(statistics.median(differences), 3),
            }, sort_keys=True), flush=True)


if __name__ == "__main__":
    main()
