"""Compare the real disclose CLI with Python reuse and Rust batch parsing.

Rust is injected into generation only. The command's original-backed audit
continues to parse both source files with the strict Python implementation.
The script is an experiment and does not add a production backend.
"""

from __future__ import annotations

from itertools import chain
import hashlib
import json
import os
from pathlib import Path
import statistics
import subprocess
import sys
import tempfile
import time

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
sys.path.insert(0, str(ROOT / "research/rust_jsonl_probe"))

from disclosure_pipeline_benchmark import dense_retry_sources, sources_for_sample
from matcher_pipeline_benchmark import _sqlite_truth, _validate_candidate
from traceveil.v2.contracts import InputKind
from traceveil.v2.ingest import paste_input, read_sources


def _load_rust():
    from load_probe import load_probe

    return load_probe()


def _child(mode: str, folder: Path) -> int:
    from traceveil import cli
    from traceveil.v2 import adapter_jsonl, disclosure
    from traceveil.v2.perf_bench import get_process_peak_memory_mib

    calls = {"rust_batch_calls": 0, "rust_rows": 0, "python_fallback_rows": 0, "module_path": None}
    restore_plan = None
    if mode == "R":
        rust = _load_rust()
        calls["module_path"] = str(Path(rust.__file__).resolve())
        restore_plan = disclosure._plan_request_disclosure_with_adapters

        def rust_plan(sources, *args, **kwargs):
            batch = rust.parse_sources_to_python([source.raw_text for source in sources])
            expected = sum(
                bool(line)
                for source in sources
                for line in source.raw_text.splitlines()
            )
            if len(batch) != len(sources):
                raise RuntimeError("rust_source_batch_count_mismatch")
            rows = list(chain.from_iterable(batch))
            if len(rows) != expected:
                raise RuntimeError("rust_record_count_mismatch")
            calls["rust_batch_calls"] += 1
            calls["rust_rows"] += len(rows)
            original_parse = adapter_jsonl.parse_json_object
            parsed_rows = iter(rows)

            def next_rust_row(line):
                try:
                    return next(parsed_rows)
                except StopIteration:
                    calls["python_fallback_rows"] += 1
                    return original_parse(line)

            adapter_jsonl.parse_json_object = next_rust_row
            try:
                result = restore_plan(sources, *args, **kwargs)
                try:
                    next(parsed_rows)
                except StopIteration:
                    return result
                raise RuntimeError("rust_record_count_not_consumed")
            finally:
                adapter_jsonl.parse_json_object = original_parse

        disclosure._plan_request_disclosure_with_adapters = rust_plan
    elif mode != "P1":
        raise SystemExit("mode must be P1 or R")

    try:
        report_code = cli.main([
            "disclose",
            "--source", str(folder / "gateway.jsonl"),
            "--source", str(folder / "app.jsonl"),
            "--kind", "request-jsonl",
            "--status", "504",
            "--format", "jsonl",
            "--out", str(folder / "candidate.jsonl"),
        ])
    finally:
        if restore_plan is not None:
            disclosure._plan_request_disclosure_with_adapters = restore_plan
    calls["peak_memory_mib"] = get_process_peak_memory_mib()[0]
    print(json.dumps(calls, sort_keys=True), file=sys.stderr)
    return report_code


def _run_batch(batch: int, mode_order: tuple[str, str]) -> None:
    fixtures = (
        ("ordinary", sources_for_sample()),
        ("dense_retries", dense_retry_sources()),
    )
    environment = dict(os.environ, PYTHONUTF8="1", PYTHONDONTWRITEBYTECODE="1")
    with tempfile.TemporaryDirectory(prefix="traceveil-parser-cli-") as temporary:
        folder = Path(temporary)
        for sample_name, sources in fixtures:
            gateway_bytes, app_bytes = (source.raw_bytes for source in sources)
            gateway, app, truth = _sqlite_truth(gateway_bytes, app_bytes)
            (folder / "gateway.jsonl").write_bytes(gateway_bytes)
            (folder / "app.jsonl").write_bytes(app_bytes)
            checked_sources = read_sources((
                paste_input(gateway_bytes.decode("utf-8"), declared_kind=InputKind.REQUEST_JSONL),
                paste_input(app_bytes.decode("utf-8"), declared_kind=InputKind.REQUEST_JSONL),
            ))
            fingerprint = hashlib.sha256(gateway_bytes + app_bytes).hexdigest()
            samples = []
            for round_index in range(6):
                order = mode_order if round_index % 2 == 0 else mode_order[::-1]
                elapsed, memories = {}, {}
                for mode in order:
                    (folder / "candidate.jsonl").unlink(missing_ok=True)
                    command = [sys.executable, str(Path(__file__).resolve()), "--child", mode, str(folder)]
                    started = time.perf_counter_ns()
                    child = subprocess.run(
                        command, cwd=ROOT, env=environment, capture_output=True, timeout=180
                    )
                    total_ms = (time.perf_counter_ns() - started) / 1_000_000
                    if child.returncode != 0:
                        raise RuntimeError((
                            sample_name, batch, round_index, mode, child.returncode,
                            child.stdout[-800:], child.stderr[-800:],
                        ))
                    report = json.loads(child.stdout)
                    metrics = json.loads(child.stderr)
                    if report.get("status") != "pass":
                        raise AssertionError(("cli_status", sample_name, mode, report))
                    if report.get("candidate_answer_count") != sum(truth.values()):
                        raise AssertionError(("cli_answer_count", sample_name, mode, report))
                    if mode == "R" and (
                        metrics["rust_batch_calls"] != 1
                        or metrics["rust_rows"] != len(gateway) + len(app)
                        or metrics["python_fallback_rows"] != 0
                    ):
                        raise AssertionError(("rust_parse_not_used_as_requested", metrics))
                    candidate = (folder / "candidate.jsonl").read_bytes()
                    independent = _validate_candidate(
                        candidate,
                        ((1, gateway), (2, app), checked_sources),
                        truth,
                    )
                    elapsed[mode] = total_ms
                    memories[mode] = metrics["peak_memory_mib"]
                    print(json.dumps({
                        "batch": batch,
                        "sample": sample_name,
                        "round": round_index,
                        "mode": mode,
                        "source_sha256": fingerprint,
                        "source_bytes": len(gateway_bytes) + len(app_bytes),
                        "records": len(gateway) + len(app),
                        "sqlite_answers": sum(truth.values()),
                        "candidate_bytes": len(candidate),
                        "candidate_sha256": hashlib.sha256(candidate).hexdigest(),
                        "elapsed_ms": round(total_ms, 3),
                        "peak_memory_mib": metrics["peak_memory_mib"],
                        "rust_batch_calls": metrics["rust_batch_calls"],
                        "rust_rows": metrics["rust_rows"],
                        "native_path": metrics["module_path"],
                        "cli_exit_code": child.returncode,
                        "independent_audit": independent,
                    }, sort_keys=True), flush=True)
                samples.append({"elapsed": elapsed, "memory": memories})

            paired = [sample["elapsed"]["P1"] - sample["elapsed"]["R"] for sample in samples]
            paired_differences = [
                {
                    "round": index,
                    "p1_minus_r_ms": round(value, 3),
                    "p1_minus_r_pct": round(value / sample["elapsed"]["P1"] * 100, 3),
                }
                for index, (value, sample) in enumerate(zip(paired, samples, strict=True))
            ]
            summary = {
                mode: {
                    "median_ms": round(statistics.median(sample["elapsed"][mode] for sample in samples), 3),
                    "range_ms": [
                        round(min(sample["elapsed"][mode] for sample in samples), 3),
                        round(max(sample["elapsed"][mode] for sample in samples), 3),
                    ],
                    "peak_memory_median_mib": round(statistics.median(
                        sample["memory"][mode] for sample in samples
                    ), 3),
                }
                for mode in ("P1", "R")
            }
            print(json.dumps({
                "batch_summary": batch,
                "sample": sample_name,
                "rounds": len(samples),
                "modes": summary,
                "p1_minus_r_median_ms": round(statistics.median(paired), 3),
                "p1_minus_r_median_pct": round(statistics.median(
                    gain / sample["elapsed"]["P1"] for gain, sample in zip(paired, samples)
                ) * 100, 3),
                "p1_minus_r_wins": sum(value > 0 for value in paired),
                "paired_differences": paired_differences,
            }, sort_keys=True), flush=True)


if __name__ == "__main__":
    if len(sys.argv) == 4 and sys.argv[1] == "--child":
        raise SystemExit(_child(sys.argv[2], Path(sys.argv[3])))
    if sys.argv[1:] not in (["--batch-1"], ["--batch-2"]):
        raise SystemExit("Use --batch-1 or --batch-2")
    batch = int(sys.argv[1][-1])
    mode_order = ("P1", "R") if batch == 1 else ("R", "P1")
    _run_batch(batch, mode_order)
