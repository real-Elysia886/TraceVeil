"""Compare Python and experimental Rust JSONL parsing through disclose.

All paths independently audit serialized candidate bytes. The Rust path changes
only generation-side JSON decoding. The research harness supplies the decoded
objects to the existing Python adapter, then the audit reparses originals with
the normal Python path.
"""

from __future__ import annotations

from collections import Counter
import hashlib
import json
import random
import statistics
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
sys.path.insert(0, str(Path(__file__).resolve().parent / "rust_jsonl_probe"))

from load_probe import load_probe
from traceveil.v2 import adapter_jsonl, disclosure, project
from traceveil.v2.contracts import (
    EnvelopeFormat,
    InputKind,
    LocalDiagnosticQuery,
    QueryKind,
    SHARE_FORMAT_V2,
    ShareHeader,
)
from traceveil.v2.disclosure import (
    audit_request_disclosure,
    plan_request_disclosure,
    _plan_request_disclosure_with_adapters,
    render_request_disclosure,
)
from traceveil.v2.ingest import paste_input, read_sources
from traceveil.v2.perf_bench import build_1mib_representative_sample
from traceveil.v2.perf_bench import LOCKED_SAMPLE_BYTES

ROUNDS = 12
QUERY = LocalDiagnosticQuery(QueryKind.HTTP_STATUS, 504)
HEADER = ShareHeader(
    format=SHARE_FORMAT_V2, version=2, profile="request", question=""
).to_dict()


def deterministic_alias_rng():
    counter = 0

    def draw(length: int) -> bytes:
        nonlocal counter
        counter += 1
        return hashlib.sha256(str(counter).encode("ascii")).digest()[:length]

    return draw


def sources_for_sample():
    gateway, app = build_1mib_representative_sample()
    return read_sources(
        (
            paste_input(gateway.decode("utf-8"), declared_kind=InputKind.REQUEST_JSONL),
            paste_input(app.decode("utf-8"), declared_kind=InputKind.REQUEST_JSONL),
        )
    )


def dense_retry_sources():
    gateway_rows = [
        {
            "request_id": "dense-retry-request",
            "status": 504,
            "authorization": "Bearer SYNTH_DENSE_RETRY_TOKEN",
        }
        for _ in range(100)
    ]
    app_rows = [
        {
            "req": "dense-retry-request",
            "event": "TimeoutError",
            "line": 42,
            "file": "/home/synthetic/app.py",
        }
        for _ in range(100)
    ]
    total_bytes = sum(
        len(json.dumps(row, separators=(",", ":")).encode("utf-8")) + 1
        for row in gateway_rows + app_rows
    )
    index = 0
    while total_bytes < LOCKED_SAMPLE_BYTES:
        index += 1
        gateway_row = {
            "request_id": f"background-gateway-{index}",
            "status": 200,
        }
        app_row = {"req": f"background-app-{index}", "event": "RequestOK", "line": 88}
        gateway_rows.append(gateway_row)
        app_rows.append(app_row)
        total_bytes += sum(
            len(json.dumps(row, separators=(",", ":")).encode("utf-8")) + 1
            for row in (gateway_row, app_row)
        )
    gateway = "".join(
        json.dumps(row, ensure_ascii=False, separators=(",", ":")) + "\n"
        for row in gateway_rows
    )
    app = "".join(
        json.dumps(row, ensure_ascii=False, separators=(",", ":")) + "\n"
        for row in app_rows
    )
    return read_sources(
        (
            paste_input(gateway, declared_kind=InputKind.REQUEST_JSONL),
            paste_input(app, declared_kind=InputKind.REQUEST_JSONL),
        )
    )


def run_pipeline(sources, *, mode: str, rust=None, expected_answers: int = 506) -> int:
    if mode == "rust_parser":
        if rust is None:
            raise RuntimeError("rust_probe_required")
        parsed_sources = tuple(
            rust.parse_sources_to_python([source.raw_text for source in sources])
        )
        expected_rows = tuple(
            len(source.raw_text.splitlines(keepends=True)) for source in sources
        )
        if tuple(len(rows) for rows in parsed_sources) != expected_rows:
            raise RuntimeError("rust_parser_record_count_mismatch")
        parsed_rows = iter(row for source_rows in parsed_sources for row in source_rows)
        original_parser = adapter_jsonl.parse_json_object
        adapter_jsonl.parse_json_object = lambda _line: next(parsed_rows)
        try:
            plan, adapters = _plan_request_disclosure_with_adapters(
                sources, target_status=504
            )
            projection = project.project_validated_sources(
                sources,
                profile="request",
                query=QUERY,
                parsed_requests=adapters,
                rng=deterministic_alias_rng(),
            )
        finally:
            adapter_jsonl.parse_json_object = original_parser
        del parsed_sources, parsed_rows, adapters
    elif mode == "python_reuse":
        plan, adapters = _plan_request_disclosure_with_adapters(
            sources, target_status=504
        )
        projection = project.project_validated_sources(
            sources,
            profile="request",
            query=QUERY,
            parsed_requests=adapters,
            rng=deterministic_alias_rng(),
        )
        del adapters
    elif mode == "python_former":
        plan = plan_request_disclosure(sources, target_status=504)
        projection = project.project_sources(
            sources, profile="request", query=QUERY, rng=deterministic_alias_rng()
        )
    else:
        raise RuntimeError("unknown_pipeline_mode")
    rendered = render_request_disclosure(
        projection, plan, envelope_format=EnvelopeFormat.JSONL
    )
    checked = audit_request_disclosure(
        sources,
        rendered.payload_bytes,
        target_status=504,
        expected_header=HEADER,
    )
    if checked.exit_code != 0 or checked.expected_answer_count != expected_answers:
        raise RuntimeError("disclosure_pipeline_verification_failed")
    return rendered.payload_bytes


def count_adapters(sources, *, mode: str, rust=None, expected_answers: int = 506) -> dict[str, int]:
    calls = Counter()
    original_disclosure_adapter = disclosure.adapt_jsonl_source
    original_project_adapter = project.adapt_jsonl_source
    original_parse = adapter_jsonl.parse_json_object

    def count_disclosure_adapter(*args, **kwargs):
        calls["disclosure"] += 1
        return original_disclosure_adapter(*args, **kwargs)

    def count_project_adapter(*args, **kwargs):
        calls["project"] += 1
        return original_project_adapter(*args, **kwargs)

    def count_parse(*args, **kwargs):
        calls["python_json_object_parse"] += 1
        return original_parse(*args, **kwargs)

    class CountedRust:
        def parse_sources_to_python(self, texts):
            calls["rust_jsonl_batch_calls"] += 1
            return rust.parse_sources_to_python(texts)

    disclosure.adapt_jsonl_source = count_disclosure_adapter
    project.adapt_jsonl_source = count_project_adapter
    adapter_jsonl.parse_json_object = count_parse
    try:
        run_pipeline(
            sources,
            mode=mode,
            rust=CountedRust() if mode == "rust_parser" else rust,
            expected_answers=expected_answers,
        )
    finally:
        disclosure.adapt_jsonl_source = original_disclosure_adapter
        project.adapt_jsonl_source = original_project_adapter
        adapter_jsonl.parse_json_object = original_parse
    return {
        "adapter_invocations": {
            "disclosure": calls["disclosure"],
            "project": calls["project"],
        },
        "json_decode_calls": {
            "python_json_object_parse": calls["python_json_object_parse"],
            "rust_jsonl_batch_calls": calls["rust_jsonl_batch_calls"],
        },
    }


def measure_dense_retry(rust, *, rounds: int = 6) -> dict[str, object]:
    sources = dense_retry_sources()
    expected_answers = 10_000
    python_bytes = run_pipeline(
        sources, mode="python_reuse", expected_answers=expected_answers
    )
    rust_bytes = run_pipeline(
        sources, mode="rust_parser", rust=rust, expected_answers=expected_answers
    )
    if python_bytes != rust_bytes:
        raise RuntimeError("dense_candidate_bytes_mismatch")

    samples = {"python_reuse": [], "rust_parser": []}
    paired_savings = []
    rng = random.Random(20261225)
    for _ in range(rounds):
        order = ["python_reuse", "rust_parser"]
        rng.shuffle(order)
        round_samples = {}
        for mode in order:
            started = time.perf_counter_ns()
            result = run_pipeline(
                sources,
                mode=mode,
                rust=rust,
                expected_answers=expected_answers,
            )
            elapsed = (time.perf_counter_ns() - started) / 1_000_000
            if result != python_bytes:
                raise RuntimeError("dense_candidate_bytes_changed")
            round_samples[mode] = elapsed
            samples[mode].append(elapsed)
        paired_savings.append(
            round_samples["python_reuse"] - round_samples["rust_parser"]
        )
    return {
        "source_bytes": sum(len(source.raw_bytes) for source in sources),
        "records_per_source": [source.line_count for source in sources],
        "matched_answers": expected_answers,
        "candidate_bytes": len(python_bytes),
        "candidate_byte_equality": True,
        "runs_per_mode": rounds,
        "pipeline_ms": {
            mode: {
                "median": round(statistics.median(values), 3),
                "min": round(min(values), 3),
                "max": round(max(values), 3),
            }
            for mode, values in samples.items()
        },
        "rust_ms_saved_vs_python_reuse": {
            "median": round(statistics.median(paired_savings), 3),
            "positive_rounds": sum(value > 0 for value in paired_savings),
            "rounds": len(paired_savings),
        },
    }


def main() -> None:
    sources = sources_for_sample()
    rust = load_probe()
    modes = ("python_former", "python_reuse", "rust_parser")
    expected_candidate = run_pipeline(sources, mode="python_reuse")
    former_candidate = run_pipeline(sources, mode="python_former")
    rust_candidate = run_pipeline(sources, mode="rust_parser", rust=rust)
    if former_candidate != expected_candidate or rust_candidate != expected_candidate:
        raise RuntimeError(
            "disclosure_candidate_bytes_mismatch:"
            f"former={former_candidate == expected_candidate}:"
            f"rust={rust_candidate == expected_candidate}:"
            f"lengths={len(expected_candidate)},{len(former_candidate)},{len(rust_candidate)}"
        )

    order_rng = random.Random(20261223)
    for _ in range(2):
        for mode in modes:
            run_pipeline(sources, mode=mode, rust=rust)

    samples: dict[str, list[float]] = {mode: [] for mode in modes}
    paired_savings = {"python_reuse_vs_former": [], "rust_vs_python_reuse": []}
    for _ in range(ROUNDS):
        round_samples: dict[str, float] = {}
        order = list(modes)
        order_rng.shuffle(order)
        for mode in order:
            started = time.perf_counter_ns()
            run_pipeline(sources, mode=mode, rust=rust)
            elapsed = (time.perf_counter_ns() - started) / 1_000_000
            round_samples[mode] = elapsed
            samples[mode].append(elapsed)
        paired_savings["python_reuse_vs_former"].append(
            round_samples["python_former"] - round_samples["python_reuse"]
        )
        paired_savings["rust_vs_python_reuse"].append(
            round_samples["python_reuse"] - round_samples["rust_parser"]
        )

    dense_retry = measure_dense_retry(rust)

    gateway_bytes = len(sources[0].raw_bytes)
    app_bytes = len(sources[1].raw_bytes)
    print(
        json.dumps(
            {
                "environment": {
                    "python": sys.version.split()[0],
                    "platform": sys.platform,
                },
                "source_bytes": gateway_bytes + app_bytes,
                "gateway_records": sources[0].line_count,
                "app_records": sources[1].line_count,
                "calls_per_run": {
                    mode: count_adapters(sources, mode=mode, rust=rust)
                    for mode in modes
                },
                "runs": ROUNDS,
                "candidate_bytes": len(expected_candidate),
                "candidate_byte_equality": {
                    "former_python": former_candidate == expected_candidate,
                    "rust_parser": rust_candidate == expected_candidate,
                },
                "pipeline_ms": {
                    mode: {
                        "median": round(statistics.median(samples[mode]), 3),
                        "min": round(min(samples[mode]), 3),
                        "max": round(max(samples[mode]), 3),
                    }
                    for mode in modes
                },
                "paired_ms_saved": {
                    name: {
                        "median": round(statistics.median(values), 3),
                        "positive_rounds": sum(value > 0 for value in values),
                        "rounds": len(values),
                    }
                    for name, values in paired_savings.items()
                },
                "dense_retry": dense_retry,
            },
            ensure_ascii=True,
            indent=2,
        )
    )


if __name__ == "__main__":
    main()
