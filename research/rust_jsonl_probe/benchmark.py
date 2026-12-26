"""Compare JSONL parsing against TraceVeil's locked two-source sample.

This non-production probe measures parser/projection headroom. It is not a
semantics-equivalent implementation of the strict TraceVeil adapter.
"""
from __future__ import annotations

from collections import Counter
import hashlib
import json
import random
import re
import statistics
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parents[2] / "src"))

from load_probe import load_probe
from traceveil.v2.adapter_jsonl import adapt_jsonl_source
from traceveil.v2.contracts import (
    EnvelopeFormat,
    ContractError,
    FindingCategory,
    InputKind,
    LocalDiagnosticQuery,
    QueryKind,
    Source,
    SourceOrigin,
    parse_json_object,
)
from traceveil.v2.candidate_parser import parse_external_candidate
from traceveil.v2.disclosure import plan_request_disclosure, render_request_disclosure
from traceveil.v2.perf_bench import (
    LOCKED_SAMPLE_BYTES,
    build_1mib_representative_sample,
    describe_locked_1mib_sample,
)
from traceveil.v2.project import project_validated_sources
from traceveil.v2.verify_privacy import (
    _TargetAutomaton,
    _candidate_scan_views,
    _extract_targets_from_sources,
    _matches_in_text,
)


def python_aggregate(text: str) -> tuple[int, int, int, int, int]:
    records = status_504 = request_ids = text_values = bytes_scanned = 0
    for physical_line in text.splitlines():
        if not physical_line:
            continue
        row = json.loads(physical_line)
        records += 1
        status_504 += row.get("status") == 504
        request_id = row["request_id"] if "request_id" in row else row.get("req")
        request_ids += isinstance(request_id, str) or _as_i64(request_id) is not None
        text_values += sum(
            isinstance(value, str) and bool(value.strip()) for value in row.values()
        )
        bytes_scanned += len(physical_line.encode("utf-8"))
    return records, status_504, request_ids, text_values, bytes_scanned


def python_index(text: str) -> tuple[int, int, list[tuple[str, int]]]:
    records = statuses = 0
    request_counts: Counter[str] = Counter()
    for physical_line in text.splitlines():
        if not physical_line:
            continue
        row = json.loads(physical_line)
        records += 1
        statuses += row.get("status") == 504
        request_id = row["request_id"] if "request_id" in row else row.get("req")
        if isinstance(request_id, str):
            request_counts[request_id] += 1
    return records, statuses, sorted(request_counts.items())


def _as_i64(value: object) -> int | None:
    if type(value) is not int or not -(2**63) <= value < 2**63:
        return None
    return value


def python_extract(
    text: str,
) -> list[tuple[int, str | None, int | None, str | None, int | None]]:
    output = []
    for line_index, physical_line in enumerate(text.splitlines(), 1):
        if not physical_line:
            continue
        row = json.loads(physical_line)
        request = row.get("request_id")
        if request is None:
            request = row.get("req")
        output.append(
            (
                line_index,
                request if isinstance(request, str) else None,
                _as_i64(row.get("status")),
                row.get("event") if isinstance(row.get("event"), str) else None,
                _as_i64(row.get("line")),
            )
        )
    return output


def python_objects(texts):
    return tuple(
        [parse_json_object(line) for line in text.splitlines() if line]
        for text in texts
    )


def _measure_interleaved(operations, texts, expected, rounds: int = 20):
    samples: dict[str, list[float]] = {name: [] for name, _function, _oracle in operations}
    for iteration in range(rounds):
        shift = iteration % len(operations)
        ordered = operations[shift:] + operations[:shift]
        for name, function, oracle_name in ordered:
            started = time.perf_counter_ns()
            actual = function(texts)
            samples[name].append((time.perf_counter_ns() - started) / 1_000_000)
            assert actual == expected[oracle_name], (
                f"oracle_mismatch:{name}:expected={oracle_name}"
            )
    return {
        name: (statistics.median(values), max(values) - min(values))
        for name, values in samples.items()
    }


def _privacy_match_inputs(sources):
    query = LocalDiagnosticQuery(QueryKind.HTTP_STATUS, 504)
    plan = plan_request_disclosure(sources, target_status=504)
    projection = project_validated_sources(
        sources,
        profile="request",
        query=query,
    )
    rendered = render_request_disclosure(
        projection, plan, envelope_format=EnvelopeFormat.JSONL
    )
    candidate = parse_external_candidate(rendered.payload_bytes)
    adapted = {
        source.source_id: adapt_jsonl_source(source, include_field_spans=False)
        for source in sources
    }
    targets, _has_unclosed_source = _extract_targets_from_sources(
        sources, request_adapted=adapted
    )
    short_targets = {
        target.value: target
        for target in targets
        if target.strategy == "short_structured"
    }
    text_targets = tuple(
        target for target in targets if target.strategy != "short_structured"
    )
    needs_scalars = bool(short_targets) or any(
        target.number is not None for target in text_targets
    )
    masked, decoded, _short_views, _decoded_secrets = _candidate_scan_views(
        candidate,
        candidate.raw_text,
        include_short_views=any(not value.isdigit() for value in short_targets),
        scalars=set() if needs_scalars else None,
    )
    return text_targets, (masked, "\n".join(decoded))


def _diverse_privacy_match_inputs():
    gateway, app = build_1mib_representative_sample(target_bytes=LOCKED_SAMPLE_BYTES)
    pattern = re.compile(rb"synth(?=-perf-req-(\d{6}))")

    def rewrite(payload):
        return pattern.sub(lambda match: f"{int(match[1]):04x}".encode() + b"h", payload)

    changed = tuple(rewrite(payload) for payload in (gateway, app))
    if tuple(map(len, changed)) != (len(gateway), len(app)):
        raise RuntimeError("diverse_sample_changed_byte_length")
    sources = tuple(
        Source(
            source_id=source_id,
            origin=SourceOrigin.PASTE,
            declared_kind=InputKind.REQUEST_JSONL,
            label=f"diverse-source-{source_id}",
            raw_text=raw.decode("utf-8"),
            raw_bytes=raw,
            line_count=raw.count(b"\n"),
        )
        for source_id, raw in enumerate(changed, 1)
    )
    return _privacy_match_inputs(sources), hashlib.sha256(changed[0] + changed[1]).hexdigest()


def _python_privacy_match_indices(targets, texts: tuple[str, ...]) -> tuple[int, ...]:
    matcher = _TargetAutomaton(targets)
    found: set[int] = set()
    for text in texts:
        found.update(matcher.match_indices(text))
    return tuple(sorted(found))


def _python_direct_search_indices(targets, texts: tuple[str, ...]) -> tuple[int, ...]:
    """Check each full pattern with CPython's C-level substring search."""
    found = []
    for index, target in enumerate(targets):
        if target.category in {FindingCategory.EMAIL, FindingCategory.HOST}:
            if any(_matches_in_text(target, text) for text in texts):
                found.append(index)
        elif any(target.value in text for text in texts) and (
            target.strategy == "substring"
            or any(_matches_in_text(target, text) for text in texts)
        ):
            found.append(index)
    return tuple(found)


def _python_regex_prefix_indices(targets, texts: tuple[str, ...]) -> tuple[int, ...]:
    """Use a compiled C-level regex prefilter for diverse four-character prefixes."""
    by_prefix = {}
    for index, target in enumerate(targets):
        if len(target.value) >= 4:
            by_prefix.setdefault(target.value[:4], []).append(index)
    if not by_prefix or len(by_prefix) <= 64 or any(len(target.value) < 4 for target in targets):
        return _python_privacy_match_indices(targets, texts)
    prefix_pattern = re.compile("(?=(" + "|".join(re.escape(prefix) for prefix in by_prefix) + "))")
    raw_hits = set()
    for text in texts:
        for match in prefix_pattern.finditer(text):
            for index in by_prefix[match.group(1)]:
                if targets[index].value in text:
                    raw_hits.add(index)
    found = []
    for index, target in enumerate(targets):
        if target.category in {FindingCategory.EMAIL, FindingCategory.HOST}:
            if any(_matches_in_text(target, text) for text in texts):
                found.append(index)
        elif index in raw_hits and (
            target.strategy == "substring"
            or any(_matches_in_text(target, text) for text in texts)
        ):
            found.append(index)
    return tuple(found)


def _python_gram_prefix_indices(targets, texts: tuple[str, ...]) -> tuple[int, ...]:
    """Index four-character windows once, then verify only represented prefixes."""
    by_prefix = {}
    for index, target in enumerate(targets):
        if len(target.value) < 4:
            return _python_privacy_match_indices(targets, texts)
        by_prefix.setdefault(target.value[:4], []).append(index)
    if len(by_prefix) <= 64:
        return _python_privacy_match_indices(targets, texts)
    raw_hits = set()
    for text in texts:
        if len(text) < 4:
            continue
        grams = {text[position : position + 4] for position in range(len(text) - 3)}
        for prefix, indices in by_prefix.items():
            if prefix not in grams:
                continue
            for index in indices:
                if targets[index].value in text:
                    raw_hits.add(index)
    found = []
    for index, target in enumerate(targets):
        if target.category in {FindingCategory.EMAIL, FindingCategory.HOST}:
            if any(_matches_in_text(target, text) for text in texts):
                found.append(index)
        elif index in raw_hits and (
            target.strategy == "substring"
            or any(_matches_in_text(target, text) for text in texts)
        ):
            found.append(index)
    return tuple(found)


def _python_anchor_find_indices(targets, texts: tuple[str, ...]) -> tuple[int, ...]:
    """Run the existing C-level prefix-search path without its old 64-prefix cap."""
    by_prefix = {}
    for index, target in enumerate(targets):
        if len(target.value) < 4:
            return _python_privacy_match_indices(targets, texts)
        by_length = by_prefix.setdefault(target.value[:4], {})
        by_value = by_length.setdefault(len(target.value), {})
        by_value.setdefault(target.value, []).append(index)
    raw_hits = set()
    for text in texts:
        for prefix, by_length in by_prefix.items():
            position = text.find(prefix)
            while position >= 0:
                for length, by_value in by_length.items():
                    raw_hits.update(by_value.get(text[position : position + length], ()))
                position = text.find(prefix, position + 1)
    found = []
    for index, target in enumerate(targets):
        if target.category in {FindingCategory.EMAIL, FindingCategory.HOST}:
            if any(_matches_in_text(target, text) for text in texts):
                found.append(index)
        elif index in raw_hits and (
            target.strategy == "substring"
            or any(_matches_in_text(target, text) for text in texts)
        ):
            found.append(index)
    return tuple(found)


def _rust_privacy_match_indices(rust, targets, texts: tuple[str, ...]) -> tuple[int, ...]:
    patterns = [target.value for target in targets]
    raw_hits = rust.match_pattern_indices_batch(patterns, list(texts))
    possible = set().union(*(set(indices) for indices in raw_hits))
    found = []
    for index, target in enumerate(targets):
        if target.category in {FindingCategory.EMAIL, FindingCategory.HOST}:
            if any(_matches_in_text(target, text) for text in texts):
                found.append(index)
        elif index in possible and (
            target.strategy == "substring"
            or any(_matches_in_text(target, text) for text in texts)
        ):
            found.append(index)
    return tuple(found)


def _measure_privacy_matchers(rust, targets, texts, rounds: int = 20):
    expected = _python_privacy_match_indices(targets, texts)
    operations = (
        ("python", lambda: _python_privacy_match_indices(targets, texts)),
        ("python_direct_search", lambda: _python_direct_search_indices(targets, texts)),
        ("python_regex_prefix", lambda: _python_regex_prefix_indices(targets, texts)),
        ("python_gram_prefix", lambda: _python_gram_prefix_indices(targets, texts)),
        (
            "rust_aho_corasick_with_python_policy",
            lambda: _rust_privacy_match_indices(rust, targets, texts),
        ),
    )
    samples = {name: [] for name, _operation in operations}
    rng = random.Random(20261223)
    for _ in range(rounds):
        ordered = list(operations)
        rng.shuffle(ordered)
        for name, operation in ordered:
            started = time.perf_counter_ns()
            actual = operation()
            samples[name].append((time.perf_counter_ns() - started) / 1_000_000)
            assert actual == expected, f"privacy_match_oracle_mismatch:{name}"
    return {
        name: {
            "median_ms": statistics.median(values),
            "range_ms": max(values) - min(values),
        }
        for name, values in samples.items()
    }, expected


def _matcher_sweep() -> None:
    """Save balanced P0, low-complexity Python, and native matcher rounds."""
    rust = load_probe()
    locked_gateway, locked_app = build_1mib_representative_sample(target_bytes=LOCKED_SAMPLE_BYTES)
    fixtures = []
    for name, payloads in (
        ("locked", (locked_gateway, locked_app)),
        ("diverse", tuple(
            re.sub(
                rb"synth(?=-perf-req-(\d{6}))",
                lambda match: f"{int(match[1]):04x}".encode() + b"h",
                payload,
            )
            for payload in (locked_gateway, locked_app)
        )),
    ):
        sources = tuple(
            Source(
                source_id=source_id, origin=SourceOrigin.PASTE,
                declared_kind=InputKind.REQUEST_JSONL, label=f"{name}-{source_id}",
                raw_text=payload.decode("utf-8"), raw_bytes=payload,
                line_count=payload.count(b"\n"),
            )
            for source_id, payload in enumerate(payloads, 1)
        )
        targets, views = _privacy_match_inputs(sources)
        prefix_count = len({target.value[:4] for target in targets if len(target.value) >= 4})
        fixtures.append((name, payloads, targets, views, prefix_count))

    rng = random.Random(20261224)
    methods = {
        "P0_python": _python_privacy_match_indices,
        "P1_gram_python": _python_gram_prefix_indices,
        "P1_anchor_find": _python_anchor_find_indices,
        "R_rust": lambda targets, texts: _rust_privacy_match_indices(rust, targets, texts),
    }
    for name, payloads, targets, clean_views, prefix_count in fixtures:
        texts_by_hit = {
            "zero": clean_views,
            "one": (clean_views[0] + "\n" + targets[0].value, clean_views[1]),
            "dense_64": (
                clean_views[0] + "\n" + "\n".join(target.value for target in targets[:64]),
                clean_views[1],
            ),
        }
        for hit_case, texts in texts_by_hit.items():
            expected = methods["P0_python"](targets, texts)
            for method in methods.values():
                if method(targets, texts) != expected:
                    raise RuntimeError(f"matcher_semantic_mismatch:{name}:{hit_case}")
            for round_index in range(8):
                order = list(methods)
                rng.shuffle(order)
                for mode in order:
                    started = time.perf_counter_ns()
                    actual = methods[mode](targets, texts)
                    elapsed = (time.perf_counter_ns() - started) / 1_000_000
                    if actual != expected:
                        raise RuntimeError(f"matcher_semantic_mismatch:{name}:{hit_case}:{mode}")
                    print(json.dumps({
                        "sample": name,
                        "input_sha256": hashlib.sha256(payloads[0] + payloads[1]).hexdigest(),
                        "source_bytes": sum(map(len, payloads)),
                        "records": sum(payload.count(b"\n") for payload in payloads),
                        "targets": len(targets),
                        "distinct_four_char_prefixes": prefix_count,
                        "candidate_view_bytes": sum(len(text.encode("utf-8")) for text in texts),
                        "hit_case": hit_case,
                        "verified_hit_indices": len(expected),
                        "mode": mode,
                        "elapsed_ms": round(elapsed, 3),
                        "native_path": str(Path(rust.__file__).resolve()) if mode == "R_rust" else None,
                        "native_calls": int(mode == "R_rust"),
                    }, sort_keys=True), flush=True)


def main() -> None:
    if sys.argv[1:] == ["--matcher-only"]:
        _matcher_sweep()
        return
    sample_info = describe_locked_1mib_sample()
    gateway_bytes, app_bytes = build_1mib_representative_sample(
        target_bytes=LOCKED_SAMPLE_BYTES
    )
    raw_sources = (gateway_bytes, app_bytes)
    texts = tuple(raw.decode("utf-8") for raw in raw_sources)
    sources = tuple(
        Source(
            source_id=source_id,
            origin=SourceOrigin.PASTE,
            declared_kind=InputKind.REQUEST_JSONL,
            label=f"source-{source_id}",
            raw_text=text,
            raw_bytes=raw,
            line_count=raw.count(b"\n"),
        )
        for source_id, (raw, text) in enumerate(zip(raw_sources, texts, strict=True), 1)
    )
    rust = load_probe()

    def python_aggregate_batch(values):
        return tuple(python_aggregate(text) for text in values)

    def rust_aggregate_each(values):
        return tuple(rust.parse_request_jsonl(text) for text in values)

    def rust_aggregate_batch(values):
        return tuple(rust.parse_sources_batch(list(values)))

    def python_index_batch(values):
        return tuple(python_index(text) for text in values)

    def rust_index_each(values):
        return tuple(rust.index_request_jsonl(text) for text in values)

    def rust_index_batch(values):
        return tuple(rust.index_sources_batch(list(values)))

    def python_extract_batch(values):
        return tuple(python_extract(text) for text in values)

    def rust_extract_each(values):
        return tuple(rust.extract_request_fields(text) for text in values)

    def rust_extract_batch(values):
        return tuple(rust.extract_sources_batch(list(values)))

    def rust_objects_each(values):
        return tuple(
            rust.parse_sources_to_python([text])[0] for text in values
        )

    def rust_objects_batch(values):
        return tuple(rust.parse_sources_to_python(list(values)))

    expected = {
        "aggregate": python_aggregate_batch(texts),
        "index": python_index_batch(texts),
        "extract": python_extract_batch(texts),
        "objects": python_objects(texts),
    }
    operations = (
        ("python_aggregate_per_source", python_aggregate_batch, "aggregate"),
        ("rust_aggregate_two_ffi_calls", rust_aggregate_each, "aggregate"),
        ("rust_aggregate_one_batched_ffi_call", rust_aggregate_batch, "aggregate"),
        ("python_index_per_source", python_index_batch, "index"),
        ("rust_index_two_ffi_calls", rust_index_each, "index"),
        ("rust_index_one_batched_ffi_call", rust_index_batch, "index"),
        ("python_extract_per_source", python_extract_batch, "extract"),
        (
            "rust_extract_two_ffi_calls_with_python_objects",
            rust_extract_each,
            "extract",
        ),
        (
            "rust_extract_one_batched_ffi_call_with_python_objects",
            rust_extract_batch,
            "extract",
        ),
        ("python_full_object_parse_per_source", python_objects, "objects"),
        ("rust_full_object_parse_two_ffi_calls", rust_objects_each, "objects"),
        ("rust_full_object_parse_one_batched_ffi_call", rust_objects_batch, "objects"),
    )

    timings = _measure_interleaved(operations, texts, expected)
    print(
        f"sample_bytes={sample_info['total_bytes']} "
        f"gateway_bytes={sample_info['gateway_bytes']} app_bytes={sample_info['app_bytes']} "
        f"gateway_records={sample_info['gateway_records']} app_records={sample_info['app_records']} "
        f"combined_sha256={sample_info['combined_sha256']}"
    )
    print(
        "interleaved_rounds=20; Rust aggregate, index counts, compact row "
        "projections, and full object conversion checked against Python results"
    )
    for name, (median, spread) in timings.items():
        print(f"{name} median_ms={median:.3f} range_ms={spread:.3f}")

    for include_spans in (False, True):
        samples = []
        adapter_results = None
        for _ in range(20):
            started = time.perf_counter_ns()
            adapter_results = tuple(
                adapt_jsonl_source(source, include_field_spans=include_spans)
                for source in sources
            )
            samples.append((time.perf_counter_ns() - started) / 1_000_000)
        assert tuple(len(result.records) for result in adapter_results) == (
            sample_info["gateway_records"],
            sample_info["app_records"],
        )
        assert all(str(result.status) == "pass" for result in adapter_results)
        print(
            f"traceveil_adapter_spans={include_spans} median_ms={statistics.median(samples):.3f} "
            f"range_ms={max(samples) - min(samples):.3f} records="
            f"{sum(len(result.records) for result in adapter_results)}"
        )

    duplicate_line = '{"request_id":"first","request_id":"second"}'
    try:
        parse_json_object(duplicate_line)
    except ContractError as error:
        strict_duplicate_code = error.code
    else:
        strict_duplicate_code = None
    rust_duplicate_result = rust.parse_request_jsonl(duplicate_line + "\n")
    rust_duplicate_objects = rust.parse_sources_to_python([duplicate_line + "\n"])
    assert strict_duplicate_code == "duplicate_json_key"
    assert rust_duplicate_objects[0][0]["request_id"] == "second"
    print(
        "duplicate_key_contract_mismatch="
        f"python:{strict_duplicate_code},rust_probe:accepted({rust_duplicate_result[0]} record)"
    )

    privacy_targets, candidate_views = _privacy_match_inputs(sources)
    matcher_timings, matched_targets = _measure_privacy_matchers(
        rust, privacy_targets, candidate_views
    )
    positive_index = next(
        index
        for index, target in enumerate(privacy_targets)
        if target.strategy == "substring" and len(target.value) >= 8
    )
    positive_views = (
        candidate_views[0] + "\n" + privacy_targets[positive_index].value,
        candidate_views[1],
    )
    python_positive = _python_privacy_match_indices(privacy_targets, positive_views)
    rust_positive = _rust_privacy_match_indices(rust, privacy_targets, positive_views)
    assert rust_positive == python_positive
    assert positive_index in python_positive
    print(
        f"privacy_text_matcher_targets={len(privacy_targets)} "
        f"candidate_view_bytes={sum(len(text.encode('utf-8')) for text in candidate_views)} "
        f"clean_candidate_matches={len(matched_targets)} "
        f"synthetic_residual_matches={len(python_positive)}"
    )
    for name, timing in matcher_timings.items():
        print(
            f"privacy_text_matcher={name} median_ms={timing['median_ms']:.3f} "
            f"range_ms={timing['range_ms']:.3f}"
        )

    (diverse_targets, diverse_views), diverse_hash = _diverse_privacy_match_inputs()
    diverse_timings, diverse_hits = _measure_privacy_matchers(rust, diverse_targets, diverse_views)
    print(
        f"diverse_sample_sha256={diverse_hash} bytes={sum(len(text.encode('utf-8')) for text in diverse_views)} "
        f"targets={len(diverse_targets)} prefixes={len({target.value[:4] for target in diverse_targets})} "
        f"clean_candidate_matches={len(diverse_hits)}"
    )
    for name, timing in diverse_timings.items():
        print(
            f"diverse_privacy_text_matcher={name} median_ms={timing['median_ms']:.3f} "
            f"range_ms={timing['range_ms']:.3f}"
        )


if __name__ == "__main__":
    main()
