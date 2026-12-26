"""Balanced fresh-process comparison of P0, P1 and the Rust matcher probe."""

from __future__ import annotations

from collections import Counter, deque
import hashlib
import itertools
import json
import os
from pathlib import Path
import random
import sqlite3
import statistics
import subprocess
import sys
import tempfile
import time
import uuid

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
sys.path.insert(0, str(ROOT / "research/rust_jsonl_probe"))

from traceveil.v2.contracts import (
    MAX_TOTAL_INPUT_BYTES,
    FindingCategory,
    InputKind,
    SectionStatus,
    Source,
    SourceOrigin,
)
from traceveil.v2.disclosure import audit_request_disclosure
from traceveil.v2.ingest import paste_input, read_sources
from traceveil.v2.perf_bench import build_1mib_representative_sample

BASELINE = "8a36e7cbb379b43d27d91f97a25808e6a34c996c"
class _P0TargetAutomaton:
    """Original 8a36e7c matcher, kept only as the benchmark control."""

    __slots__ = ("_edges", "_fail", "_out", "_targets", "_anchor_groups")

    def __init__(self, targets):
        self._targets = tuple(targets)
        anchor_groups = {}
        anchorable = True
        for index, target in enumerate(self._targets):
            value = target.value
            if len(value) < 4:
                anchorable = False
                break
            by_length = anchor_groups.setdefault(value[:4], {})
            by_value = by_length.setdefault(len(value), {})
            by_value.setdefault(value, []).append(index)
        if anchorable and len(anchor_groups) <= 64:
            self._edges = self._fail = self._out = None
            self._anchor_groups = anchor_groups
            return

        self._anchor_groups = None
        edges = [{}]
        fail = [0]
        out = [[]]
        for index, target in enumerate(self._targets):
            state = 0
            for character in target.value:
                next_state = edges[state].get(character)
                if next_state is None:
                    next_state = len(edges)
                    edges[state][character] = next_state
                    edges.append({})
                    fail.append(0)
                    out.append([])
                state = next_state
            out[state].append(index)
        queue = deque(edges[0].values())
        while queue:
            current = queue.popleft()
            for character, next_state in edges[current].items():
                queue.append(next_state)
                failure = fail[current]
                while failure and character not in edges[failure]:
                    failure = fail[failure]
                fail[next_state] = edges[failure].get(character, 0)
                if out[fail[next_state]]:
                    out[next_state].extend(out[fail[next_state]])
        self._edges, self._fail, self._out = edges, fail, out

    def _raw_hits(self, text):
        hits = set()
        if self._anchor_groups is not None:
            for anchor, by_length in self._anchor_groups.items():
                position = text.find(anchor)
                while position >= 0:
                    for length, values in by_length.items():
                        hits.update(values.get(text[position : position + length], ()))
                    position = text.find(anchor, position + 1)
            return hits
        state = 0
        for character in text:
            while state and character not in self._edges[state]:
                state = self._fail[state]
            state = self._edges[state].get(character, 0)
            if self._out[state]:
                hits.update(self._out[state])
        return hits

    def match_indices(self, text):
        from traceveil.v2.contracts import FindingCategory
        from traceveil.v2.verify_privacy import _ascii_lower_view, _matches_in_text

        if not text or not self._targets:
            return []
        raw_hits = self._raw_hits(text)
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


def _typed_id(value):
    if type(value) is str and value:
        return "str", value
    if type(value) is int:
        return "int", str(value)
    return None


def _source_rows(payload):
    return [json.loads(line) for line in payload.splitlines() if line]


def _sqlite_truth(gateway_payload, app_payload):
    gateway, app = _source_rows(gateway_payload), _source_rows(app_payload)
    with sqlite3.connect(":memory:") as database:
        database.executescript(
            "CREATE TABLE g(record INT, id_type TEXT, id_value TEXT, status INT);"
            "CREATE TABLE a(record INT, id_type TEXT, id_value TEXT, event TEXT, line INT);"
        )
        for record, row in enumerate(gateway, 1):
            request = _typed_id(row.get("request_id"))
            if request is not None and type(row.get("status")) is int:
                database.execute("INSERT INTO g VALUES (?, ?, ?, ?)", (record, *request, row["status"]))
        for record, row in enumerate(app, 1):
            request = _typed_id(row.get("req"))
            event, line = row.get("event"), row.get("line")
            if request is not None and type(event) is str and event and type(line) is int and line >= 1:
                database.execute("INSERT INTO a VALUES (?, ?, ?, ?, ?)", (record, *request, event, line))
        joined = database.execute(
            "SELECT g.record, a.record, a.event, a.line FROM g JOIN a "
            "ON g.id_type=a.id_type AND g.id_value=a.id_value WHERE g.status=504 "
            "ORDER BY g.record,a.record,a.event,a.line"
        ).fetchall()
    answers = Counter(((1, gr), (2, ar), event, line) for gr, ar, event, line in joined)
    return gateway, app, answers


def _validate_candidate(payload, sources, truth):
    from traceveil.v2.candidate_parser import parse_external_candidate

    parsed = parse_external_candidate(payload)
    if parsed.status is not SectionStatus.PASS or parsed.header is None:
        raise AssertionError(("candidate_parse", parsed.reason_codes))
    if parsed.header.get("version") != 2 or parsed.header.get("question"):
        raise AssertionError("candidate_header_mismatch")
    roles = {}
    for gateway, app, _event, _line in truth:
        roles.setdefault(gateway, set()).update(("request", "status"))
        roles.setdefault(app, set()).update(("request", "event", "line"))
    rows = {record.position_key: record for record in parsed.records}
    if rows.keys() != roles.keys() or len(rows) != len(parsed.records):
        raise AssertionError("candidate_position_mismatch")
    originals = {
        **{(1, index): row for index, row in enumerate(sources[0][1], 1)},
        **{(2, index): row for index, row in enumerate(sources[1][1], 1)},
    }
    forward, reverse = {}, {}
    for position, required in roles.items():
        record = rows[position]
        source, number = position
        original = originals[position]
        original_id = original.get("request_id", original.get("req"))
        expected_fields = set(required)
        expected_kind = "request_app" if "event" in required or "line" in required else "request_gateway"
        fields = record.fields
        if record.kind != expected_kind or set(fields) != expected_fields:
            raise AssertionError(("candidate_fields", position, record.kind, sorted(fields)))
        if "status" in required and fields.get("status") != original.get("status"):
            raise AssertionError(("candidate_status", position))
        if "event" in required and (
            fields.get("event") != original.get("event") or fields.get("line") != original.get("line")
        ):
            raise AssertionError(("candidate_diagnostic", position))
        alias = fields.get("request")
        typed = _typed_id(original_id)
        if type(alias) is not str or alias == str(original_id):
            raise AssertionError(("candidate_alias", position))
        if typed in forward and forward[typed] != alias:
            raise AssertionError(("alias_split", position))
        if alias in reverse and reverse[alias] != typed:
            raise AssertionError(("alias_merge", position))
        forward[typed], reverse[alias] = alias, typed
    actual = Counter()
    for gateway_pos, gateway in rows.items():
        if gateway.fields.get("status") != 504:
            continue
        for app_pos, app in rows.items():
            if "event" in app.fields and gateway.fields.get("request") == app.fields.get("request"):
                actual[(gateway_pos, app_pos, app.fields["event"], app.fields["line"])] += 1
    if actual != truth:
        raise AssertionError(("candidate_answers", sum(actual.values()), sum(truth.values())))
    audited = audit_request_disclosure(sources[2], payload, target_status=504, header_version=2)
    if audited.exit_code != 0 or audited.privacy is None or audited.privacy.status is not SectionStatus.PASS:
        raise AssertionError(("independent_product_audit", audited.reason_codes))
    return {"answer_count": sum(actual.values()), "position_count": len(rows), "privacy": str(audited.privacy.status)}


def _load_rust_routing():
    from importlib.machinery import ExtensionFileLoader
    from importlib.util import module_from_spec, spec_from_file_location
    module_path = next(
        path for path in (
            ROOT / "research/rust_jsonl_probe/target/release/traceveil_rust_jsonl_probe.dll",
            ROOT / "research/rust_jsonl_probe/target/release/traceveil_rust_jsonl_probe.pyd",
            ROOT / "research/rust_jsonl_probe/target/release/libtraceveil_rust_jsonl_probe.so",
            ROOT / "research/rust_jsonl_probe/target/release/libtraceveil_rust_jsonl_probe.dylib",
        ) if path.is_file()
    ).resolve()
    name = "traceveil_rust_jsonl_probe"
    loader = ExtensionFileLoader(name, str(module_path))
    spec = spec_from_file_location(name, module_path, loader=loader)
    module = module_from_spec(spec)
    loader.exec_module(module)
    return module


def _child(mode, folder):
    from traceveil import cli
    from traceveil.v2 import verify_privacy
    from traceveil.v2.perf_bench import get_process_peak_memory_mib

    calls = {"rust_calls": 0, "patterns": 0, "module_path": None}
    if mode == "P0":
        verify_privacy._TargetAutomaton = _P0TargetAutomaton
    elif mode == "R":
        rust = _load_rust_routing()
        original_scan = verify_privacy._text_residuals
        original_matcher = verify_privacy._TargetAutomaton
        calls["module_path"] = str(Path(rust.__file__).resolve())

        def rust_scan(targets, masked, decoded, scalars):
            texts = (masked, "\n".join(decoded))
            raw_hits = rust.match_pattern_indices_batch([target.value for target in targets], list(texts))
            if type(raw_hits) not in (tuple, list) or len(raw_hits) != len(texts):
                raise RuntimeError("invalid_rust_matcher_result")
            normalized = []
            for hits in raw_hits:
                if type(hits) not in (tuple, list) or any(type(index) is not int for index in hits):
                    raise RuntimeError("invalid_rust_matcher_indices")
                if any(index < 0 or index >= len(targets) for index in hits):
                    raise RuntimeError("rust_matcher_index_out_of_range")
                normalized.append(set(hits))
            calls["rust_calls"] += 1
            calls["patterns"] += len(targets)

            class RustMatcher:
                match_indices = original_matcher.match_indices

                def __init__(self, items):
                    if tuple(items) != tuple(targets):
                        raise RuntimeError("rust_matcher_target_batch_changed")
                    self._targets = tuple(items)
                    self._case_insensitive_indices = tuple(
                        index for index, target in enumerate(self._targets)
                        if target.category in (FindingCategory.EMAIL, FindingCategory.HOST)
                    )

                def _raw_hits(self, text):
                    try:
                        index = texts.index(text)
                    except ValueError:
                        raise RuntimeError("rust_matcher_text_view_changed") from None
                    return normalized[index]

            verify_privacy._TargetAutomaton = RustMatcher
            try:
                yield from original_scan(targets, masked, decoded, scalars)
            finally:
                verify_privacy._TargetAutomaton = original_matcher

        verify_privacy._text_residuals = rust_scan

    report_code = cli.main([
        "disclose", "--source", str(folder / "gateway.jsonl"),
        "--source", str(folder / "app.jsonl"), "--kind", "request-jsonl",
        "--status", "504", "--format", "jsonl", "--out", str(folder / "candidate.jsonl"),
    ])
    calls["peak_memory_mib"] = get_process_peak_memory_mib()[0]
    print(json.dumps(calls, sort_keys=True), file=sys.stderr)
    return report_code


def _make_fixtures():
    locked = build_1mib_representative_sample(target_bytes=1_048_731)
    tiny = build_1mib_representative_sample(target_bytes=4096)
    prefix = __import__("re").compile(rb"synth(?=-perf-req-(\d{6}))")
    diverse = tuple(
        prefix.sub(lambda match: f"{int(match[1]):04x}".encode() + b"h", payload)
        for payload in locked
    )
    if tuple(map(len, locked)) != tuple(map(len, diverse)):
        raise AssertionError("diverse_sample_changed_size")
    return (("tiny", tiny), ("locked", locked), ("diverse", diverse))


def _near_limit_uuid_fixture():
    """Build a near-limit, one-to-one query with diverse UUID request IDs."""
    rng = random.Random(20261224)
    gateway_rows, app_rows = [], []
    event = "TimeoutException_" + "x" * 40
    note = "safe-payload-padding-" + "x" * 21
    for index in range(7_000):
        request = str(uuid.UUID(int=rng.getrandbits(128)))
        gateway_rows.append(json.dumps({
            "request_id": request,
            "status": 504,
            "note": note,
        }, separators=(",", ":")).encode("ascii") + b"\n")
        app_rows.append(json.dumps({
            "req": request,
            "event": event,
            "line": index + 1,
            "note": note,
        }, separators=(",", ":")).encode("ascii") + b"\n")
    payloads = (b"".join(gateway_rows), b"".join(app_rows))
    if sum(map(len, payloads)) > MAX_TOTAL_INPUT_BYTES:
        raise AssertionError("near_limit_fixture_exceeds_input_budget")
    if len({json.loads(row)["request_id"] for row in gateway_rows}) != len(gateway_rows):
        raise AssertionError("near_limit_fixture_request_ids_not_unique")
    return "near_limit_uuid", payloads


def _short_id_fixture():
    """Build request logs whose identifiers exercise the short-target path."""
    gateway_rows, app_rows = [], []
    event = "TimeoutException"
    for index in range(1_500):
        request = f"{chr(0x4E00 + index // 100)}{index % 100:02x}"
        gateway_rows.append(json.dumps({
            "request_id": request,
            "status": 504,
        }, ensure_ascii=False, separators=(",", ":")).encode("utf-8") + b"\n")
        app_rows.append(json.dumps({
            "req": request,
            "event": event,
            "line": index + 1,
        }, ensure_ascii=False, separators=(",", ":")).encode("utf-8") + b"\n")
    payloads = (b"".join(gateway_rows), b"".join(app_rows))
    if sum(map(len, payloads)) > MAX_TOTAL_INPUT_BYTES:
        raise AssertionError("short_id_fixture_exceeds_input_budget")
    if len({json.loads(row)["request_id"] for row in gateway_rows}) != len(gateway_rows):
        raise AssertionError("short_id_fixture_request_ids_not_unique")
    return "short_id", payloads


def _run_matcher_stage():
    """Compare only matcher construction and scanning with full production policies."""
    from benchmark import _privacy_match_inputs, _rust_privacy_match_indices

    rust = _load_rust_routing()
    from traceveil.v2 import verify_privacy

    p1_matcher = verify_privacy._TargetAutomaton

    def run_matcher(matcher_type, targets, texts):
        matcher = matcher_type(targets)
        found = set()
        for text in texts:
            found.update(matcher.match_indices(text))
        return tuple(sorted(found))

    modes = {
        "P0_python": lambda targets, texts: run_matcher(_P0TargetAutomaton, targets, texts),
        "P1_python": lambda targets, texts: run_matcher(p1_matcher, targets, texts),
        "R_rust": lambda targets, texts: _rust_privacy_match_indices(rust, targets, texts),
    }
    orders = list(itertools.permutations(modes))
    for sample_name, payloads in _make_fixtures()[1:]:
        sources = tuple(
            Source(
                source_id=source_id, origin=SourceOrigin.PASTE,
                declared_kind=InputKind.REQUEST_JSONL, label=f"{sample_name}-{source_id}",
                raw_text=payload.decode("utf-8"), raw_bytes=payload,
                line_count=payload.count(b"\n"),
            )
            for source_id, payload in enumerate(payloads, 1)
        )
        targets, clean = _privacy_match_inputs(sources)
        text_cases = {
            "zero": clean,
            "one": (clean[0] + "\n" + targets[0].value, clean[1]),
            "dense_64": (
                clean[0] + "\n" + "\n".join(target.value for target in targets[:64]), clean[1]
            ),
        }
        fingerprint = hashlib.sha256(payloads[0] + payloads[1]).hexdigest()
        for hit_case, texts in text_cases.items():
            expected = modes["P0_python"](targets, texts)
            for mode, operation in modes.items():
                if operation(targets, texts) != expected:
                    raise AssertionError(("matcher_semantics", sample_name, hit_case, mode))
            for round_index in range(8):
                order = orders[round_index] if round_index < 6 else orders[7 - round_index]
                for mode in order:
                    operation = modes[mode]
                    started = time.perf_counter_ns()
                    actual = operation(targets, texts)
                    elapsed_ms = (time.perf_counter_ns() - started) / 1_000_000
                    if actual != expected:
                        raise AssertionError(("matcher_semantics", sample_name, hit_case, mode))
                    print(json.dumps({
                        "sample": sample_name,
                        "sha256": fingerprint,
                        "source_bytes": sum(map(len, payloads)),
                        "records": sum(payload.count(b"\n") for payload in payloads),
                        "targets": len(targets),
                        "distinct_prefixes": len({target.value[:4] for target in targets if len(target.value) >= 4}),
                        "view_bytes": sum(len(text.encode("utf-8")) for text in texts),
                        "hit_case": hit_case,
                        "verified_hits": len(expected),
                        "mode": mode,
                        "elapsed_ms": round(elapsed_ms, 3),
                        "native_path": str(Path(rust.__file__).resolve()) if mode == "R_rust" else None,
                        "native_calls": int(mode == "R_rust"),
                    }, sort_keys=True), flush=True)


def _run_parent(rounds, batch, fixtures=None, modes=("P0", "P1", "R")):
    if rounds != 6:
        raise SystemExit("the review gate requires exactly six paired rounds")
    env = dict(os.environ, PYTHONUTF8="1", PYTHONDONTWRITEBYTECODE="1")
    orders = list(itertools.permutations(modes))
    if batch == 2:
        orders.reverse()
    with tempfile.TemporaryDirectory(prefix="traceveil-matcher-pipeline-") as temp:
        folder = Path(temp)
        selected_fixtures = _make_fixtures() if fixtures is None else fixtures
        for sample_name, payloads in selected_fixtures:
            gateway_payload, app_payload = payloads
            gateway, app, truth = _sqlite_truth(gateway_payload, app_payload)
            (folder / "gateway.jsonl").write_bytes(gateway_payload)
            (folder / "app.jsonl").write_bytes(app_payload)
            fingerprint = hashlib.sha256(gateway_payload + app_payload).hexdigest()
            samples = []
            for round_index in range(rounds):
                order = orders[round_index % len(orders)]
                elapsed = {}
                memories = {}
                for mode in order:
                    (folder / "candidate.jsonl").unlink(missing_ok=True)
                    command = [sys.executable, str(Path(__file__).resolve()), "--child", mode, str(folder)]
                    started = time.perf_counter_ns()
                    child = subprocess.run(command, cwd=ROOT, env=env, capture_output=True, timeout=180)
                    total_ms = (time.perf_counter_ns() - started) / 1_000_000
                    if child.returncode != 0:
                        raise RuntimeError((sample_name, round_index, mode, child.returncode,
                                            child.stdout[-800:], child.stderr[-800:]))
                    report = json.loads(child.stdout)
                    metrics = json.loads(child.stderr)
                    if mode == "R" and (metrics["rust_calls"] != 1 or metrics["patterns"] == 0):
                        raise AssertionError(("rust_not_called", metrics))
                    candidate_bytes = (folder / "candidate.jsonl").read_bytes()
                    independent = _validate_candidate(candidate_bytes, (
                        (1, gateway), (2, app),
                        read_sources((
                            paste_input(gateway_payload.decode("utf-8"), declared_kind=InputKind.REQUEST_JSONL),
                            paste_input(app_payload.decode("utf-8"), declared_kind=InputKind.REQUEST_JSONL),
                        )),
                    ), truth)
                    if report.get("status") != "pass" or report.get("candidate_answer_count") != sum(truth.values()):
                        raise AssertionError(("cli_report_mismatch", report))
                    if independent["answer_count"] != sum(truth.values()):
                        raise AssertionError(("independent_answer_mismatch", independent))
                    elapsed[mode] = total_ms
                    memories[mode] = metrics["peak_memory_mib"]
                    print(json.dumps({
                        "batch": batch,
                        "sample": sample_name,
                        "round": round_index,
                        "mode": mode,
                        "source_sha256": fingerprint,
                        "source_bytes": len(gateway_payload) + len(app_payload),
                        "records": len(gateway) + len(app),
                        "sqlite_answers": sum(truth.values()),
                        "candidate_bytes": len(candidate_bytes),
                        "candidate_sha256": hashlib.sha256(candidate_bytes).hexdigest(),
                        "elapsed_ms": round(total_ms, 3),
                        "peak_memory_mib": metrics["peak_memory_mib"],
                        "rust_calls": metrics["rust_calls"],
                        "rust_patterns": metrics["patterns"],
                        "native_path": metrics["module_path"],
                        "cli_exit_code": child.returncode,
                        "independent_audit": independent,
                    }, sort_keys=True), flush=True)
                    # Timer includes process startup, disk IO, CLI generation, audit and write.
                samples.append({"elapsed": elapsed, "memory": memories})
            paired_p1_r = [sample["elapsed"]["P1"] - sample["elapsed"]["R"] for sample in samples]
            paired_differences = [{
                "round": index,
                "p1_minus_r_ms": round(sample["elapsed"]["P1"] - sample["elapsed"]["R"], 3),
                "p1_minus_r_pct": round(
                    (sample["elapsed"]["P1"] - sample["elapsed"]["R"])
                    / sample["elapsed"]["P1"] * 100,
                    3,
                ),
            } for index, sample in enumerate(samples)]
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
                for mode in modes
            }
            result = {
                "batch_summary": batch,
                "sample": sample_name,
                "rounds": rounds,
                "modes": summary,
                "p1_minus_r_median_ms": round(statistics.median(paired_p1_r), 3),
                "p1_minus_r_median_pct": round(statistics.median(
                    gain / sample["elapsed"]["P1"] for gain, sample in zip(paired_p1_r, samples)
                ) * 100, 3),
                "p1_minus_r_wins": sum(value > 0 for value in paired_p1_r),
                "paired_differences": paired_differences,
            }
            if "P0" in modes:
                paired_p0_p1 = [sample["elapsed"]["P0"] - sample["elapsed"]["P1"] for sample in samples]
                result.update({
                    "p0_minus_p1_median_ms": round(statistics.median(paired_p0_p1), 3),
                    "p0_minus_p1_median_pct": round(statistics.median(
                        gain / sample["elapsed"]["P0"] for gain, sample in zip(paired_p0_p1, samples)
                    ) * 100, 3),
                    "p0_minus_p1_wins": sum(value > 0 for value in paired_p0_p1),
                })
            print(json.dumps(result, sort_keys=True), flush=True)


if __name__ == "__main__":
    if not __debug__:
        raise SystemExit("Run without -O")
    if sys.argv[1:] == ["--matcher-stage"]:
        _run_matcher_stage()
        raise SystemExit(0)
    if len(sys.argv) == 4 and sys.argv[1] == "--child":
        raise SystemExit(_child(sys.argv[2], Path(sys.argv[3])))
    arguments = sys.argv[1:]
    if len(arguments) != 1 or arguments[0] not in {"--batch-1", "--batch-2"}:
        if arguments in (["--uuid-limit-1"], ["--uuid-limit-2"]):
            _run_parent(
                6,
                int(arguments[0][-1]),
                fixtures=(_near_limit_uuid_fixture(),),
                modes=("P1", "R"),
            )
            raise SystemExit(0)
        if arguments in (["--short-id-1"], ["--short-id-2"]):
            _run_parent(
                6,
                int(arguments[0][-1]),
                fixtures=(_short_id_fixture(),),
                modes=("P1", "R"),
            )
            raise SystemExit(0)
        raise SystemExit(
            "Use --batch-1/--batch-2, --uuid-limit-1/--uuid-limit-2, "
            "or --short-id-1/--short-id-2"
        )
    _run_parent(6, int(arguments[0][-1]))
