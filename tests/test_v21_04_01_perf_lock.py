"""Regression probes for the locked V2.1 performance and equivalence protocol."""

from __future__ import annotations

import copy
import json
import math
import platform
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from traceveil.v2.contracts import EnvelopeFormat, InputKind, LocalDiagnosticQuery, QueryKind
from traceveil.v2.ingest import paste_input, read_sources
from traceveil.v2.perf_bench import (
    ALLOWED_MEASUREMENT_MODES,
    BUDGET_PEAK_MEMORY_MIB,
    BUDGET_P95_TOTAL_MS,
    LOCKED_SAMPLE_APP_SHA256,
    LOCKED_SAMPLE_BYTES,
    LOCKED_SAMPLE_COMBINED_SHA256,
    LOCKED_SAMPLE_GATEWAY_SHA256,
    PerfSampleRun,
    TARGET_SAMPLE_BYTES,
    build_1mib_representative_sample,
    compare_outputs_modulo_aliases,
    describe_locked_1mib_sample,
    evaluate_perf_protocol,
    measure_full_cli_command,
    nearest_rank_percentile,
    run_perf_benchmark,
)
from traceveil.v2.service import prepare_candidate


PROJECT = Path(__file__).resolve().parents[1]
OS_MEMORY_METRIC = (
    "windows_peak_working_set_mib"
    if platform.system().casefold() == "windows"
    else "posix_ru_maxrss_mib"
)


def _complete_run(index: int, total: float | None = None, peak: float | None = 80.0) -> PerfSampleRun:
    value = float(index if total is None else total)
    return PerfSampleRun(
        run_index=index,
        ok=True,
        cold_start_ms=2.0,
        parse_ms=10.0,
        project_render_ms=20.0,
        verify_ms=max(0.0, value - 30.0),
        total_ms=value,
        peak_memory_mib=peak,
        memory_metric=OS_MEMORY_METRIC,
    )


def _http_sources():
    gateway = (
        '{"request_id":"r-alpha","status":504,"authorization":"PERF_SECRET_ALPHA"}\n'
        '{"request_id":"r-beta","status":200,"authorization":"PERF_SECRET_BETA"}\n'
    )
    app = (
        '{"req":"r-alpha","event":"TimeoutError","line":42,"file":"/home/perf_user/client.py"}\n'
        '{"req":"r-beta","event":"RequestOK","line":88,"file":"/home/perf_user/client.py"}\n'
    )
    return read_sources(
        [
            paste_input(gateway, declared_kind=InputKind.REQUEST_JSONL),
            paste_input(app, declared_kind=InputKind.REQUEST_JSONL),
        ]
    )


def _traceback_sources():
    traceback = (
        "Traceback (most recent call last):\n"
        '  File "/home/perf_user/app.py", line 7, in load\n'
        "    import requests\n"
        "ModuleNotFoundError: No module named 'requests'\n"
    )
    return read_sources([paste_input(traceback, declared_kind=InputKind.PYTHON_TRACEBACK)])


def _seeded_rng(seed: int):
    call = 0

    def rng(size: int) -> bytes:
        nonlocal call
        call += 1
        return bytes([(seed + call) % 256]) * size

    return rng


def _prepare_pair(sources, envelope: EnvelopeFormat, *, query=None):
    kwargs = {
        "envelope_format": envelope,
        "allowed_basenames": {"client.py"},
        "rng": _seeded_rng(19),
    }
    if query is not None:
        kwargs["query"] = query
    baseline = prepare_candidate(sources, **kwargs)
    kwargs["rng"] = _seeded_rng(91)
    candidate = prepare_candidate(sources, **kwargs)
    return baseline, candidate


def _mutate_jsonl(payload: bytes, change) -> bytes:
    rows = [json.loads(line) for line in payload.decode("utf-8").splitlines() if line.strip()]
    change(rows)
    return "".join(json.dumps(row, ensure_ascii=False, separators=(",", ":")) + "\n" for row in rows).encode("utf-8")


class V210401PerfLockTests(unittest.TestCase):
    def test_locked_sample_has_exact_fingerprint_events_and_no_synthetic_markers(self):
        descriptor = describe_locked_1mib_sample()
        self.assertEqual(descriptor["total_bytes"], 1_048_731)
        self.assertEqual(descriptor["gateway_bytes"] + descriptor["app_bytes"], descriptor["total_bytes"])
        self.assertEqual(descriptor["gateway_sha256"], LOCKED_SAMPLE_GATEWAY_SHA256)
        self.assertEqual(descriptor["app_sha256"], LOCKED_SAMPLE_APP_SHA256)
        self.assertEqual(descriptor["combined_sha256"], LOCKED_SAMPLE_COMBINED_SHA256)
        self.assertEqual((descriptor["gateway_records"], descriptor["app_records"]), (5059, 5059))
        self.assertEqual(descriptor["first_event"], {"record": 1, "status": 504, "event": "TimeoutError", "line": 42})
        self.assertEqual(descriptor["last_event"], {"record": 5059, "status": 200, "event": "RequestOK", "line": 88})
        self.assertEqual(
            descriptor["expected_504_answer"],
            {
                "match_count": 506,
                "first_match": {"gateway_pos": [1, 1], "app_pos": [2, 1], "event": "TimeoutError", "line": 42},
                "last_match": {"gateway_pos": [1, 5051], "app_pos": [2, 5051], "event": "TimeoutError", "line": 42},
            },
        )
        serialized = json.dumps(descriptor, ensure_ascii=False)
        for marker in ("SYNTH_PERF_TOKEN_", "perf_user", "synth-perf-req-"):
            self.assertNotIn(marker, serialized)

    def test_sample_hashes_match_rebuilt_payloads_and_locked_size_constant(self):
        gateway, app = build_1mib_representative_sample(target_bytes=TARGET_SAMPLE_BYTES)
        self.assertEqual(len(gateway) + len(app), LOCKED_SAMPLE_BYTES)
        self.assertEqual(len(gateway), 516_018)
        self.assertEqual(len(app), 532_713)
        self.assertEqual(describe_locked_1mib_sample()["gateway_sha256"], LOCKED_SAMPLE_GATEWAY_SHA256)
        self.assertEqual(describe_locked_1mib_sample()["app_sha256"], LOCKED_SAMPLE_APP_SHA256)

    def test_nearest_rank_and_protocol_recompute_unsorted_n30_independently(self):
        values = [float(value) for value in reversed(range(100, 130))]
        self.assertEqual(nearest_rank_percentile(values, 95.0), 128.0)
        self.assertEqual(nearest_rank_percentile([50.0, 10.0, 40.0, 20.0, 30.0], 95.0), 50.0)
        runs = [_complete_run(index, total=value) for index, value in enumerate(values, 1)]
        result = evaluate_perf_protocol(
            runs,
            sample_bytes=LOCKED_SAMPLE_BYTES,
            sample_sha256=LOCKED_SAMPLE_COMBINED_SHA256,
        )
        self.assertEqual(result["valid_runs"], 30)
        self.assertEqual(result["attempted_runs"], 30)
        self.assertEqual(result["p95_total_ms"], 128.0)
        self.assertEqual(result["max_peak_memory_mib"], 80.0)
        self.assertEqual(result["raw_runs"], [run.to_public_dict() for run in runs])

    def test_protocol_allows_only_slowest_thirtieth_to_exceed_time_budget(self):
        runs = [_complete_run(index, total=1000.0 + index) for index in range(1, 30)]
        runs.append(_complete_run(30, total=5000.0, peak=BUDGET_PEAK_MEMORY_MIB))
        result = evaluate_perf_protocol(
            runs,
            sample_bytes=LOCKED_SAMPLE_BYTES,
            sample_sha256=LOCKED_SAMPLE_COMBINED_SHA256,
        )
        self.assertEqual(result["p95_total_ms"], 1029.0)
        self.assertTrue(result["meets_formal_target"], result["blocking_reasons"])
        self.assertEqual(result["blocking_reasons"], [])

    def test_protocol_blocks_when_nearest_rank_p95_exceeds_time_budget(self):
        runs = [_complete_run(index, total=1500.0) for index in range(1, 29)]
        runs.extend((_complete_run(29, total=BUDGET_P95_TOTAL_MS + 1), _complete_run(30, total=9000.0)))
        result = evaluate_perf_protocol(
            runs,
            sample_bytes=LOCKED_SAMPLE_BYTES,
            sample_sha256=LOCKED_SAMPLE_COMBINED_SHA256,
        )
        self.assertEqual(result["p95_total_ms"], BUDGET_P95_TOTAL_MS + 1)
        self.assertFalse(result["meets_formal_target"])
        self.assertIn("p95_time_budget_exceeded", result["blocking_reasons"])

    def test_protocol_blocks_peak_memory_over_budget_and_keeps_all_runs(self):
        runs = [_complete_run(index, total=100.0, peak=100.0) for index in range(1, 30)]
        runs.append(_complete_run(30, total=100.0, peak=BUDGET_PEAK_MEMORY_MIB + 0.01))
        result = evaluate_perf_protocol(
            runs,
            sample_bytes=LOCKED_SAMPLE_BYTES,
            sample_sha256=LOCKED_SAMPLE_COMBINED_SHA256,
        )
        self.assertFalse(result["meets_formal_target"])
        self.assertIn("peak_memory_budget_exceeded", result["blocking_reasons"])
        self.assertEqual(len(result["raw_runs"]), 30)

    def test_protocol_marks_each_missing_or_invalid_numeric_metric_incomplete(self):
        fields = ("cold_start_ms", "parse_ms", "project_render_ms", "verify_ms", "total_ms", "peak_memory_mib")
        for field in fields:
            for invalid in (None, True, math.nan, math.inf, -1.0):
                with self.subTest(field=field, invalid=repr(invalid)):
                    run = _complete_run(1)
                    run = PerfSampleRun(**{**run.to_public_dict(), field: invalid})
                    result = evaluate_perf_protocol(
                        [run],
                        sample_bytes=LOCKED_SAMPLE_BYTES,
                        sample_sha256=LOCKED_SAMPLE_COMBINED_SHA256,
                        required_valid_runs=1,
                    )
                    self.assertFalse(result["meets_formal_target"])
                    self.assertIn("missing_required_metrics", result["blocking_reasons"])
                    self.assertEqual(len(result["incomplete_runs"]), 1)
                    self.assertEqual(result["valid_runs"], 0)

    def test_failed_timeout_is_retained_and_blocks_even_when_other_runs_are_complete(self):
        runs = [_complete_run(index, total=100.0) for index in range(1, 30)]
        runs.append(PerfSampleRun(30, False, None, None, None, None, None, None, "unavailable", "timeout"))
        result = evaluate_perf_protocol(
            runs,
            sample_bytes=LOCKED_SAMPLE_BYTES,
            sample_sha256=LOCKED_SAMPLE_COMBINED_SHA256,
        )
        self.assertEqual(result["attempted_runs"], 30)
        self.assertEqual(result["valid_runs"], 29)
        self.assertEqual(result["failed_runs"], 1)
        self.assertEqual(result["failure_codes"], {"timeout": 1})
        self.assertIn("insufficient_valid_runs", result["blocking_reasons"])
        self.assertIn("failed_runs_present", result["blocking_reasons"])
        self.assertIn("missing_required_metrics", result["blocking_reasons"])
        self.assertIn("missing_os_memory_metric", result["blocking_reasons"])
        self.assertEqual(len(result["incomplete_runs"]), 1)
        self.assertEqual(
            result["incomplete_runs"][0]["missing_metrics"],
            ["cold_start_ms", "memory_metric", "parse_ms", "peak_memory_mib", "project_render_ms", "total_ms", "verify_ms"],
        )
        self.assertEqual(len(result["raw_runs"]), 30)

    def test_protocol_rejects_non_os_memory_metrics(self):
        run = PerfSampleRun(1, True, 1.0, 2.0, 3.0, 4.0, 10.0, 25.0, "tracemalloc_peak_mib")
        result = evaluate_perf_protocol(
            [run],
            sample_bytes=LOCKED_SAMPLE_BYTES,
            sample_sha256=LOCKED_SAMPLE_COMBINED_SHA256,
            required_valid_runs=1,
        )
        self.assertFalse(result["meets_formal_target"])
        self.assertIn("missing_os_memory_metric", result["blocking_reasons"])
        self.assertIn("missing_required_metrics", result["blocking_reasons"])

    def test_protocol_rejects_small_sample_wrong_digest_and_incomplete_run_count(self):
        runs = [_complete_run(index, total=100.0) for index in range(1, 30)]
        small = evaluate_perf_protocol(
            runs,
            sample_bytes=32 * 1024,
            sample_sha256=LOCKED_SAMPLE_COMBINED_SHA256,
        )
        self.assertIn("sample_below_locked_1mib", small["blocking_reasons"])
        self.assertIn("insufficient_valid_runs", small["blocking_reasons"])
        self.assertFalse(small["meets_formal_target"])

        wrong_digest = evaluate_perf_protocol(
            [_complete_run(index, total=100.0) for index in range(1, 31)],
            sample_bytes=LOCKED_SAMPLE_BYTES,
            sample_sha256="0" * 64,
        )
        self.assertIn("sample_sha256_mismatch", wrong_digest["blocking_reasons"])
        self.assertFalse(wrong_digest["meets_formal_target"])

    def test_measurement_modes_are_distinct_and_invalid_mode_has_fixed_error(self):
        self.assertEqual(
            ALLOWED_MEASUREMENT_MODES,
            frozenset({"staged_isolated_subprocess", "full_cli_command", "microbenchmark"}),
        )
        runs = [_complete_run(index, total=100.0) for index in range(1, 31)]
        for mode in ("full_cli_command", "microbenchmark"):
            with self.subTest(mode=mode):
                result = evaluate_perf_protocol(
                    runs,
                    sample_bytes=LOCKED_SAMPLE_BYTES,
                    sample_sha256=LOCKED_SAMPLE_COMBINED_SHA256,
                    measurement_mode=mode,
                )
                self.assertFalse(result["meets_formal_target"])
                self.assertIn("non_qualifying_measurement_mode", result["blocking_reasons"])
        with self.assertRaisesRegex(ValueError, "^invalid_measurement_mode$"):
            evaluate_perf_protocol(runs, sample_bytes=LOCKED_SAMPLE_BYTES, measurement_mode="guess")

    def test_full_cli_measurement_runs_child_and_never_fabricates_stage_or_memory_values(self):
        gateway, app = build_1mib_representative_sample(target_bytes=16 * 1024)
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            gateway_path = root / "gateway.jsonl"
            app_path = root / "app.jsonl"
            gateway_path.write_bytes(gateway)
            app_path.write_bytes(app)
            measured = measure_full_cli_command(gateway_path, app_path, project_src=PROJECT / "src", timeout=180)
        self.assertTrue(measured.ok, measured.error_code)
        self.assertEqual(measured.error_code, None)
        self.assertGreater(measured.total_ms or 0, 0)
        self.assertIsNone(measured.cold_start_ms)
        self.assertIsNone(measured.parse_ms)
        self.assertIsNone(measured.project_render_ms)
        self.assertIsNone(measured.verify_ms)
        self.assertIsNone(measured.peak_memory_mib)
        self.assertEqual(measured.memory_metric, "missing_cli_child_memory_metric")
        judged = evaluate_perf_protocol(
            [measured],
            sample_bytes=16 * 1024,
            sample_sha256=None,
            measurement_mode="full_cli_command",
        )
        self.assertFalse(judged["meets_formal_target"])
        self.assertIn("non_qualifying_measurement_mode", judged["blocking_reasons"])

    def test_randomized_aliases_compare_equal_for_http_jsonl_and_markdown(self):
        sources = _http_sources()
        query = LocalDiagnosticQuery(QueryKind.HTTP_STATUS, status_filter=504)
        for envelope in (EnvelopeFormat.JSONL, EnvelopeFormat.MARKDOWN):
            with self.subTest(envelope=envelope):
                baseline, candidate = _prepare_pair(sources, envelope, query=query)
                self.assertEqual(baseline.exit_code, 0)
                self.assertEqual(candidate.exit_code, 0)
                result = compare_outputs_modulo_aliases(
                    baseline.report,
                    baseline.snapshot.payload_bytes,
                    candidate.report,
                    candidate.snapshot.payload_bytes,
                )
                self.assertTrue(result["equivalent"], result)
                self.assertNotIn("tv_request_id_", json.dumps(result))

    def test_randomized_aliases_compare_equal_for_missing_module_tracebacks(self):
        query = LocalDiagnosticQuery(QueryKind.MISSING_MODULE, allowed_modules=frozenset({"requests"}))
        sources = _traceback_sources()
        for envelope in (EnvelopeFormat.JSONL, EnvelopeFormat.MARKDOWN):
            with self.subTest(envelope=envelope):
                baseline, candidate = _prepare_pair(sources, envelope, query=query)
                self.assertEqual(baseline.exit_code, 0, baseline.report.to_public_dict())
                self.assertEqual(candidate.exit_code, 0, candidate.report.to_public_dict())
                result = compare_outputs_modulo_aliases(
                    baseline.report,
                    baseline.snapshot.payload_bytes,
                    candidate.report,
                    candidate.snapshot.payload_bytes,
                )
                self.assertTrue(result["equivalent"], result)

    def test_alias_namespaces_are_independent_and_file_alias_pair_is_linked(self):
        gateway = (
            '{"request_id":"r-one","status":504,"host":"gw.internal","user":"alice",'
            '"email":"alice@example.test","ip":"192.0.2.1","authorization":"SECRET_A"}\n'
        )
        app = (
            '{"req":"r-one","event":"TimeoutError","line":42,"host":"app.internal",'
            '"user":"bob","email":"bob@example.test","ip":"192.0.2.2"}\n'
        )
        sources = read_sources(
            [
                paste_input(gateway, declared_kind=InputKind.REQUEST_JSONL),
                paste_input(app, declared_kind=InputKind.REQUEST_JSONL),
            ]
        )
        baseline, candidate = _prepare_pair(sources, EnvelopeFormat.JSONL)
        result = compare_outputs_modulo_aliases(
            baseline.report,
            baseline.snapshot.payload_bytes,
            candidate.report,
            candidate.snapshot.payload_bytes,
        )
        self.assertTrue(result["equivalent"], result)

        query = LocalDiagnosticQuery(QueryKind.MISSING_MODULE, allowed_modules=frozenset({"requests"}))
        tb_baseline, tb_candidate = _prepare_pair(_traceback_sources(), EnvelopeFormat.JSONL, query=query)
        frame_file_changed = _mutate_jsonl(
            tb_candidate.snapshot.payload_bytes,
            lambda rows: rows[1]["fields"].update({"file": "another_alias"}),
        )
        file_result = compare_outputs_modulo_aliases(
            tb_baseline.report,
            tb_baseline.snapshot.payload_bytes,
            tb_baseline.report,
            frame_file_changed,
        )
        self.assertFalse(file_result["equivalent"])
        self.assertNotIn("another_alias", json.dumps(file_result))

    def test_header_question_and_envelope_format_remain_strict(self):
        sources = _http_sources()
        baseline, candidate = _prepare_pair(sources, EnvelopeFormat.JSONL)
        question_changed = _mutate_jsonl(
            candidate.snapshot.payload_bytes,
            lambda rows: rows[0].update({"question": "different"}),
        )
        question_result = compare_outputs_modulo_aliases(
            baseline.report,
            baseline.snapshot.payload_bytes,
            baseline.report,
            question_changed,
        )
        self.assertFalse(question_result["equivalent"])

        markdown = prepare_candidate(
            sources,
            envelope_format=EnvelopeFormat.MARKDOWN,
            allowed_basenames={"client.py"},
            rng=_seeded_rng(111),
        )
        format_result = compare_outputs_modulo_aliases(
            baseline.report,
            baseline.snapshot.payload_bytes,
            markdown.report,
            markdown.snapshot.payload_bytes,
        )
        self.assertFalse(format_result["equivalent"])

    def test_alias_merge_split_and_partial_exchange_are_rejected_without_alias_disclosure(self):
        sources = _http_sources()
        baseline, randomized = _prepare_pair(sources, EnvelopeFormat.JSONL)
        base_bytes = baseline.snapshot.payload_bytes
        candidate_bytes = randomized.snapshot.payload_bytes
        report = baseline.report

        merged = _mutate_jsonl(candidate_bytes, lambda rows: rows[2]["fields"].update({"request": rows[1]["fields"]["request"]}))
        split = _mutate_jsonl(candidate_bytes, lambda rows: rows[3]["fields"].update({"request": "tv_request_id_split_alias"}))
        exchanged = _mutate_jsonl(
            candidate_bytes,
            lambda rows: (
                rows[1]["fields"].update({"request": rows[2]["fields"]["request"]}),
                rows[2]["fields"].update({"request": rows[1]["fields"]["request"]}),
            ),
        )
        for label, payload in (("merge", merged), ("split", split), ("exchange", exchanged)):
            with self.subTest(change=label):
                result = compare_outputs_modulo_aliases(report, base_bytes, report, payload)
                self.assertFalse(result["equivalent"])
                self.assertNotIn("tv_request_id_", json.dumps(result))
                self.assertNotIn("split_alias", json.dumps(result))

    def test_diagnostic_mutations_are_rejected(self):
        http_sources = _http_sources()
        http_baseline, http_randomized = _prepare_pair(http_sources, EnvelopeFormat.JSONL)
        report = http_baseline.report
        payload = http_randomized.snapshot.payload_bytes
        line_changed = _mutate_jsonl(payload, lambda rows: rows[3]["fields"].update({"line": 88}))
        status_changed = _mutate_jsonl(payload, lambda rows: rows[1]["fields"].update({"status": 502}))
        for candidate in (line_changed, status_changed):
            with self.subTest(candidate="diagnostic"):
                result = compare_outputs_modulo_aliases(report, payload, report, candidate)
                self.assertFalse(result["equivalent"])

        query = LocalDiagnosticQuery(QueryKind.MISSING_MODULE, allowed_modules=frozenset({"requests"}))
        tb_baseline, tb_randomized = _prepare_pair(_traceback_sources(), EnvelopeFormat.JSONL, query=query)
        tb_payload = tb_randomized.snapshot.payload_bytes
        module_changed = _mutate_jsonl(
            tb_payload,
            lambda rows: rows[-1]["fields"].update({"missing_module": "numpy"}),
        )
        module_result = compare_outputs_modulo_aliases(
            tb_baseline.report,
            tb_baseline.snapshot.payload_bytes,
            tb_baseline.report,
            module_changed,
        )
        self.assertFalse(module_result["equivalent"])

    def test_preserved_basename_and_candidate_field_sets_are_strict(self):
        sources = _http_sources()
        baseline, randomized = _prepare_pair(sources, EnvelopeFormat.JSONL)
        report = baseline.report
        payload = randomized.snapshot.payload_bytes
        basename_changed = _mutate_jsonl(
            payload,
            lambda rows: rows[3]["fields"].update({"file": rows[3]["fields"]["file_id"]}),
        )
        deleted_field = _mutate_jsonl(payload, lambda rows: rows[1]["fields"].pop("status"))
        added_field = _mutate_jsonl(payload, lambda rows: rows[1]["fields"].update({"message": "new"}))
        for candidate in (basename_changed, deleted_field, added_field):
            with self.subTest(candidate_size=len(candidate)):
                result = compare_outputs_modulo_aliases(report, payload, report, candidate)
                self.assertFalse(result["equivalent"])

    def test_report_exit_metrics_and_issue_differences_are_strict(self):
        sources = _http_sources()
        baseline, randomized = _prepare_pair(sources, EnvelopeFormat.JSONL)
        payload = baseline.snapshot.payload_bytes
        report = baseline.report.to_public_dict()
        variants = []
        changed_exit = copy.deepcopy(report)
        changed_exit["exit_code"] = 1
        variants.append(changed_exit)
        changed_metrics = copy.deepcopy(report)
        changed_metrics["metrics"]["parsed_records"] += 1
        variants.append(changed_metrics)
        changed_issues = copy.deepcopy(report)
        changed_issues["issues"].append({"code": "synthetic_issue", "section": "coverage"})
        variants.append(changed_issues)
        for variant in variants:
            result = compare_outputs_modulo_aliases(report, payload, variant, randomized.snapshot.payload_bytes)
            self.assertFalse(result["equivalent"])
            self.assertNotIn("r-alpha", json.dumps(result))

    def test_candidate_byte_presence_and_no_export_cases(self):
        report = {
            "format": "traceveil-v2-report-v1",
            "version": 1,
            "mode": "prepare",
            "profile": "request",
            "exit_code": 0,
            "synthetic_demo": False,
            "sections": {},
            "metrics": {},
            "issue_count": 0,
            "limited": False,
            "issues": [],
        }
        mismatch = compare_outputs_modulo_aliases(report, b"candidate", report, None)
        self.assertFalse(mismatch["equivalent"])
        self.assertEqual(mismatch["reason_code"], "candidate_bytes_presence_mismatch")
        both_none = compare_outputs_modulo_aliases(report, None, report, None)
        self.assertTrue(both_none["equivalent"])

    def test_synthetic_report_raw_runs_recompute_to_the_published_summary(self):
        runs = [_complete_run(index, total=6950.0 + index, peak=72.355) for index in range(1, 31)]
        result = evaluate_perf_protocol(
            runs,
            sample_bytes=LOCKED_SAMPLE_BYTES,
            sample_sha256=None,
            expected_sample_sha256=None,
        )
        self.assertEqual(result["valid_runs"], 30)
        self.assertEqual(result["failed_runs"], 0)
        self.assertEqual(result["p95_total_ms"], 6979.0)
        self.assertEqual(result["max_peak_memory_mib"], 72.355)
        self.assertFalse(result["meets_formal_target"])
        self.assertIn("p95_time_budget_exceeded", result["blocking_reasons"])
        self.assertEqual(len(result["raw_runs"]), 30)

    def test_single_complete_sample_sized_run_never_satisfies_the_thirty_run_protocol(self):
        descriptor = describe_locked_1mib_sample()
        run = _complete_run(1, total=5_000.0, peak=75.0)
        result = evaluate_perf_protocol(
            [run],
            sample_bytes=descriptor["total_bytes"],
            sample_sha256=descriptor["combined_sha256"],
        )
        self.assertFalse(result["meets_formal_target"])
        self.assertEqual(result["attempted_runs"], 1)
        self.assertEqual(result["valid_runs"], 1)
        self.assertEqual(result["blocking_reasons"], ["insufficient_valid_runs", "p95_time_budget_exceeded"])

    def test_file_alias_mismatch_is_rejected_in_both_comparison_directions(self):
        baseline, _ = _prepare_pair(_http_sources(), EnvelopeFormat.JSONL)
        baseline_bytes = baseline.snapshot.payload_bytes
        candidate_bytes = _mutate_jsonl(
            baseline_bytes,
            lambda rows: rows[3]["fields"].update({"file_id": rows[3]["fields"]["file"]}),
        )

        for left_bytes, right_bytes in (
            (baseline_bytes, candidate_bytes),
            (candidate_bytes, baseline_bytes),
        ):
            with self.subTest(reverse=left_bytes is candidate_bytes):
                result = compare_outputs_modulo_aliases(
                    baseline.report,
                    left_bytes,
                    baseline.report,
                    right_bytes,
                )
                self.assertEqual(
                    result,
                    {"equivalent": False, "reason_code": "file_alias_mismatch"},
                )

    def test_run_perf_benchmark_forwards_custom_subprocess_timeout(self):
        with (
            patch(
                "traceveil.v2.perf_bench.build_1mib_representative_sample",
                return_value=(b"gateway\n", b"app\n"),
            ),
            patch(
                "traceveil.v2.perf_bench._run_one_isolated_subprocess",
                return_value=_complete_run(1, total=100.0),
            ) as isolated_run,
        ):
            run_perf_benchmark(
                valid_target=1,
                sample_bytes=14,
                project_src=PROJECT / "src",
                timeout=17,
            )

        isolated_run.assert_called_once()
        self.assertEqual(isolated_run.call_args.kwargs["timeout"], 17)
        self.assertEqual(isolated_run.call_args.kwargs["project_src"], PROJECT / "src")


if __name__ == "__main__":
    unittest.main()
