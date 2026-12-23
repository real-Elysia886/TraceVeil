"""Measure synthetic prepare workloads and independently verify performance reports."""

from __future__ import annotations

from collections import Counter
from collections.abc import Callable
import ctypes
from dataclasses import dataclass, fields
import hashlib
import json
import math
import os
from pathlib import Path
import platform
import re
import subprocess
import sys
import tempfile
import time
import stat
from typing import Any, Mapping, Sequence

from .adapter_jsonl import adapt_jsonl_source
from .candidate_parser import ParsedCandidateRecord, parse_external_candidate
from .contracts import AuditReport, EnvelopeFormat, InputKind, SectionStatus
from .ingest import file_input, paste_input, read_sources
from .project import project_validated_sources
from .render import render_projection
from .service import audit_candidate, prepare_candidate
from .provenance_sig import verify_document_signature

TARGET_SAMPLE_BYTES = 1024 * 1024  # 1 MiB
BUDGET_P95_TOTAL_MS = 2000.0
BUDGET_PEAK_MEMORY_MIB = 200.0
REQUIRED_VALID_RUNS = 30
TIMING_ROUNDING_TOLERANCE_MS = 0.002

LOCKED_SAMPLE_BYTES = 1_048_731
LOCKED_SAMPLE_GATEWAY_BYTES = 516_018
LOCKED_SAMPLE_APP_BYTES = 532_713
LOCKED_SAMPLE_GATEWAY_RECORDS = 5_059
LOCKED_SAMPLE_APP_RECORDS = 5_059
LOCKED_SAMPLE_GATEWAY_SHA256 = "e84c59153f28a29536adeb7fb88162c0b762b66aba5296654dfcf2b0c3f87e5b"
LOCKED_SAMPLE_APP_SHA256 = "48bdef7ca96aa580cfc00ef5b8cb12243fdc6972e1a4b6508c691f1a8b15b1f1"
LOCKED_SAMPLE_COMBINED_SHA256 = "b157de7cf5d97966189d4bcbf13d6405933c841c348d92334a43b37b731b21b9"
LOCKED_SAMPLE_504_MATCH_COUNT = 506

ALLOWED_MEASUREMENT_MODES = frozenset(
    {"staged_isolated_subprocess", "full_cli_command", "microbenchmark"}
)

TIMING_BOUNDARIES: dict[str, str] = {
    "warmup": "A small deterministic prepare is completed before staged measurement starts.",
    "process_isolation": "Each staged_isolated_subprocess run uses a fresh Python child process.",
    "cold_start_ms": "Warmup/import preparation inside the child before input parsing.",
    "parse_ms": "Source file ingestion and JSONL adaptation only.",
    "project_render_ms": "Projection and candidate rendering only.",
    "verify_ms": "Independent audit of the rendered candidate only.",
    "total_ms": "parse_ms + project_render_ms + verify_ms, excluding cold_start_ms.",
    "peak_memory_mib": "Whole child-process OS peak working set or OS ru_maxrss, never Python heap tracing.",
    "full_cli_command": "One complete traceveil prepare subprocess wall-clock duration including process startup.",
    "microbenchmark": "In-process repeated hot-path timing and not a formal staged protocol measurement.",
}

HISTORICAL_BASELINE_NOTE = (
    "Historical report artifacts/reviews/v2-20261217/performance.json recorded 30 valid runs, "
    "P95 total 6959.359 ms and maximum OS peak memory 72.355 MiB."
)


@dataclass(frozen=True, slots=True)
class PerfSampleRun:
    """Single measured process run (strictly synthetic timings & OS memory only)."""

    run_index: int
    ok: bool
    cold_start_ms: float | None
    parse_ms: float | None
    project_render_ms: float | None
    verify_ms: float | None
    total_ms: float | None
    peak_memory_mib: float | None
    memory_metric: str
    error_code: str | None = None

    def to_public_dict(self) -> dict[str, Any]:
        return {
            "run_index": self.run_index,
            "ok": self.ok,
            "cold_start_ms": self.cold_start_ms,
            "parse_ms": self.parse_ms,
            "project_render_ms": self.project_render_ms,
            "verify_ms": self.verify_ms,
            "total_ms": self.total_ms,
            "peak_memory_mib": self.peak_memory_mib,
            "memory_metric": self.memory_metric,
            "error_code": self.error_code,
        }


def nearest_rank_percentile(values: Sequence[float], percentile: float = 95.0) -> float | None:
    """Nearest-rank percentile: ceil(p/100 * N)-th 1-based sorted item (N=30 -> 29th)."""
    if not values:
        return None
    if percentile <= 0 or percentile > 100:
        raise ValueError("invalid_percentile")
    ordered = sorted(values)
    rank = max(1, min(len(ordered), math.ceil((percentile / 100.0) * len(ordered))))
    return ordered[rank - 1]


def get_process_peak_memory_mib() -> tuple[float | None, str]:
    """Return whole-process peak memory in MiB via OS APIs (never tracemalloc)."""
    if sys.platform == "win32":
        try:
            class _PROCESS_MEMORY_COUNTERS(ctypes.Structure):
                _fields_ = [
                    ("cb", ctypes.c_ulong),
                    ("PageFaultCount", ctypes.c_ulong),
                    ("PeakWorkingSetSize", ctypes.c_size_t),
                    ("WorkingSetSize", ctypes.c_size_t),
                    ("QuotaPeakPagedPoolUsage", ctypes.c_size_t),
                    ("QuotaPagedPoolUsage", ctypes.c_size_t),
                    ("QuotaPeakNonPagedPoolUsage", ctypes.c_size_t),
                    ("QuotaNonPagedPoolUsage", ctypes.c_size_t),
                    ("PagefileUsage", ctypes.c_size_t),
                    ("PeakPagefileUsage", ctypes.c_size_t),
                ]

            counters = _PROCESS_MEMORY_COUNTERS()
            counters.cb = ctypes.sizeof(counters)
            kernel32 = ctypes.windll.kernel32
            psapi = ctypes.windll.psapi
            kernel32.GetCurrentProcess.restype = ctypes.c_void_p
            psapi.GetProcessMemoryInfo.argtypes = [ctypes.c_void_p, ctypes.c_void_p, ctypes.c_ulong]
            psapi.GetProcessMemoryInfo.restype = ctypes.c_int
            handle = kernel32.GetCurrentProcess()
            ok = psapi.GetProcessMemoryInfo(handle, ctypes.byref(counters), counters.cb)
            if ok and counters.PeakWorkingSetSize > 0:
                return counters.PeakWorkingSetSize / (1024.0 * 1024.0), "windows_peak_working_set_mib"
        except Exception:
            return None, "missing_windows_memory_api"
        return None, "missing_windows_memory_api"

    try:
        import resource

        usage = resource.getrusage(resource.RUSAGE_SELF)
        raw = usage.ru_maxrss
        if raw > 0:
            # macOS reports bytes; Linux reports KiB.
            divisor = (1024.0 * 1024.0) if sys.platform == "darwin" else 1024.0
            return raw / divisor, "posix_ru_maxrss_mib"
    except Exception:
        pass
    return None, "missing_os_memory_api"


def build_1mib_representative_sample(
    *,
    target_bytes: int = TARGET_SAMPLE_BYTES,
) -> tuple[bytes, bytes]:
    """Build deterministic purely synthetic gateway+app JSONL totaling >= target_bytes."""
    gw_lines: list[str] = []
    app_lines: list[str] = []
    total = 0
    idx = 0
    while total < target_bytes:
        idx += 1
        req_id = f"synth-perf-req-{idx:06d}"
        is_504 = (idx % 10 == 1)
        status = 504 if is_504 else 200
        event = "TimeoutError" if is_504 else "RequestOK"
        line_no = 42 if is_504 else 88
        gw = (
            f'{{"request_id":"{req_id}","status":{status},'
            f'"authorization":"SYNTH_PERF_TOKEN_{idx:06d}_NOTREAL"}}\n'
        )
        app = (
            f'{{"req":"{req_id}","event":"{event}","line":{line_no},'
            f'"file":"/home/perf_user/service/client.py"}}\n'
        )
        gw_lines.append(gw)
        app_lines.append(app)
        total += len(gw.encode("utf-8")) + len(app.encode("utf-8"))
    return "".join(gw_lines).encode("utf-8"), "".join(app_lines).encode("utf-8")


def describe_locked_1mib_sample() -> dict[str, Any]:
    """Return a safe fingerprint and independently check the locked sample."""
    gateway, app = build_1mib_representative_sample(target_bytes=LOCKED_SAMPLE_BYTES)
    combined = gateway + app
    actual = {
        "gateway_bytes": len(gateway),
        "app_bytes": len(app),
        "total_bytes": len(combined),
        "gateway_sha256": hashlib.sha256(gateway).hexdigest(),
        "app_sha256": hashlib.sha256(app).hexdigest(),
        "combined_sha256": hashlib.sha256(combined).hexdigest(),
        "gateway_records": gateway.count(b"\n"),
        "app_records": app.count(b"\n"),
    }
    expected = {
        "gateway_bytes": LOCKED_SAMPLE_GATEWAY_BYTES,
        "app_bytes": LOCKED_SAMPLE_APP_BYTES,
        "total_bytes": LOCKED_SAMPLE_BYTES,
        "gateway_sha256": LOCKED_SAMPLE_GATEWAY_SHA256,
        "app_sha256": LOCKED_SAMPLE_APP_SHA256,
        "combined_sha256": LOCKED_SAMPLE_COMBINED_SHA256,
        "gateway_records": LOCKED_SAMPLE_GATEWAY_RECORDS,
        "app_records": LOCKED_SAMPLE_APP_RECORDS,
    }
    if actual != expected:
        raise ValueError("locked_sample_drift")

    return {
        **actual,
        "first_event": {"record": 1, "status": 504, "event": "TimeoutError", "line": 42},
        "last_event": {"record": 5059, "status": 200, "event": "RequestOK", "line": 88},
        "expected_504_answer": {
            "match_count": LOCKED_SAMPLE_504_MATCH_COUNT,
            "first_match": {
                "gateway_pos": [1, 1],
                "app_pos": [2, 1],
                "event": "TimeoutError",
                "line": 42,
            },
            "last_match": {
                "gateway_pos": [1, 5051],
                "app_pos": [2, 5051],
                "event": "TimeoutError",
                "line": 42,
            },
        },
        "environment": {
            "os": platform.system(),
            "release": platform.release(),
            "arch": platform.machine(),
            "python": platform.python_version(),
        },
        "timing_boundaries": dict(TIMING_BOUNDARIES),
    }


def measure_in_current_process(
    gw_path: Path,
    app_path: Path,
    *,
    warmup: bool = True,
) -> dict[str, Any]:
    """Measure stage breakdown inside an isolated worker process after optional warmup."""
    t_cold0 = time.perf_counter()
    if warmup:
        warm_srcs = read_sources(
            [
                paste_input('{"request_id":"w-1","status":504}\n', declared_kind=InputKind.REQUEST_JSONL),
                paste_input('{"req":"w-1","event":"TimeoutError","line":42}\n', declared_kind=InputKind.REQUEST_JSONL),
            ]
        )
        prepare_candidate(warm_srcs, envelope_format=EnvelopeFormat.JSONL)
    cold_start_ms = (time.perf_counter() - t_cold0) * 1000.0

    # Stage 1: parse
    t0 = time.perf_counter()
    sources = read_sources(
        [
            file_input(gw_path, declared_kind=InputKind.REQUEST_JSONL),
            file_input(app_path, declared_kind=InputKind.REQUEST_JSONL),
        ]
    )
    observed_source_bytes = sum(len(src.raw_bytes) for src in sources)
    digest = hashlib.sha256()
    for src in sources:
        digest.update(src.raw_bytes)
    observed_source_sha256 = digest.hexdigest()
    parsed_requests = {src.source_id: adapt_jsonl_source(src, include_field_spans=False) for src in sources}
    t1 = time.perf_counter()

    # Stage 2: project + render
    proj = project_validated_sources(
        sources,
        allowed_basenames={"client.py"},
        parsed_requests=parsed_requests,
    )
    rendered = render_projection(proj, envelope_format=EnvelopeFormat.JSONL)
    t2 = time.perf_counter()

    # Release generation data before independently reading the original sources.
    del parsed_requests
    audit = audit_candidate(
        sources,
        rendered.payload_bytes,
        profile="request",
        allowed_basenames={"client.py"},
    )
    t3 = time.perf_counter()

    peak_mib, mem_metric = get_process_peak_memory_mib()
    return {
        "ok": audit.exit_code == 0,
        "exit_code": audit.exit_code,
        "cold_start_ms": round(cold_start_ms, 3),
        "parse_ms": round((t1 - t0) * 1000.0, 3),
        "project_render_ms": round((t2 - t1) * 1000.0, 3),
        "verify_ms": round((t3 - t2) * 1000.0, 3),
        "total_ms": round((t3 - t0) * 1000.0, 3),
        "peak_memory_mib": round(peak_mib, 3) if peak_mib is not None else None,
        "memory_metric": mem_metric,
        "error_code": None if audit.exit_code == 0 else f"audit_exit_{audit.exit_code}",
        "source_bytes": observed_source_bytes,
        "source_sha256": observed_source_sha256,
    }


def _run_one_isolated_subprocess(
    run_index: int,
    gw_path: Path,
    app_path: Path,
    *,
    project_src: Path,
    timeout: int = 60,
    execution_records: list[dict[str, Any]] | None = None,
) -> PerfSampleRun:
    env = dict(os.environ)
    env["PYTHONPATH"] = str(project_src)
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    env["PYTHONIOENCODING"] = "utf-8"
    script = (
        "import json, sys\n"
        "from pathlib import Path\n"
        "from traceveil.v2.perf_bench import measure_in_current_process\n"
        "res = measure_in_current_process(Path(sys.argv[1]), Path(sys.argv[2]), warmup=True)\n"
        "print(json.dumps(res))\n"
    )
    try:
        proc = subprocess.run(
            [sys.executable, "-c", script, str(gw_path), str(app_path)],
            env=env,
            capture_output=True,
            text=True,
            encoding="utf-8",
            timeout=timeout,
        )
    except subprocess.TimeoutExpired:
        if execution_records is not None:
            execution_records.append({
                "run_index": run_index,
                "return_code": None,
                "stdout_sha256": None,
                "stdout_payload": None,
            })
        return PerfSampleRun(run_index, False, None, None, None, None, None, None, "unavailable", "timeout")

    if execution_records is not None:
        execution_records.append({
            "run_index": run_index,
            "return_code": proc.returncode,
            "stdout_sha256": hashlib.sha256(proc.stdout.encode("utf-8")).hexdigest(),
            "stdout_payload": proc.stdout if proc.returncode == 0 else None,
        })

    if proc.returncode != 0:
        return PerfSampleRun(
            run_index, False, None, None, None, None, None, None, "unavailable", f"subprocess_exit_{proc.returncode}"
        )
    try:
        data = json.loads(proc.stdout)
    except ValueError:
        return PerfSampleRun(run_index, False, None, None, None, None, None, None, "unavailable", "invalid_json")

    if type(data) is not dict or type(data.get("ok")) is not bool:
        return PerfSampleRun(
            run_index, False, None, None, None, None, None, None, "unavailable", "invalid_run_record",
        )
    if execution_records is not None:
        execution_records[-1]["source_bytes"] = data.get("source_bytes")
        execution_records[-1]["source_sha256"] = data.get("source_sha256")

    return PerfSampleRun(
        run_index=run_index,
        ok=data["ok"],
        cold_start_ms=data.get("cold_start_ms"),
        parse_ms=data.get("parse_ms"),
        project_render_ms=data.get("project_render_ms"),
        verify_ms=data.get("verify_ms"),
        total_ms=data.get("total_ms"),
        peak_memory_mib=data.get("peak_memory_mib"),
        memory_metric=str(data.get("memory_metric", "unavailable")),
        error_code=data.get("error_code"),
    )


_STAGES = ("parse_ms", "project_render_ms", "verify_ms")
_METRICS = ("cold_start_ms", *_STAGES, "total_ms", "peak_memory_mib")
_RUN_FIELDS = tuple(item.name for item in fields(PerfSampleRun))


def _stage_metrics(runs: Sequence[PerfSampleRun]) -> dict[str, Any]:
    """Summarize validated rows, allowing absent optional stages on CLI measurements."""
    columns = {
        name: [value for row in runs if (value := getattr(row, name)) is not None]
        for name in _METRICS
    }
    slowest = max(runs, key=lambda row: row.total_ms, default=None)
    return {
        "percentile_method": "nearest_rank",
        **{f"p95_{name}": nearest_rank_percentile(values) for name, values in columns.items()},
        "max_peak_memory_mib": max(columns["peak_memory_mib"], default=None),
        "memory_unit": "MiB",
        "memory_metric": runs[0].memory_metric if runs else "unavailable",
        "slowest_run": slowest.to_public_dict() if slowest else None,
    }


def _measurement_issues(run: PerfSampleRun, *, staged: bool) -> tuple[list[str], list[str]]:
    missing, invalid = [], []
    for name in _METRICS:
        value = getattr(run, name)
        if value is None:
            if staged or name == "total_ms":
                missing.append(name)
        elif not _finite_nonnegative_number(value):
            invalid.append(name)
    timing = (run.parse_ms, run.project_render_ms, run.verify_ms, run.total_ms)
    if None not in timing and not _timing_breakdown_matches(*timing):
        invalid.append("stage_total_mismatch")
    return missing, invalid


def _failure_code(run: PerfSampleRun) -> str:
    return run.error_code if type(run.error_code) is str and run.error_code else "unknown_failure"


def summarize_perf_runs(
    runs: Sequence[PerfSampleRun],
    *,
    sample_bytes: int,
    budget_p95_ms: float = BUDGET_P95_TOTAL_MS,
    budget_peak_mib: float = BUDGET_PEAK_MEMORY_MIB,
) -> dict[str, Any]:
    """Count incomplete staged measurements as failures in the compact summary."""
    machine = _machine_metadata()
    expected_memory_metric = _expected_memory_metric(machine["os"])
    valid: list[PerfSampleRun] = []
    failures: Counter[str] = Counter()
    for run in runs:
        if run.ok is not True:
            failures[_failure_code(run)] += 1
            continue
        missing, invalid = _measurement_issues(run, staged=True)
        if missing or any(name != "stage_total_mismatch" for name in invalid):
            failures["invalid_measurement"] += 1
        elif invalid:
            failures["stage_total_mismatch"] += 1
        elif expected_memory_metric is None or run.memory_metric != expected_memory_metric:
            failures["memory_metric_mismatch"] += 1
        else:
            valid.append(run)

    metrics = _stage_metrics(valid)
    missing_metrics = []
    if not valid:
        missing_metrics.append("process_peak_memory_mib")
    if expected_memory_metric is None or any(
        run.memory_metric != expected_memory_metric or not _finite_nonnegative_number(run.peak_memory_mib)
        for run in runs
    ):
        missing_metrics.append("os_memory_metric")
    p95_total = metrics["p95_total_ms"]
    max_mem = metrics["max_peak_memory_mib"]
    return {
        "format": "traceveil-v2-perf-v1",
        "version": 1,
        "synthetic_only": True,
        "sample_bytes": sample_bytes,
        "machine": machine,
        "measurement_platform": machine["os"],
        "memory_metric_expected": expected_memory_metric,
        "attempted_runs": len(runs),
        "valid_runs": len(valid),
        "failed_runs": failures.total(),
        "failure_codes": dict(failures),
        **metrics,
        "missing_metrics": missing_metrics,
        "dominant_stage": max(_STAGES, key=lambda name: metrics[f"p95_{name}"]) if valid else None,
        "budgets": {
            "p95_total_ms_limit": budget_p95_ms,
            "peak_memory_mib_limit": budget_peak_mib,
            "meets_time_budget": p95_total is not None and p95_total <= budget_p95_ms,
            "meets_memory_budget": max_mem is not None and max_mem <= budget_peak_mib,
        },
    }


def run_perf_benchmark(
    *,
    valid_target: int = REQUIRED_VALID_RUNS,
    sample_bytes: int = TARGET_SAMPLE_BYTES,
    project_src: Path | None = None,
    runner: Callable[[int], PerfSampleRun] | None = None,
    timeout: int = 60,
) -> dict[str, Any]:
    """Execute ``valid_target`` isolated subprocess measurements on a 1 MiB synthetic sample."""
    if runner is not None:
        runs = [runner(i) for i in range(1, valid_target + 1)]
        return summarize_perf_runs(runs, sample_bytes=sample_bytes)

    src_root = project_src or Path(__file__).resolve().parents[2]
    gw_bytes, app_bytes = build_1mib_representative_sample(target_bytes=sample_bytes)
    actual_bytes = len(gw_bytes) + len(app_bytes)

    with tempfile.TemporaryDirectory() as tmp:
        tmp_dir = Path(tmp)
        gw_path = tmp_dir / "perf_gateway.jsonl"
        app_path = tmp_dir / "perf_app.jsonl"
        gw_path.write_bytes(gw_bytes)
        app_path.write_bytes(app_bytes)
        runs = [
            _run_one_isolated_subprocess(
                i,
                gw_path,
                app_path,
                project_src=src_root,
                timeout=timeout,
            )
            for i in range(1, valid_target + 1)
        ]
    return summarize_perf_runs(runs, sample_bytes=actual_bytes)


def run_locked_perf_protocol(
    *,
    runs: int = REQUIRED_VALID_RUNS,
    timeout: int = 120,
    project_src: Path | None = None,
) -> dict[str, Any]:
    """Run all requested isolated measurements over the locked representative sample."""
    if type(runs) is not int or runs < 1:
        raise ValueError("invalid_run_count")
    if type(timeout) is not int or timeout < 1:
        raise ValueError("invalid_timeout")

    gateway, app = build_1mib_representative_sample(target_bytes=LOCKED_SAMPLE_BYTES)
    sample_bytes = len(gateway) + len(app)
    sample_sha256 = hashlib.sha256(gateway + app).hexdigest()
    if (
        len(gateway) != LOCKED_SAMPLE_GATEWAY_BYTES
        or len(app) != LOCKED_SAMPLE_APP_BYTES
        or sample_bytes != LOCKED_SAMPLE_BYTES
        or sample_sha256 != LOCKED_SAMPLE_COMBINED_SHA256
    ):
        raise ValueError("locked_sample_drift")

    source_root = project_src or Path(__file__).resolve().parents[2]
    measured: list[PerfSampleRun] = []
    execution_records: list[dict[str, Any]] = []
    with tempfile.TemporaryDirectory() as temp_dir:
        root = Path(temp_dir)
        gateway_path = root / "perf_gateway.jsonl"
        app_path = root / "perf_app.jsonl"
        gateway_path.write_bytes(gateway)
        app_path.write_bytes(app)
        for run_index in range(1, runs + 1):
            measured.append(
                _run_one_isolated_subprocess(
                    run_index,
                    gateway_path,
                    app_path,
                    project_src=source_root,
                    timeout=timeout,
                    execution_records=execution_records,
                )
            )
    report = evaluate_perf_protocol(
        measured,
        sample_bytes=sample_bytes,
        sample_sha256=sample_sha256,
        measurement_mode="staged_isolated_subprocess",
        required_valid_runs=REQUIRED_VALID_RUNS,
        expected_sample_bytes=LOCKED_SAMPLE_BYTES,
        expected_sample_sha256=LOCKED_SAMPLE_COMBINED_SHA256,
    )
    report["budgets"] = {
        "p95_total_ms_limit": BUDGET_P95_TOTAL_MS,
        "peak_memory_mib_limit": BUDGET_PEAK_MEMORY_MIB,
    }
    report["required_valid_runs"] = REQUIRED_VALID_RUNS
    report["run_execution_proof"] = execution_records
    report["synthetic_only"] = True
    report["meets_formal_target"] = False
    report["blocking_reasons"] = list(
        dict.fromkeys((*report["blocking_reasons"], "execution_source_unproven"))
    )
    return report


def measure_full_cli_command(
    gw_path: Path,
    app_path: Path,
    *,
    project_src: Path | None = None,
    timeout: int = 60,
) -> PerfSampleRun:
    """Measure one end-to-end ``traceveil prepare`` child process.

    The CLI's child-process peak memory cannot be read portably from this
    parent process, so it is explicitly marked missing rather than estimated.
    """
    source_root = project_src or Path(__file__).resolve().parents[2]
    env = dict(os.environ)
    env["PYTHONPATH"] = str(source_root)
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    env["PYTHONIOENCODING"] = "utf-8"
    with tempfile.TemporaryDirectory() as temp_dir:
        output_path = Path(temp_dir) / "candidate.jsonl"
        command = [
            sys.executable,
            "-m",
            "traceveil",
            "prepare",
            "--source",
            str(gw_path),
            "--source",
            str(app_path),
            "--kind",
            "request-jsonl",
            "--format",
            "jsonl",
            "--out",
            str(output_path),
        ]
        started = time.perf_counter()
        try:
            process = subprocess.run(
                command,
                env=env,
                capture_output=True,
                text=True,
                encoding="utf-8",
                timeout=timeout,
                check=False,
            )
        except subprocess.TimeoutExpired:
            elapsed = round((time.perf_counter() - started) * 1000.0, 3)
            return PerfSampleRun(
                run_index=1,
                ok=False,
                cold_start_ms=None,
                parse_ms=None,
                project_render_ms=None,
                verify_ms=None,
                total_ms=elapsed,
                peak_memory_mib=None,
                memory_metric="missing_cli_child_memory_metric",
                error_code="timeout",
            )
        elapsed = round((time.perf_counter() - started) * 1000.0, 3)
        output_exists = output_path.is_file()
        ok = process.returncode == 0 and output_exists
        if process.returncode != 0:
            error_code = f"cli_exit_{process.returncode}"
        elif not output_exists:
            error_code = "cli_output_missing"
        else:
            error_code = None
        return PerfSampleRun(
            run_index=1,
            ok=ok,
            cold_start_ms=None,
            parse_ms=None,
            project_render_ms=None,
            verify_ms=None,
            total_ms=elapsed,
            peak_memory_mib=None,
            memory_metric="missing_cli_child_memory_metric",
            error_code=error_code,
        )


def _finite_nonnegative_number(value: Any) -> bool:
    if type(value) not in (int, float):
        return False
    try:
        return math.isfinite(float(value)) and value >= 0
    except OverflowError:
        return False


def _timing_breakdown_matches(
    parse_ms: Any,
    project_render_ms: Any,
    verify_ms: Any,
    total_ms: Any,
) -> bool:
    """Check rounded stage totals with only the three-decimal rounding allowance."""

    values = (parse_ms, project_render_ms, verify_ms, total_ms)
    if any(not _finite_nonnegative_number(value) for value in values):
        return False
    stage_total = float(parse_ms) + float(project_render_ms) + float(verify_ms)
    if not math.isfinite(stage_total):
        return False
    reported_total = float(total_ms)
    rounding_epsilon = 4.0 * max(math.ulp(stage_total), math.ulp(reported_total))
    return abs(reported_total - stage_total) <= TIMING_ROUNDING_TOLERANCE_MS + rounding_epsilon


def _expected_memory_metric(os_name: Any) -> str | None:
    if type(os_name) is not str:
        return None
    folded = os_name.casefold()
    if folded == "windows":
        return "windows_peak_working_set_mib"
    if folded in {"linux", "darwin", "macos"}:
        return "posix_ru_maxrss_mib"
    return None


def _canonical_json_bytes(value: Any) -> bytes:
    return json.dumps(
        value,
        ensure_ascii=True,
        sort_keys=True,
        separators=(",", ":"),
        allow_nan=False,
    ).encode("utf-8")


def _perf_source_tree_sha256() -> str:
    repository_root = Path(__file__).resolve().parents[3]
    source_root = repository_root / "src" / "traceveil"
    paths = list(source_root.rglob("*.py"))
    cli_script = repository_root / "scripts" / "check_v21_perf.py"
    if cli_script.is_file():
        paths.append(cli_script)
    digests: dict[str, str] = {}
    for path in sorted(paths, key=lambda item: item.relative_to(repository_root).as_posix()):
        if path.is_symlink() or not path.is_file():
            raise OSError("invalid_perf_source_tree")
        digests[path.relative_to(repository_root).as_posix()] = hashlib.sha256(path.read_bytes()).hexdigest()
    return hashlib.sha256(_canonical_json_bytes(digests)).hexdigest()


def _execution_rows_match(report: Mapping[str, Any], proof: Mapping[str, Any]) -> bool:
    execution_records = report.get("run_execution_proof")
    raw_runs = report.get("raw_runs")
    if (
        type(execution_records) is not list
        or len(execution_records) != REQUIRED_VALID_RUNS
        or type(raw_runs) is not list
        or len(raw_runs) != REQUIRED_VALID_RUNS
        or proof.get("run_execution_proof_sha256")
        != hashlib.sha256(_canonical_json_bytes(execution_records)).hexdigest()
    ):
        return False
    for index, (execution, row) in enumerate(zip(execution_records, raw_runs, strict=True), start=1):
        if (
            type(execution) is not dict
            or set(execution) != {
                "run_index", "return_code", "stdout_sha256", "stdout_payload",
                "source_bytes", "source_sha256",
            }
            or not _strict_equal(execution.get("run_index"), index)
            or not _strict_equal(execution.get("return_code"), 0)
            or type(execution.get("stdout_sha256")) is not str
            or re.fullmatch(r"[0-9a-f]{64}", execution["stdout_sha256"]) is None
            or type(execution.get("stdout_payload")) is not str
            or hashlib.sha256(execution["stdout_payload"].encode("utf-8")).hexdigest()
            != execution["stdout_sha256"]
            or not _strict_equal(execution.get("source_bytes"), LOCKED_SAMPLE_BYTES)
            or type(execution.get("source_sha256")) is not str
            or execution.get("source_sha256") != LOCKED_SAMPLE_COMBINED_SHA256
            or type(row) is not dict
        ):
            return False
        observed = json.loads(execution["stdout_payload"])
        if type(observed) is not dict or any(
            not _strict_equal(observed.get(name), row.get(name))
            for name in _RUN_FIELDS if name != "run_index"
        ):
            return False
    return True


def _execution_source_proof_valid(report: Mapping[str, Any], semantic: Any) -> bool:
    proof = report.get("execution_source_proof")
    required = {
        "format", "report_path", "report_payload_sha256", "source_tree_sha256",
        "sample_bytes", "sample_sha256", "candidate_output_sha256", "audit_report_sha256",
        "prepare_exit_code", "audit_exit_code", "execution_source", "execution_synthetic",
        "run_execution_proof_sha256",
    }
    if type(proof) is not dict or set(proof) != required:
        return False
    path_value = proof.get("report_path")
    if (
        proof.get("format") != "traceveil-v2-perf-execution-source-v1"
        or type(path_value) is not str
        or not Path(path_value).is_absolute()
        or proof.get("execution_source") != "traceveil.cli.prepare-audit-subprocess"
        or proof.get("execution_synthetic") is not False
        or not _strict_equal(proof.get("sample_bytes"), LOCKED_SAMPLE_BYTES)
        or proof.get("sample_sha256") != LOCKED_SAMPLE_COMBINED_SHA256
        or type(semantic) is not dict
        or proof.get("candidate_output_sha256") != semantic.get("candidate_output_sha256")
        or proof.get("audit_report_sha256") != semantic.get("audit_report_sha256")
        or not _strict_equal(proof.get("prepare_exit_code"), semantic.get("prepare_exit_code"))
        or not _strict_equal(proof.get("audit_exit_code"), semantic.get("audit_exit_code"))
    ):
        return False
    try:
        if not _execution_rows_match(report, proof):
            return False
        path = Path(path_value)
        metadata = path.lstat()
        if not stat.S_ISREG(metadata.st_mode) or path.is_symlink():
            return False
        disk_report = json.loads(path.read_text(encoding="utf-8"))
        if type(disk_report) is not dict or not _strict_equal(disk_report, report):
            return False
        payload = dict(report)
        payload.pop("execution_source_proof", None)
        payload.pop("external_signature", None)
        if hashlib.sha256(_canonical_json_bytes(payload)).hexdigest() != proof.get("report_payload_sha256"):
            return False
        return proof.get("source_tree_sha256") == _perf_source_tree_sha256()
    except (OSError, UnicodeError, ValueError, TypeError, RecursionError):
        return False


def _machine_metadata() -> dict[str, str]:
    return {
        "os": platform.system(),
        "release": platform.release(),
        "arch": platform.machine(),
        "python": platform.python_version(),
    }


def _protocol_measurements(
    runs: Sequence[PerfSampleRun], measurement_os: str, *, staged: bool,
) -> tuple[dict[str, Any], bool]:
    """Classify failed processes separately from incomplete or invalid observations."""
    expected_metric = _expected_memory_metric(measurement_os)
    valid = []
    failed: Counter[str] = Counter()
    incomplete = []
    missing_metrics = []
    missing_os_memory = False
    for run in runs:
        if run.ok is not True:
            failed[_failure_code(run)] += 1
        missing, invalid = _measurement_issues(run, staged=staged)
        memory_ok = type(run.memory_metric) is str and run.memory_metric == expected_metric
        if not memory_ok or run.peak_memory_mib is None:
            missing_os_memory = True
        if staged and not memory_ok:
            missing.append("memory_metric")
        if missing or invalid:
            incomplete.append({
                "run_index": run.run_index,
                "missing_metrics": sorted(missing),
                "invalid_metrics": sorted(invalid),
            })
            missing_metrics.extend(name for name in (*missing, *invalid) if name != "memory_metric")
        elif run.ok is True:
            valid.append(run)
    return {
        "attempted_runs": len(runs),
        "valid_runs": len(valid),
        "failed_runs": failed.total(),
        "incomplete_runs": incomplete,
        "missing_metrics": list(dict.fromkeys(missing_metrics)),
        "failure_codes": dict(failed),
        **_stage_metrics(valid),
    }, missing_os_memory


def evaluate_perf_protocol(
    runs: Sequence[PerfSampleRun],
    *,
    sample_bytes: int,
    sample_sha256: str | None = None,
    measurement_mode: str = "staged_isolated_subprocess",
    required_valid_runs: int = REQUIRED_VALID_RUNS,
    budget_p95_ms: float = BUDGET_P95_TOTAL_MS,
    budget_peak_mib: float = BUDGET_PEAK_MEMORY_MIB,
    expected_sample_bytes: int = LOCKED_SAMPLE_BYTES,
    expected_sample_sha256: str | None = LOCKED_SAMPLE_COMBINED_SHA256,
    measurement_os: str | None = None,
) -> dict[str, Any]:
    """Evaluate runs against the non-dropping V2.1 formal measurement contract."""
    if type(measurement_mode) is not str or measurement_mode not in ALLOWED_MEASUREMENT_MODES:
        raise ValueError("invalid_measurement_mode")
    if measurement_os is not None and _expected_memory_metric(measurement_os) is None:
        raise ValueError("invalid_measurement_platform")

    machine = _machine_metadata()
    measurement_os = measurement_os or machine["os"]
    staged = measurement_mode == "staged_isolated_subprocess"
    summary, missing_os_memory = _protocol_measurements(runs, measurement_os, staged=staged)
    p95_total = summary["p95_total_ms"]
    max_memory = summary["max_peak_memory_mib"]
    blocking_reasons = []
    if "stage_total_mismatch" in summary["missing_metrics"]:
        blocking_reasons.append("stage_total_mismatch")
    if not staged:
        blocking_reasons.append("non_qualifying_measurement_mode")
    if type(sample_bytes) is not int or sample_bytes < expected_sample_bytes:
        blocking_reasons.append("sample_below_locked_1mib")
    if expected_sample_sha256 is not None and sample_sha256 != expected_sample_sha256:
        blocking_reasons.append("sample_sha256_mismatch")
    if summary["valid_runs"] < required_valid_runs:
        blocking_reasons.append("insufficient_valid_runs")
    if summary["failed_runs"]:
        blocking_reasons.append("failed_runs_present")
    if summary["incomplete_runs"]:
        blocking_reasons.append("missing_required_metrics")
    if missing_os_memory:
        blocking_reasons.append("missing_os_memory_metric")
    if p95_total is None or p95_total > budget_p95_ms:
        blocking_reasons.append("p95_time_budget_exceeded")
    if max_memory is None or max_memory > budget_peak_mib:
        blocking_reasons.append("peak_memory_budget_exceeded")

    return {
        "format": "traceveil-v2-perf-protocol-v1",
        "version": 1,
        "synthetic_only": True,
        "historical_baseline_note": HISTORICAL_BASELINE_NOTE,
        "machine": machine,
        "measurement_platform": measurement_os,
        "sample_bytes": sample_bytes,
        "sample_sha256": sample_sha256,
        "measurement_mode": measurement_mode,
        "budgets": {
            "p95_total_ms_limit": budget_p95_ms,
            "peak_memory_mib_limit": budget_peak_mib,
        },
        "required_valid_runs": required_valid_runs,
        "timing_boundaries": dict(TIMING_BOUNDARIES),
        **summary,
        "meets_formal_target": not blocking_reasons,
        "blocking_reasons": blocking_reasons,
        "raw_runs": [run.to_public_dict() for run in runs],
    }


_SUMMARY_FIELDS = (
    "measurement_platform", "attempted_runs", "valid_runs", "failed_runs", "incomplete_runs",
    "missing_metrics", "failure_codes", "percentile_method", *(f"p95_{name}" for name in _METRICS),
    "max_peak_memory_mib", "memory_unit", "memory_metric", "slowest_run",
)
_PROTOCOL_FIELDS = frozenset({
    *_SUMMARY_FIELDS, "format", "version", "synthetic_only", "historical_baseline_note", "machine",
    "sample_bytes", "sample_sha256", "measurement_mode", "budgets", "required_valid_runs",
    "timing_boundaries", "meets_formal_target", "blocking_reasons", "raw_runs", "run_execution_proof",
    "semantic_validation", "execution_source_proof", "runs", "external_signature",
})


def _raw_measurements(report: Mapping[str, Any], blockers: list[str]) -> list[Any]:
    if (
        set(report) - _PROTOCOL_FIELDS
        or report.get("format") != "traceveil-v2-perf-protocol-v1"
        or not _strict_equal(report.get("version"), 1)
        or type(report.get("synthetic_only")) is not bool
    ):
        blockers.append("invalid_protocol_report")
    rows = report.get("raw_runs")
    alias = report.get("runs")
    if rows is None:
        rows = alias
    elif alias is not None and not _strict_equal(rows, alias):
        blockers.append("raw_runs_mismatch")
    if type(rows) is not list:
        rows = []
        blockers.append("raw_runs_missing")
    if len(rows) != REQUIRED_VALID_RUNS:
        blockers.append("insufficient_valid_runs")
    return rows


def _measurement_platform(report: Mapping[str, Any], blockers: list[str]) -> str | None:
    machine = report.get("machine")
    machine_valid = type(machine) is dict and all(
        type(machine.get(name)) is str and machine[name] for name in ("os", "release", "arch", "python")
    )
    recorded = report.get("measurement_platform")
    if type(recorded) is not str or not recorded.strip():
        recorded = machine["os"] if machine_valid else None
        blockers.append("invalid_measurement_platform")
    if not machine_valid:
        blockers.append("invalid_machine_metadata")
    elif _expected_memory_metric(recorded) is None:
        blockers.append("unsupported_measurement_platform")
    return recorded


def _parse_protocol_rows(
    rows: Sequence[Any], expected_metric: str | None, blockers: list[str],
) -> list[PerfSampleRun]:
    runs = []
    invalid = False
    sequence_ok = len(rows) == REQUIRED_VALID_RUNS
    for position, row in enumerate(rows, 1):
        if not isinstance(row, Mapping):
            invalid = True
            sequence_ok = False
            runs.append(PerfSampleRun(
                position, False, None, None, None, None, None, None, "unavailable", "invalid_run_record",
            ))
            continue
        run = PerfSampleRun(**{name: row.get(name) for name in _RUN_FIELDS})
        if (
            set(row) != set(_RUN_FIELDS)
            or type(run.run_index) is not int
            or type(run.ok) is not bool
            or type(run.memory_metric) is not str
            or (run.error_code is not None and type(run.error_code) is not str)
            or any(not _finite_nonnegative_number(row.get(name)) for name in _METRICS)
        ):
            invalid = True
        if not _strict_equal(run.run_index, position):
            sequence_ok = False
        if type(run.memory_metric) is str and run.memory_metric != expected_metric:
            blockers.append("missing_os_memory_metric")
        runs.append(run)
    if invalid:
        blockers.append("missing_required_metrics")
    if not sequence_ok:
        blockers.append("run_index_sequence_mismatch")
    return runs


def _protocol_metadata_errors(report: Mapping[str, Any]) -> list[str]:
    errors = []
    sample_bytes = report.get("sample_bytes")
    if type(sample_bytes) is not int or sample_bytes < LOCKED_SAMPLE_BYTES:
        errors.append("sample_below_locked_1mib")
    if report.get("sample_sha256") != LOCKED_SAMPLE_COMBINED_SHA256:
        errors.append("sample_sha256_mismatch")
    if report.get("measurement_mode") != "staged_isolated_subprocess":
        errors.append("non_qualifying_measurement_mode")
    budgets = {
        "p95_total_ms_limit": BUDGET_P95_TOTAL_MS,
        "peak_memory_mib_limit": BUDGET_PEAK_MEMORY_MIB,
    }
    if not _strict_equal(report.get("budgets"), budgets):
        errors.append("budget_metadata_mismatch")
    if not _strict_equal(report.get("required_valid_runs"), REQUIRED_VALID_RUNS):
        errors.append("required_run_count_mismatch")
    if report.get("historical_baseline_note") != HISTORICAL_BASELINE_NOTE:
        errors.append("historical_baseline_mismatch")
    if not _strict_equal(report.get("timing_boundaries"), TIMING_BOUNDARIES):
        errors.append("invalid_timing_boundaries")
    return errors


def _semantic_fields_valid(semantic: Any) -> bool:
    expected = {
        "passed": True,
        "prepare_exit_code": 0,
        "audit_exit_code": 0,
        "original_match_count": LOCKED_SAMPLE_504_MATCH_COUNT,
        "residual_reason": "zero_residuals",
        "equivalent": True,
        "equivalence_reason_code": "equivalent",
    }
    digests = {
        "source_bytes_sha256", "candidate_output_sha256",
        "second_candidate_output_sha256", "audit_report_sha256",
    }
    return (
        type(semantic) is dict
        and set(semantic) == expected.keys() | digests
        and all(_strict_equal(semantic[key], value) for key, value in expected.items())
        and all(type(semantic[key]) is str and re.fullmatch(r"[0-9a-f]{64}", semantic[key]) for key in digests)
    )


def _check_protocol_summary(
    report: Mapping[str, Any], recomputed: Mapping[str, Any], blockers: list[str],
) -> None:
    semantic = report.get("semantic_validation")
    expected_blockers = list(recomputed["blocking_reasons"])
    if not _execution_source_proof_valid(report, semantic):
        expected_blockers.append("execution_source_unproven")
    elif not _semantic_fields_valid(semantic):
        expected_blockers.append("semantic_validation_failed")
    blockers.extend(expected_blockers)
    expected = {name: recomputed[name] for name in _SUMMARY_FIELDS}
    expected["blocking_reasons"] = expected_blockers
    expected["meets_formal_target"] = not expected_blockers
    if any(name not in report or not _strict_equal(report[name], value) for name, value in expected.items()):
        blockers.append("summary_mismatch")


def verify_perf_protocol_report(
    report_data: Any,
    *,
    required_valid_runs: int = REQUIRED_VALID_RUNS,
    trusted_public_keys: Mapping[str, bytes | str] | None = None,
) -> dict[str, Any]:
    """Validate the measurement contract and recompute its verdict from raw rows."""
    if type(required_valid_runs) is not int or required_valid_runs != REQUIRED_VALID_RUNS:
        raise ValueError("invalid_required_valid_runs")
    verification_machine = _machine_metadata()
    if not isinstance(report_data, Mapping):
        return {
            "valid": False,
            "meets_formal_target": False,
            "blocking_reasons": ["invalid_protocol_report"],
            "recomputed": None,
            "verification_machine": verification_machine,
        }

    blockers: list[str] = []
    rows = _raw_measurements(report_data, blockers)
    recorded_os = _measurement_platform(report_data, blockers)
    memory_metric = _expected_memory_metric(recorded_os)
    runs = _parse_protocol_rows(rows, memory_metric, blockers)
    blockers.extend(_protocol_metadata_errors(report_data))

    mode = report_data.get("measurement_mode")
    recomputed = None
    if type(mode) is not str or mode not in ALLOWED_MEASUREMENT_MODES:
        blockers.append("invalid_measurement_mode")
    elif memory_metric is None:
        blockers.append("invalid_measurement_platform")
    else:
        size = report_data.get("sample_bytes")
        digest = report_data.get("sample_sha256")
        recomputed = evaluate_perf_protocol(
            runs,
            sample_bytes=size if type(size) is int else 0,
            sample_sha256=digest if type(digest) is str else None,
            measurement_mode=mode,
            measurement_os=recorded_os,
        )
        _check_protocol_summary(report_data, recomputed, blockers)

    signature = verify_document_signature(
        report_data, domain_tag="perf_protocol_report_v1", trusted_public_keys=trusted_public_keys,
    )
    if signature["status"] != "trusted_valid":
        blockers.append(signature["status"])
    if blockers and recomputed is not None:
        recomputed["meets_formal_target"] = False
        recomputed["blocking_reasons"] = list(dict.fromkeys((*recomputed["blocking_reasons"], *blockers)))
    return {
        "valid": not blockers,
        "meets_formal_target": not blockers,
        "signature_status": signature["status"],
        "signature_key_id": signature.get("key_id"),
        "blocking_reasons": list(dict.fromkeys(blockers)),
        "recomputed": recomputed,
        "verification_machine": verification_machine,
    }


_REPORT_COMPARE_FIELDS = (
    "format",
    "version",
    "mode",
    "profile",
    "exit_code",
    "synthetic_demo",
    "sections",
    "metrics",
    "issue_count",
    "limited",
)
_DIAGNOSTIC_FIELDS = frozenset(
    {
        "status",
        "event",
        "line",
        "chain_index",
        "frame_index",
        "function",
        "code",
        "relation",
        "exception_type",
        "missing_module",
        "authorization",
        "message",
        "error",
        "text",
        "reason",
    }
)
_ALIAS_FIELDS = frozenset({"request", "file_id", "host", "user", "email", "ip"})
_ALIAS_FIXED_VALUES = (None, "[REMOVED]")


def _strict_equal(left: Any, right: Any) -> bool:
    """Compare nested public values while preserving bool/int and container types."""
    if type(left) is not type(right):
        return False
    if isinstance(left, Mapping):
        if set(left) != set(right):
            return False
        return all(_strict_equal(left[key], right[key]) for key in left)
    if isinstance(left, (list, tuple)):
        return len(left) == len(right) and all(_strict_equal(a, b) for a, b in zip(left, right))
    return left == right


def _report_mapping(report: AuditReport | Mapping[str, Any]) -> Mapping[str, Any] | None:
    if isinstance(report, AuditReport):
        return report.to_public_dict()
    if isinstance(report, Mapping):
        return report
    return None


def _issue_signature(issue: Any) -> str:
    if isinstance(issue, Mapping):
        value = dict(issue)
    elif hasattr(issue, "to_public_dict"):
        value = issue.to_public_dict()
    elif hasattr(issue, "to_dict"):
        value = issue.to_dict()
    else:
        value = issue
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"), allow_nan=False)


def _report_difference(left: Mapping[str, Any], right: Mapping[str, Any]) -> str | None:
    for name in _REPORT_COMPARE_FIELDS:
        if name not in left or name not in right or not _strict_equal(left[name], right[name]):
            return "report_field_mismatch"
    if ("query_summary" in left) != ("query_summary" in right) or not _strict_equal(
        left.get("query_summary"), right.get("query_summary"),
    ):
        return "report_field_mismatch"
    left_issues, right_issues = left.get("issues"), right.get("issues")
    if not isinstance(left_issues, (list, tuple)) or not isinstance(right_issues, (list, tuple)):
        return "invalid_report_issues"
    try:
        if Counter(map(_issue_signature, left_issues)) != Counter(map(_issue_signature, right_issues)):
            return "report_issues_mismatch"
    except (TypeError, ValueError, OverflowError, RecursionError):
        return "invalid_report_issues"
    return None


def _record_difference(
    left: Sequence[ParsedCandidateRecord], right: Sequence[ParsedCandidateRecord],
) -> str | None:
    if len(left) != len(right):
        return "candidate_structure_mismatch"
    forward: dict[tuple[str, str], str] = {}
    reverse: dict[tuple[str, str], str] = {}
    for original, candidate in zip(left, right):
        if original.position_key != candidate.position_key or original.kind != candidate.kind:
            return "candidate_structure_mismatch"
        first, second = original.fields, candidate.fields
        if first.keys() != second.keys():
            return "candidate_field_set_mismatch"
        for name, before in first.items():
            after = second[name]
            namespace = "file" if name == "file_id" else name
            is_alias = name in _ALIAS_FIELDS
            if name == "file":
                # Preserved basenames are literal. A file alias must also agree
                # with the file_id mapping in both candidates.
                is_alias = "file_id" in first and _strict_equal(before, first["file_id"])
                other_alias = "file_id" in second and _strict_equal(after, second["file_id"])
                if is_alias != other_alias:
                    return "file_alias_mismatch"
            if not is_alias:
                if not _strict_equal(before, after):
                    return "diagnostic_field_mismatch" if name in _DIAGNOSTIC_FIELDS else "literal_field_mismatch"
                continue
            if (
                type(before) is not str or type(after) is not str
                or before in _ALIAS_FIXED_VALUES or after in _ALIAS_FIXED_VALUES
            ):
                matches = _strict_equal(before, after)
            else:
                matches = (
                    forward.setdefault((namespace, before), after) == after
                    and reverse.setdefault((namespace, after), before) == before
                )
            if not matches:
                return f"{namespace}_alias_mismatch"
    return None


def _candidate_difference(before: bytes | None, after: bytes | None) -> str | None:
    if (before is None) != (after is None):
        return "candidate_bytes_presence_mismatch"
    if before is None:
        return None
    if type(before) is not bytes or type(after) is not bytes:
        return "invalid_candidate_bytes"
    left, right = parse_external_candidate(before), parse_external_candidate(after)
    if left.status is not SectionStatus.PASS or right.status is not SectionStatus.PASS:
        return "candidate_parse_mismatch"
    if left.envelope_format != right.envelope_format or left.header is None or right.header is None:
        return "candidate_structure_mismatch"
    if not _strict_equal(dict(left.header), dict(right.header)):
        return "candidate_header_mismatch"
    return _record_difference(left.records, right.records)


def compare_outputs_modulo_aliases(
    baseline_report: AuditReport | dict[str, Any],
    baseline_bytes: bytes | None,
    candidate_report: AuditReport | dict[str, Any],
    candidate_bytes: bytes | None,
) -> dict[str, Any]:
    """Compare public reports and final candidate bytes, allowing only bijective aliases."""
    left, right = _report_mapping(baseline_report), _report_mapping(candidate_report)
    if left is None or right is None:
        reason = "invalid_report"
    else:
        reason = _report_difference(left, right) or _candidate_difference(baseline_bytes, candidate_bytes)
    return {"equivalent": reason is None, "reason_code": reason or "equivalent"}
