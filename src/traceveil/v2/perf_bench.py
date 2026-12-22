"""Representative 1 MiB performance measurement & bottleneck profiler (V2-07-03).

Design invariants:
- Generates a deterministic 1 MiB (1,048,576+ bytes) purely synthetic two-source
  request-correlation workload.
- Measures cold start and post-warmup stage timings (``parse_ms``,
  ``project_render_ms``, ``verify_ms``, ``total_ms``) in isolated child
  processes (or injectable runners for unit testing).
- Measures WHOLE-PROCESS peak memory strictly via OS APIs (Win32
  ``GetProcessMemoryInfo`` ``PeakWorkingSetSize`` on Windows; ``ru_maxrss`` on
  POSIX) and explicitly marks memory metrics missing if unavailable — NEVER
  substituting Python ``tracemalloc`` heap allocations for process memory.
- Computes nearest-rank P95 (for 30 valid runs, rank = ceil(0.95 * 30) = 29),
  retains the slowest run summary, checks 2.0 s and 200 MiB budgets, and
  explicitly counts failures instead of silently dropping them.
"""

from __future__ import annotations

from collections.abc import Callable
import ctypes
from dataclasses import dataclass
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

from .adapter_jsonl import DEFAULT_REQUEST_CONFIG, adapt_jsonl_source
from .candidate_parser import parse_external_candidate
from .contracts import AuditReport, EnvelopeFormat, InputKind
from .ingest import file_input, paste_input, read_sources
from .project import _project_sources_with_cache
from .render import render_projection
from .service import _audit_candidate_with_cache, prepare_candidate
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
    observed_source_sha256 = hashlib.sha256(b"".join(src.raw_bytes for src in sources)).hexdigest()
    adapted_request_sources = {
        src.source_id: (src, adapt_jsonl_source(src, _fast=True), DEFAULT_REQUEST_CONFIG)
        for src in sources
        if src.declared_kind is InputKind.REQUEST_JSONL
    }
    t1 = time.perf_counter()

    # Stage 2: project + render
    proj = _project_sources_with_cache(
        sources,
        allowed_basenames={"client.py"},
        _adapted_request_sources=adapted_request_sources,
    )
    rendered = render_projection(proj, envelope_format=EnvelopeFormat.JSONL)
    t2 = time.perf_counter()

    # Stage 3: independent verify
    audit = _audit_candidate_with_cache(
        sources,
        rendered.payload_bytes,
        profile="request",
        allowed_basenames={"client.py"},
        _adapted_request_sources=adapted_request_sources,
        _validate_adapter_cache=True,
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

    if execution_records is not None and execution_records:
        execution_records[-1]["source_bytes"] = data.get("source_bytes")
        execution_records[-1]["source_sha256"] = data.get("source_sha256")

    return PerfSampleRun(
        run_index=run_index,
        ok=bool(data.get("ok")),
        cold_start_ms=data.get("cold_start_ms"),
        parse_ms=data.get("parse_ms"),
        project_render_ms=data.get("project_render_ms"),
        verify_ms=data.get("verify_ms"),
        total_ms=data.get("total_ms"),
        peak_memory_mib=data.get("peak_memory_mib"),
        memory_metric=str(data.get("memory_metric", "unavailable")),
        error_code=data.get("error_code"),
    )


def summarize_perf_runs(
    runs: Sequence[PerfSampleRun],
    *,
    sample_bytes: int,
    budget_p95_ms: float = BUDGET_P95_TOTAL_MS,
    budget_peak_mib: float = BUDGET_PEAK_MEMORY_MIB,
) -> dict[str, Any]:
    """Summarize performance measurements with nearest-rank P95, failure counts, and bottlenecks."""
    measurement_platform = platform.system()
    expected_memory_metric = _expected_memory_metric(measurement_platform)
    valid: list[PerfSampleRun] = []
    failed: list[PerfSampleRun] = []
    failed_codes: list[str] = []
    metric_names = (
        "cold_start_ms", "parse_ms", "project_render_ms", "verify_ms", "total_ms", "peak_memory_mib"
    )
    for run in runs:
        if type(run.ok) is not bool or run.ok is not True:
            failed.append(run)
            failed_codes.append(
                run.error_code if type(run.error_code) is str and run.error_code else "unknown_failure"
            )
        elif any(not _finite_nonnegative_number(getattr(run, name)) for name in metric_names):
            failed.append(run)
            failed_codes.append("invalid_measurement")
        elif not _timing_breakdown_matches(
            run.parse_ms, run.project_render_ms, run.verify_ms, run.total_ms
        ):
            failed.append(run)
            failed_codes.append("stage_total_mismatch")
        elif expected_memory_metric is None or run.memory_metric != expected_memory_metric:
            failed.append(run)
            failed_codes.append("memory_metric_mismatch")
        else:
            valid.append(run)

    totals = [r.total_ms for r in valid if r.total_ms is not None]
    parses = [r.parse_ms for r in valid if r.parse_ms is not None]
    projects = [r.project_render_ms for r in valid if r.project_render_ms is not None]
    verifies = [r.verify_ms for r in valid if r.verify_ms is not None]
    colds = [r.cold_start_ms for r in valid if r.cold_start_ms is not None]
    mems = [r.peak_memory_mib for r in valid if r.peak_memory_mib is not None]

    p95_total = nearest_rank_percentile(totals, 95.0)
    p95_parse = nearest_rank_percentile(parses, 95.0)
    p95_proj = nearest_rank_percentile(projects, 95.0)
    p95_verify = nearest_rank_percentile(verifies, 95.0)
    p95_cold = nearest_rank_percentile(colds, 95.0)
    max_mem = max(mems) if mems else None
    p95_mem = nearest_rank_percentile(mems, 95.0)

    slowest = max(valid, key=lambda r: r.total_ms or -1.0) if valid else None
    missing_metrics: list[str] = []
    if not mems:
        missing_metrics.append("process_peak_memory_mib")
    if expected_memory_metric is None or any(
        run.memory_metric != expected_memory_metric or not _finite_nonnegative_number(run.peak_memory_mib)
        for run in runs
    ):
        if "os_memory_metric" not in missing_metrics:
            missing_metrics.append("os_memory_metric")

    stage_p95 = {
        "parse_ms": p95_parse,
        "project_render_ms": p95_proj,
        "verify_ms": p95_verify,
    }
    dominant_stage = (
        max(
            ((k, v) for k, v in stage_p95.items() if v is not None),
            key=lambda kv: kv[1],
            default=(None, None),
        )[0]
    )

    failure_codes: dict[str, int] = {}
    for code in failed_codes:
        failure_codes[code] = failure_codes.get(code, 0) + 1

    return {
        "format": "traceveil-v2-perf-v1",
        "version": 1,
        "synthetic_only": True,
        "sample_bytes": sample_bytes,
        "machine": {
            "os": platform.system(),
            "release": platform.release(),
            "arch": platform.machine(),
            "python": platform.python_version(),
        },
        "measurement_platform": measurement_platform,
        "memory_metric_expected": expected_memory_metric,
        "attempted_runs": len(runs),
        "valid_runs": len(valid),
        "failed_runs": len(failed),
        "failure_codes": failure_codes,
        "percentile_method": "nearest_rank",
        "p95_cold_start_ms": p95_cold,
        "p95_parse_ms": p95_parse,
        "p95_project_render_ms": p95_proj,
        "p95_verify_ms": p95_verify,
        "p95_total_ms": p95_total,
        "p95_peak_memory_mib": p95_mem,
        "max_peak_memory_mib": max_mem,
        "memory_unit": "MiB",
        "memory_metric": valid[0].memory_metric if valid else "unavailable",
        "missing_metrics": missing_metrics,
        "dominant_stage": dominant_stage,
        "budgets": {
            "p95_total_ms_limit": budget_p95_ms,
            "peak_memory_mib_limit": budget_peak_mib,
            "meets_time_budget": (p95_total is not None and p95_total <= budget_p95_ms),
            "meets_memory_budget": (max_mem is not None and max_mem <= budget_peak_mib),
        },
        "slowest_run": slowest.to_public_dict() if slowest is not None else None,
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
    except (OverflowError, TypeError, ValueError):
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
        or proof.get("sample_bytes") != LOCKED_SAMPLE_BYTES
        or proof.get("sample_sha256") != LOCKED_SAMPLE_COMBINED_SHA256
        or type(semantic) is not dict
        or proof.get("candidate_output_sha256") != semantic.get("candidate_output_sha256")
        or proof.get("audit_report_sha256") != semantic.get("audit_report_sha256")
        or proof.get("prepare_exit_code") != semantic.get("prepare_exit_code")
        or proof.get("audit_exit_code") != semantic.get("audit_exit_code")
    ):
        return False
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
            or execution.get("run_index") != index
            or execution.get("return_code") != 0
            or type(execution.get("stdout_sha256")) is not str
            or re.fullmatch(r"[0-9a-f]{64}", execution["stdout_sha256"]) is None
            or type(execution.get("stdout_payload")) is not str
            or hashlib.sha256(execution["stdout_payload"].encode("utf-8")).hexdigest()
            != execution["stdout_sha256"]
            or execution.get("source_bytes") != LOCKED_SAMPLE_BYTES
            or type(execution.get("source_sha256")) is not str
            or execution.get("source_sha256") != LOCKED_SAMPLE_COMBINED_SHA256
            or type(row) is not dict
        ):
            return False
        try:
            observed = json.loads(execution["stdout_payload"])
        except (TypeError, ValueError, RecursionError):
            return False
        if type(observed) is not dict or any(
            not _strict_equal(observed.get(name), row.get(name))
            for name in (
                "ok", "cold_start_ms", "parse_ms", "project_render_ms", "verify_ms",
                "total_ms", "peak_memory_mib", "memory_metric", "error_code",
            )
        ):
            return False
    try:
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

    metric_names = (
        "cold_start_ms",
        "parse_ms",
        "project_render_ms",
        "verify_ms",
        "total_ms",
        "peak_memory_mib",
    )
    staged_required = metric_names
    expected_os_memory_metric = _expected_memory_metric(measurement_os or platform.system())
    valid: list[PerfSampleRun] = []
    failed: list[PerfSampleRun] = []
    incomplete: list[dict[str, Any]] = []
    missing_metrics: list[str] = []
    missing_os_memory = False
    stage_total_mismatch = False
    failure_codes: dict[str, int] = {}

    for run in runs:
        is_ok = type(run.ok) is bool and run.ok
        if not is_ok:
            failed.append(run)
            code = run.error_code if type(run.error_code) is str and run.error_code else "unknown_failure"
            failure_codes[code] = failure_codes.get(code, 0) + 1

        missing_for_run: list[str] = []
        invalid_for_run: list[str] = []
        for metric_name in metric_names:
            value = getattr(run, metric_name)
            if value is None:
                if measurement_mode == "staged_isolated_subprocess" or metric_name == "total_ms":
                    missing_for_run.append(metric_name)
                continue
            if not _finite_nonnegative_number(value):
                invalid_for_run.append(metric_name)

        if all(getattr(run, name) is not None for name in ("parse_ms", "project_render_ms", "verify_ms", "total_ms")):
            if not _timing_breakdown_matches(
                run.parse_ms, run.project_render_ms, run.verify_ms, run.total_ms
            ):
                invalid_for_run.append("stage_total_mismatch")

        memory_metric = run.memory_metric if type(run.memory_metric) is str else ""
        has_valid_os_memory = expected_os_memory_metric is not None and memory_metric == expected_os_memory_metric
        if measurement_mode == "staged_isolated_subprocess" and not has_valid_os_memory:
            missing_os_memory = True
            missing_for_run.append("memory_metric")
        elif run.peak_memory_mib is not None and not has_valid_os_memory:
            missing_os_memory = True
        elif run.peak_memory_mib is None:
            missing_os_memory = True

        if missing_for_run or invalid_for_run:
            incomplete.append(
                {
                    "run_index": run.run_index,
                    "missing_metrics": sorted(set(missing_for_run)),
                    "invalid_metrics": sorted(set(invalid_for_run)),
                }
            )
            for name in missing_for_run + invalid_for_run:
                if name != "memory_metric" and name not in missing_metrics:
                    missing_metrics.append(name)
            if "stage_total_mismatch" in invalid_for_run:
                stage_total_mismatch = True
        if not is_ok:
            continue
        if not missing_for_run and not invalid_for_run:
            valid.append(run)

    totals = [run.total_ms for run in valid if _finite_nonnegative_number(run.total_ms)]
    parses = [run.parse_ms for run in valid if _finite_nonnegative_number(run.parse_ms)]
    projects = [run.project_render_ms for run in valid if _finite_nonnegative_number(run.project_render_ms)]
    verifies = [run.verify_ms for run in valid if _finite_nonnegative_number(run.verify_ms)]
    colds = [run.cold_start_ms for run in valid if _finite_nonnegative_number(run.cold_start_ms)]
    memories = [run.peak_memory_mib for run in valid if _finite_nonnegative_number(run.peak_memory_mib)]
    p95_total = nearest_rank_percentile(totals, 95.0)
    p95_parse = nearest_rank_percentile(parses, 95.0)
    p95_project = nearest_rank_percentile(projects, 95.0)
    p95_verify = nearest_rank_percentile(verifies, 95.0)
    p95_cold = nearest_rank_percentile(colds, 95.0)
    p95_memory = nearest_rank_percentile(memories, 95.0)
    max_memory = max(memories) if memories else None
    slowest = max(valid, key=lambda run: run.total_ms) if valid else None

    blocking_reasons: list[str] = []

    def block(code: str) -> None:
        if code not in blocking_reasons:
            blocking_reasons.append(code)

    if stage_total_mismatch:
        block("stage_total_mismatch")

    if measurement_mode != "staged_isolated_subprocess":
        block("non_qualifying_measurement_mode")
    if type(sample_bytes) is not int or sample_bytes < expected_sample_bytes:
        block("sample_below_locked_1mib")
    if expected_sample_sha256 is not None and sample_sha256 != expected_sample_sha256:
        block("sample_sha256_mismatch")
    if len(runs) < required_valid_runs or len(valid) < required_valid_runs:
        block("insufficient_valid_runs")
    if failed:
        block("failed_runs_present")
    if incomplete or missing_metrics:
        block("missing_required_metrics")
    if missing_os_memory:
        block("missing_os_memory_metric")
    if p95_total is None or p95_total > budget_p95_ms:
        block("p95_time_budget_exceeded")
    if max_memory is None or max_memory > budget_peak_mib:
        block("peak_memory_budget_exceeded")

    return {
        "format": "traceveil-v2-perf-protocol-v1",
        "version": 1,
        "synthetic_only": True,
        "historical_baseline_note": HISTORICAL_BASELINE_NOTE,
        "machine": _machine_metadata(),
        "measurement_platform": measurement_os or platform.system(),
        "sample_bytes": sample_bytes,
        "sample_sha256": sample_sha256,
        "measurement_mode": measurement_mode,
        "budgets": {
            "p95_total_ms_limit": budget_p95_ms,
            "peak_memory_mib_limit": budget_peak_mib,
        },
        "required_valid_runs": required_valid_runs,
        "timing_boundaries": dict(TIMING_BOUNDARIES),
        "attempted_runs": len(runs),
        "valid_runs": len(valid),
        "failed_runs": len(failed),
        "incomplete_runs": incomplete,
        "missing_metrics": missing_metrics,
        "failure_codes": failure_codes,
        "percentile_method": "nearest_rank",
        "p95_cold_start_ms": p95_cold,
        "p95_parse_ms": p95_parse,
        "p95_project_render_ms": p95_project,
        "p95_verify_ms": p95_verify,
        "p95_total_ms": p95_total,
        "p95_peak_memory_mib": p95_memory,
        "max_peak_memory_mib": max_memory,
        "memory_unit": "MiB",
        "memory_metric": valid[0].memory_metric if valid else "unavailable",
        "slowest_run": slowest.to_public_dict() if slowest is not None else None,
        "meets_formal_target": not blocking_reasons,
        "blocking_reasons": blocking_reasons,
        "raw_runs": [run.to_public_dict() for run in runs],
    }


def verify_perf_protocol_report(
    report_data: Any,
    *,
    required_valid_runs: int = REQUIRED_VALID_RUNS,
    trusted_public_keys: Mapping[str, bytes | str] | None = None,
) -> dict[str, Any]:
    """Validate raw protocol rows and independently recompute the formal verdict."""
    blocking_reasons: list[str] = []
    verification_machine = _machine_metadata()

    def block(code: str) -> None:
        if code not in blocking_reasons:
            blocking_reasons.append(code)

    if type(required_valid_runs) is not int or required_valid_runs != REQUIRED_VALID_RUNS:
        raise ValueError("invalid_required_valid_runs")
    if type(report_data) is not dict and not isinstance(report_data, Mapping):
        return {
            "valid": False,
            "meets_formal_target": False,
            "blocking_reasons": ["invalid_protocol_report"],
            "recomputed": None,
            "verification_machine": verification_machine,
        }

    report = report_data
    allowed_report_fields = {
        "format", "version", "synthetic_only", "historical_baseline_note", "machine",
        "measurement_platform",
        "sample_bytes", "sample_sha256", "measurement_mode", "budgets", "required_valid_runs",
        "timing_boundaries", "attempted_runs", "valid_runs", "failed_runs", "incomplete_runs",
        "missing_metrics", "failure_codes", "percentile_method", "p95_cold_start_ms", "p95_parse_ms",
        "p95_project_render_ms", "p95_verify_ms", "p95_total_ms", "p95_peak_memory_mib",
        "max_peak_memory_mib", "memory_unit", "memory_metric", "slowest_run", "meets_formal_target",
        "blocking_reasons", "raw_runs", "run_execution_proof", "semantic_validation",
        "execution_source_proof", "runs", "external_signature",
    }
    if set(report) - allowed_report_fields:
        block("invalid_protocol_report")
    if (
        report.get("format") != "traceveil-v2-perf-protocol-v1"
        or type(report.get("version")) is not int
        or report.get("version") != 1
        or type(report.get("synthetic_only")) is not bool
    ):
        block("invalid_protocol_report")

    raw_rows = report.get("raw_runs")
    alias_rows = report.get("runs")
    if raw_rows is None and alias_rows is not None:
        raw_rows = alias_rows
    elif raw_rows is not None and alias_rows is not None and not _strict_equal(raw_rows, alias_rows):
        block("raw_runs_mismatch")
    if type(raw_rows) is not list:
        raw_rows = []
        block("raw_runs_missing")
    if len(raw_rows) != required_valid_runs:
        block("insufficient_valid_runs")

    machine = report.get("machine")
    machine_valid = (
        type(machine) is dict
        and all(type(machine.get(name)) is str and machine.get(name) for name in ("os", "release", "arch", "python"))
    )
    measurement_os = report.get("measurement_platform")
    if type(measurement_os) is not str or not measurement_os.strip():
        measurement_os = machine.get("os") if machine_valid else None
        block("invalid_measurement_platform")
    expected_memory_metric = _expected_memory_metric(measurement_os)
    if not machine_valid:
        block("invalid_machine_metadata")
    elif expected_memory_metric is None:
        block("unsupported_measurement_platform")

    run_fields = (
        "run_index",
        "ok",
        "cold_start_ms",
        "parse_ms",
        "project_render_ms",
        "verify_ms",
        "total_ms",
        "peak_memory_mib",
        "memory_metric",
        "error_code",
    )
    metric_fields = (
        "cold_start_ms",
        "parse_ms",
        "project_render_ms",
        "verify_ms",
        "total_ms",
        "peak_memory_mib",
    )
    run_objects: list[PerfSampleRun] = []
    observed_indices: list[Any] = []
    row_shape_invalid = False
    for position, row in enumerate(raw_rows, 1):
        if type(row) is not dict and not isinstance(row, Mapping):
            row_shape_invalid = True
            run_objects.append(
                PerfSampleRun(position, False, None, None, None, None, None, None, "unavailable", "invalid_run_record")
            )
            observed_indices.append(None)
            continue
        observed_indices.append(row.get("run_index"))
        if set(row) != set(run_fields):
            row_shape_invalid = True
        if type(row.get("run_index")) is not int or type(row.get("ok")) is not bool:
            row_shape_invalid = True
        for metric_name in metric_fields:
            if not _finite_nonnegative_number(row.get(metric_name)):
                row_shape_invalid = True
        if all(_finite_nonnegative_number(row.get(name)) for name in ("parse_ms", "project_render_ms", "verify_ms", "total_ms")):
            if not _timing_breakdown_matches(
                row.get("parse_ms"), row.get("project_render_ms"), row.get("verify_ms"), row.get("total_ms")
            ):
                block("stage_total_mismatch")
        if type(row.get("memory_metric")) is not str:
            row_shape_invalid = True
        elif expected_memory_metric is None or row.get("memory_metric") != expected_memory_metric:
            block("missing_os_memory_metric")
        error_code = row.get("error_code")
        if error_code is not None and type(error_code) is not str:
            row_shape_invalid = True
        run_objects.append(
            PerfSampleRun(
                run_index=row.get("run_index"),
                ok=row.get("ok"),
                cold_start_ms=row.get("cold_start_ms"),
                parse_ms=row.get("parse_ms"),
                project_render_ms=row.get("project_render_ms"),
                verify_ms=row.get("verify_ms"),
                total_ms=row.get("total_ms"),
                peak_memory_mib=row.get("peak_memory_mib"),
                memory_metric=row.get("memory_metric"),
                error_code=error_code,
            )
        )
    if row_shape_invalid:
        block("missing_required_metrics")
    if observed_indices != list(range(1, required_valid_runs + 1)):
        block("run_index_sequence_mismatch")

    sample_bytes = report.get("sample_bytes")
    if type(sample_bytes) is not int or sample_bytes < LOCKED_SAMPLE_BYTES:
        block("sample_below_locked_1mib")
    sample_sha256 = report.get("sample_sha256")
    if sample_sha256 != LOCKED_SAMPLE_COMBINED_SHA256:
        block("sample_sha256_mismatch")
    measurement_mode = report.get("measurement_mode")
    if measurement_mode != "staged_isolated_subprocess":
        block("non_qualifying_measurement_mode")

    budgets = report.get("budgets")
    if (
        type(budgets) is not dict
        or not _strict_equal(
            budgets,
            {
                "p95_total_ms_limit": BUDGET_P95_TOTAL_MS,
                "peak_memory_mib_limit": BUDGET_PEAK_MEMORY_MIB,
            },
        )
    ):
        block("budget_metadata_mismatch")
    if report.get("required_valid_runs") != required_valid_runs or type(report.get("required_valid_runs")) is not int:
        block("required_run_count_mismatch")
    if report.get("historical_baseline_note") != HISTORICAL_BASELINE_NOTE:
        block("historical_baseline_mismatch")
    boundaries = report.get("timing_boundaries")
    if not _strict_equal(boundaries, TIMING_BOUNDARIES):
        block("invalid_timing_boundaries")

    report_budget_ok = (
        type(budgets) is dict
        and budgets.get("p95_total_ms_limit") == BUDGET_P95_TOTAL_MS
        and budgets.get("peak_memory_mib_limit") == BUDGET_PEAK_MEMORY_MIB
    )
    recomputed = evaluate_perf_protocol(
        run_objects,
        sample_bytes=sample_bytes if type(sample_bytes) is int else 0,
        sample_sha256=sample_sha256 if type(sample_sha256) is str else None,
        measurement_mode=measurement_mode if type(measurement_mode) is str else "",
        required_valid_runs=required_valid_runs,
        budget_p95_ms=BUDGET_P95_TOTAL_MS,
        budget_peak_mib=BUDGET_PEAK_MEMORY_MIB,
        expected_sample_bytes=LOCKED_SAMPLE_BYTES,
        expected_sample_sha256=LOCKED_SAMPLE_COMBINED_SHA256,
        measurement_os=measurement_os if type(measurement_os) is str else platform.system(),
    )
    for code in recomputed["blocking_reasons"]:
        block(code)
    if not report_budget_ok:
        block("budget_metadata_mismatch")

    semantic = report.get("semantic_validation")
    semantic_fields_valid = (
        type(semantic) is dict
        and set(semantic) == {
            "passed", "prepare_exit_code", "audit_exit_code", "original_match_count",
            "residual_reason", "equivalent", "equivalence_reason_code",
            "source_bytes_sha256", "candidate_output_sha256", "second_candidate_output_sha256",
            "audit_report_sha256",
        }
        and type(semantic.get("passed")) is bool
        and semantic.get("passed") is True
        and type(semantic.get("prepare_exit_code")) is int
        and semantic.get("prepare_exit_code") == 0
        and type(semantic.get("audit_exit_code")) is int
        and semantic.get("audit_exit_code") == 0
        and type(semantic.get("original_match_count")) is int
        and semantic.get("original_match_count") == LOCKED_SAMPLE_504_MATCH_COUNT
        and semantic.get("residual_reason") == "zero_residuals"
        and type(semantic.get("equivalent")) is bool
        and semantic.get("equivalent") is True
        and semantic.get("equivalence_reason_code") == "equivalent"
        and all(
            type(semantic.get(name)) is str and re.fullmatch(r"[0-9a-f]{64}", semantic.get(name, ""))
            for name in (
                "source_bytes_sha256", "candidate_output_sha256",
                "second_candidate_output_sha256", "audit_report_sha256",
            )
        )
    )
    source_proof_valid = _execution_source_proof_valid(report, semantic)
    if not source_proof_valid:
        block("execution_source_unproven")
    elif not semantic_fields_valid:
        block("semantic_validation_failed")

    expected_summary_blockers = list(recomputed["blocking_reasons"])
    if not semantic_fields_valid and source_proof_valid:
        if "semantic_validation_failed" not in expected_summary_blockers:
            expected_summary_blockers.append("semantic_validation_failed")
    if not source_proof_valid:
        if "execution_source_unproven" not in expected_summary_blockers:
            expected_summary_blockers.append("execution_source_unproven")
    expected_summary = {
        "measurement_platform": recomputed["measurement_platform"],
        "attempted_runs": recomputed["attempted_runs"],
        "valid_runs": recomputed["valid_runs"],
        "failed_runs": recomputed["failed_runs"],
        "incomplete_runs": recomputed["incomplete_runs"],
        "missing_metrics": recomputed["missing_metrics"],
        "failure_codes": recomputed["failure_codes"],
        "percentile_method": recomputed["percentile_method"],
        "p95_cold_start_ms": recomputed["p95_cold_start_ms"],
        "p95_parse_ms": recomputed["p95_parse_ms"],
        "p95_project_render_ms": recomputed["p95_project_render_ms"],
        "p95_verify_ms": recomputed["p95_verify_ms"],
        "p95_total_ms": recomputed["p95_total_ms"],
        "p95_peak_memory_mib": recomputed["p95_peak_memory_mib"],
        "max_peak_memory_mib": recomputed["max_peak_memory_mib"],
        "memory_unit": recomputed["memory_unit"],
        "memory_metric": recomputed["memory_metric"],
        "slowest_run": recomputed["slowest_run"],
        "meets_formal_target": recomputed["meets_formal_target"] and semantic_fields_valid and source_proof_valid,
        "blocking_reasons": expected_summary_blockers,
    }
    if any(field_name not in report or not _strict_equal(report.get(field_name), expected_value)
           for field_name, expected_value in expected_summary.items()):
        block("summary_mismatch")
    signature = verify_document_signature(
        report,
        domain_tag="perf_protocol_report_v1",
        trusted_public_keys=trusted_public_keys,
    )
    signature_status = signature["status"]
    if signature_status != "trusted_valid":
        block(signature_status)
    if blocking_reasons:
        recomputed["meets_formal_target"] = False
        recomputed["blocking_reasons"] = list(dict.fromkeys((*recomputed["blocking_reasons"], *blocking_reasons)))
    return {
        "valid": not blocking_reasons,
        "meets_formal_target": bool(recomputed["meets_formal_target"] and not blocking_reasons),
        "signature_status": signature_status,
        "signature_key_id": signature.get("key_id"),
        "blocking_reasons": blocking_reasons,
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


def _candidate_header(candidate: Any) -> Mapping[str, Any] | None:
    header = getattr(candidate, "header", None)
    return header if isinstance(header, Mapping) else None


def _candidate_reason(code: str) -> dict[str, Any]:
    # Never include parser values, alias text, or raw candidate contents here.
    return {"equivalent": False, "reason_code": code}


def compare_outputs_modulo_aliases(
    baseline_report: AuditReport | dict[str, Any],
    baseline_bytes: bytes | None,
    candidate_report: AuditReport | dict[str, Any],
    candidate_bytes: bytes | None,
) -> dict[str, Any]:
    """Compare public reports and candidates while allowing only bijective aliases.

    The comparator is intentionally read-only. It parses candidate bytes but
    never invokes projection, rendering, serialization, or synthetic generators.
    """
    baseline_public = _report_mapping(baseline_report)
    candidate_public = _report_mapping(candidate_report)
    if baseline_public is None or candidate_public is None:
        return _candidate_reason("invalid_report")

    for field_name in _REPORT_COMPARE_FIELDS:
        left_has = field_name in baseline_public
        right_has = field_name in candidate_public
        if not left_has or not right_has:
            return _candidate_reason("report_field_mismatch")
        if not _strict_equal(baseline_public[field_name], candidate_public[field_name]):
            return _candidate_reason("report_field_mismatch")

    left_query = "query_summary" in baseline_public
    right_query = "query_summary" in candidate_public
    if left_query != right_query or (
        left_query and not _strict_equal(baseline_public["query_summary"], candidate_public["query_summary"])
    ):
        return _candidate_reason("report_field_mismatch")

    if "issues" not in baseline_public or "issues" not in candidate_public:
        return _candidate_reason("invalid_report_issues")
    left_issues = baseline_public["issues"]
    right_issues = candidate_public["issues"]
    if not isinstance(left_issues, (list, tuple)) or not isinstance(right_issues, (list, tuple)):
        return _candidate_reason("invalid_report_issues")
    try:
        left_signatures = sorted(_issue_signature(issue) for issue in left_issues)
        right_signatures = sorted(_issue_signature(issue) for issue in right_issues)
    except (TypeError, ValueError, OverflowError):
        return _candidate_reason("invalid_report_issues")
    if left_signatures != right_signatures:
        return _candidate_reason("report_issues_mismatch")

    if (baseline_bytes is None) != (candidate_bytes is None):
        return _candidate_reason("candidate_bytes_presence_mismatch")
    if baseline_bytes is None:
        return {"equivalent": True, "reason_code": "equivalent"}
    if type(baseline_bytes) is not bytes or type(candidate_bytes) is not bytes:
        return _candidate_reason("invalid_candidate_bytes")

    left = parse_external_candidate(baseline_bytes)
    right = parse_external_candidate(candidate_bytes)
    if left.status.value != "pass" or right.status.value != "pass":
        return _candidate_reason("candidate_parse_mismatch")
    left_format = getattr(left.envelope_format, "value", left.envelope_format)
    right_format = getattr(right.envelope_format, "value", right.envelope_format)
    if left_format != right_format:
        return _candidate_reason("candidate_structure_mismatch")
    left_header = _candidate_header(left)
    right_header = _candidate_header(right)
    if left_header is None or right_header is None:
        return _candidate_reason("candidate_structure_mismatch")
    if not _strict_equal(dict(left_header), dict(right_header)):
        return _candidate_reason("candidate_header_mismatch")
    if len(left.records) != len(right.records):
        return _candidate_reason("candidate_structure_mismatch")

    namespace_forward: dict[str, dict[Any, Any]] = {}
    namespace_reverse: dict[str, dict[Any, Any]] = {}

    def compare_alias(namespace: str, before: Any, after: Any) -> bool:
        if before in _ALIAS_FIXED_VALUES or after in _ALIAS_FIXED_VALUES:
            return _strict_equal(before, after)
        if type(before) is not str or type(after) is not str:
            return _strict_equal(before, after)
        forward = namespace_forward.setdefault(namespace, {})
        reverse = namespace_reverse.setdefault(namespace, {})
        if before in forward and forward[before] != after:
            return False
        if after in reverse and reverse[after] != before:
            return False
        forward[before] = after
        reverse[after] = before
        return True

    for left_record, right_record in zip(left.records, right.records):
        if (left_record.source, left_record.record, left_record.kind) != (
            right_record.source,
            right_record.record,
            right_record.kind,
        ):
            return _candidate_reason("candidate_structure_mismatch")
        left_fields = left_record.fields
        right_fields = right_record.fields
        if set(left_fields) != set(right_fields):
            return _candidate_reason("candidate_field_set_mismatch")
        for name in left_fields:
            before = left_fields[name]
            after = right_fields[name]
            if name == "request":
                if not compare_alias("request", before, after):
                    return _candidate_reason("request_alias_mismatch")
            elif name == "file_id":
                if not compare_alias("file", before, after):
                    return _candidate_reason("file_alias_mismatch")
            elif name in {"host", "user", "email", "ip"}:
                if not compare_alias(name, before, after):
                    return _candidate_reason(f"{name}_alias_mismatch")
            elif name == "file":
                before_is_alias = "file_id" in left_fields and _strict_equal(before, left_fields["file_id"])
                after_is_alias = "file_id" in right_fields and _strict_equal(after, right_fields["file_id"])
                if before_is_alias != after_is_alias:
                    return _candidate_reason("file_alias_mismatch")
                if before_is_alias:
                    if not compare_alias("file", before, after):
                        return _candidate_reason("file_alias_mismatch")
                elif not _strict_equal(before, after):
                    return _candidate_reason("literal_field_mismatch")
            elif name in _DIAGNOSTIC_FIELDS or name not in _ALIAS_FIELDS:
                if not _strict_equal(before, after):
                    return _candidate_reason("diagnostic_field_mismatch" if name in _DIAGNOSTIC_FIELDS else "literal_field_mismatch")

    return {"equivalent": True, "reason_code": "equivalent"}
