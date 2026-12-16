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
import json
import math
import os
from pathlib import Path
import platform
import subprocess
import sys
import tempfile
import time
from typing import Any, Sequence

from .adapter_jsonl import adapt_jsonl_source
from .contracts import EnvelopeFormat, InputKind
from .ingest import file_input, paste_input, read_sources
from .project import project_sources
from .render import render_projection
from .service import audit_candidate, prepare_candidate

TARGET_SAMPLE_BYTES = 1024 * 1024  # 1 MiB
BUDGET_P95_TOTAL_MS = 2000.0
BUDGET_PEAK_MEMORY_MIB = 200.0
REQUIRED_VALID_RUNS = 30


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
    for src in sources:
        adapt_jsonl_source(src)
    t1 = time.perf_counter()

    # Stage 2: project + render
    proj = project_sources(sources, allowed_basenames={"client.py"})
    rendered = render_projection(proj, envelope_format=EnvelopeFormat.JSONL)
    t2 = time.perf_counter()

    # Stage 3: independent verify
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
    }


def _run_one_isolated_subprocess(
    run_index: int,
    gw_path: Path,
    app_path: Path,
    *,
    project_src: Path,
    timeout: int = 60,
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
        return PerfSampleRun(run_index, False, None, None, None, None, None, None, "unavailable", "timeout")

    if proc.returncode != 0:
        return PerfSampleRun(
            run_index, False, None, None, None, None, None, None, "unavailable", f"subprocess_exit_{proc.returncode}"
        )
    try:
        data = json.loads(proc.stdout)
    except ValueError:
        return PerfSampleRun(run_index, False, None, None, None, None, None, None, "unavailable", "invalid_json")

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
    valid = [r for r in runs if r.ok and r.total_ms is not None]
    failed = [r for r in runs if not r.ok or r.total_ms is None]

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
    for f in failed:
        code = f.error_code or "unknown_failure"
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
            _run_one_isolated_subprocess(i, gw_path, app_path, project_src=src_root)
            for i in range(1, valid_target + 1)
        ]
    return summarize_perf_runs(runs, sample_bytes=actual_bytes)
