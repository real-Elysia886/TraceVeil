#!/usr/bin/env python3
"""Local executable equivalent of the Windows/Linux x Python 3.11/3.13 CI job (V2-04-08).

Runs strictly offline on synthetic data only (never reads real credentials,
official frozen splits, or release keys):
  1. Legacy 0.1.0 + compatibility unit tests (fails if 0 tests discovered)
  2. Offline bundled 504 demo check (`traceveil demo --json`)
  3. V2 dev synthetic benchmark (`traceveil bench --suite dev`)
  4. Fresh temp-dir CLI `prepare -> audit` smoke test

Fails non-zero on ANY non-zero substep or zero-test discovery, and explicitly
separates verified local platform from unverified remote/other-OS matrix cells.
"""

from __future__ import annotations

import argparse
from collections.abc import Callable
import json
import os
from pathlib import Path
import platform
import re
import subprocess
import sys
import tempfile
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[1]
CASE504_DIR = REPO_ROOT / "src" / "traceveil" / "v2" / "data" / "case504"
_RAN_TESTS_RE = re.compile(r"Ran\s+(\d+)\s+tests?")

MATRIX_OS: tuple[str, ...] = ("ubuntu-latest", "windows-latest")
MATRIX_PYTHON: tuple[str, ...] = ("3.11", "3.13")


def _default_substep_runner(
    cmd: list[str],
    *,
    cwd: Path,
    env: dict[str, str],
) -> tuple[int, str, str]:
    proc = subprocess.run(
        cmd,
        cwd=cwd,
        env=env,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=90,
    )
    return proc.returncode, proc.stdout, proc.stderr


def _parse_test_count(output: str) -> int:
    matches = _RAN_TESTS_RE.findall(output)
    if not matches:
        return 0
    return sum(int(m) for m in matches)


def run_ci_local(
    *,
    repo_root: Path = REPO_ROOT,
    runner: Callable[..., tuple[int, str, str]] = _default_substep_runner,
    summary_out: Path | None = None,
) -> tuple[int, dict[str, Any]]:
    """Run all four CI substeps and return (exit_code, synthetic_summary_dict)."""
    env = dict(os.environ)
    env["PYTHONPATH"] = f"{repo_root / 'src'}{os.pathsep}{repo_root / 'tests'}"
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    env["PYTHONIOENCODING"] = "utf-8"
    env["PYTHONUTF8"] = "1"

    steps_report: list[dict[str, Any]] = []
    overall_ok = True

    def _exec(name: str, cmd: list[str], *, cwd: Path, require_tests: bool = False) -> tuple[int, str, str]:
        nonlocal overall_ok
        rc, out, err = runner(cmd, cwd=cwd, env=env)
        test_count = _parse_test_count(out + "\n" + err) if require_tests else None
        step_ok = rc == 0
        reason = "ok"
        if rc != 0:
            reason = f"nonzero_exit_{rc}"
            step_ok = False
        elif require_tests and (test_count is None or test_count <= 0):
            reason = "zero_tests_discovered"
            step_ok = False
        if not step_ok:
            overall_ok = False
        entry: dict[str, Any] = {
            "step": name,
            "ok": step_ok,
            "returncode": rc,
            "reason": reason,
        }
        if require_tests:
            entry["tests_run"] = test_count or 0
        steps_report.append(entry)
        return rc, out, err

    # 1. Legacy 0.1.0 + compatibility tests (MUST execute > 0 tests!).
    _exec(
        "legacy_regression",
        [sys.executable, "-m", "unittest", "test_core", "test_cli", "test_v2_01_03_compat", "-q"],
        cwd=repo_root,
        require_tests=True,
    )

    # 2. Offline bundled 504 demo check.
    rc_demo, out_demo, _ = _exec(
        "bundled_demo",
        [sys.executable, "-m", "traceveil", "demo", "--json"],
        cwd=repo_root,
    )
    if rc_demo == 0:
        try:
            demo_doc = json.loads(out_demo)
            if demo_doc.get("status") != "PASS":
                overall_ok = False
                steps_report[-1]["ok"] = False
                steps_report[-1]["reason"] = "demo_not_pass"
        except ValueError:
            overall_ok = False
            steps_report[-1]["ok"] = False
            steps_report[-1]["reason"] = "demo_invalid_json"

    # 3. V2 dev synthetic benchmark (strictly dev split, never touches frozen!).
    _exec(
        "v2_dev_bench",
        [sys.executable, "-m", "traceveil", "bench", "--suite", "dev"],
        cwd=repo_root,
    )

    # 4. Fresh temp-dir CLI prepare -> audit smoke test.
    with tempfile.TemporaryDirectory() as tmp:
        tmp_dir = Path(tmp)
        gw = repo_root / "src" / "traceveil" / "v2" / "data" / "case504" / "gateway.jsonl"
        app = repo_root / "src" / "traceveil" / "v2" / "data" / "case504" / "app.jsonl"
        out_md = tmp_dir / "smoke.md"
        rc_prep, _, _ = _exec(
            "smoke_prepare",
            [
                sys.executable,
                "-m",
                "traceveil",
                "prepare",
                "--source",
                str(gw),
                "--source",
                str(app),
                "--kind",
                "request-jsonl",
                "--format",
                "markdown",
                "--out",
                str(out_md),
            ],
            cwd=tmp_dir,
        )
        if rc_prep == 0:
            _exec(
                "smoke_audit",
                [
                    sys.executable,
                    "-m",
                    "traceveil",
                    "audit",
                    "--source",
                    str(gw),
                    "--source",
                    str(app),
                    "--kind",
                    "request-jsonl",
                    "--candidate",
                    str(out_md),
                    "--profile",
                    "request",
                ],
                cwd=tmp_dir,
            )

    current_os = "windows-latest" if sys.platform == "win32" else ("ubuntu-latest" if sys.platform.startswith("linux") else platform.system().lower())
    current_py = f"{sys.version_info.major}.{sys.version_info.minor}"
    local_cell = f"{current_os}:py{current_py}"
    all_cells = [f"{os_name}:py{py_ver}" for os_name in MATRIX_OS for py_ver in MATRIX_PYTHON]
    unverified_cells = [c for c in all_cells if c != local_cell]

    summary: dict[str, Any] = {
        "format": "traceveil-v2-ci-summary-v1",
        "version": 1,
        "synthetic_only": True,
        "passed": overall_ok,
        "local_cell": local_cell,
        "verified_local_cells": [local_cell] if overall_ok else [],
        "unverified_cells": unverified_cells,
        "remote_ci_status": "unverified_not_triggered",
        "steps": steps_report,
    }

    if summary_out is not None:
        summary_out.write_text(json.dumps(summary, ensure_ascii=True, indent=2) + "\n", encoding="utf-8", newline="\n")

    return (0 if overall_ok else 1), summary


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="ci_local")
    parser.add_argument("--summary-out", help="Optional path to write synthetic CI summary JSON.")
    args = parser.parse_args(argv)
    out_path = Path(args.summary_out) if args.summary_out else None
    rc, summary = run_ci_local(summary_out=out_path)
    sys.stdout.write(json.dumps(summary, ensure_ascii=True, indent=2) + "\n")
    return rc


if __name__ == "__main__":
    raise SystemExit(main())
