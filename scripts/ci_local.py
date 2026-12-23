#!/usr/bin/env python3
"""Run compatibility tests or full discovery, the offline demo, dev bench and CLI smoke."""

from __future__ import annotations

import argparse
from collections.abc import Callable
from contextlib import redirect_stdout
import json
import os
from pathlib import Path
import platform
import subprocess
import sys
import tempfile
from typing import Any
import unittest

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))
if str(REPO_ROOT / "src") not in sys.path:
    sys.path.insert(0, str(REPO_ROOT / "src"))

from traceveil.v2.report_contract import ReportContractError, validate_v2_report
from tools.bench_quality import dev_bench_failure_reasons

MATRIX_OS = ("ubuntu-latest", "windows-latest")
MATRIX_PYTHON = ("3.11", "3.13")
LEGACY_TESTS = ("test_core", "test_cli", "test_v2_01_03_compat")
Runner = Callable[..., tuple[int, str, str]]


class _CountingResult(unittest.TextTestResult):
    # Fixture errors and failed/skipped subtests are events, not started test
    # methods. Subtracting their counts from testsRun loses genuine successes.
    passed = 0

    def addSuccess(self, test: unittest.TestCase) -> None:
        super().addSuccess(test)
        self.passed += 1

    def counts(self) -> dict[str, int]:
        return {
            "tests_run": self.testsRun,
            "tests_passed": self.passed,
            "tests_failed": len(self.failures),
            "tests_errors": len(self.errors),
            "tests_skipped": len(self.skipped),
            "expected_failures": len(self.expectedFailures),
            "unexpected_successes": len(self.unexpectedSuccesses),
        }


def _run_unittest(full: bool) -> int:
    """Run in an isolated process. Only machine-readable counts go to stdout."""
    with redirect_stdout(sys.stderr):
        loader = unittest.TestLoader()
        suite = loader.discover("tests") if full else loader.loadTestsFromNames(LEGACY_TESTS)
        result = unittest.TextTestRunner(verbosity=0, resultclass=_CountingResult).run(suite)
    print(json.dumps(result.counts()))
    return 0 if result.testsRun and result.wasSuccessful() else 1


def _default_substep_runner(cmd: list[str], *, cwd: Path, env: dict[str, str]) -> tuple[int, str, str]:
    proc = subprocess.run(
        cmd,
        cwd=cwd,
        env=env,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=1500 if "--full" in cmd else 90,
    )
    if "unittest" in cmd and (proc.returncode or "--full" in cmd):
        sys.stderr.write(proc.stderr)
    return proc.returncode, proc.stdout, proc.stderr


def _matrix_cell(environment: dict[str, str], python_version: str) -> str | None:
    if environment.get("GITHUB_ACTIONS") != "true":
        return None
    label = environment.get("TRACEVEIL_MATRIX_OS", "")
    expected_os = {"ubuntu-latest": "Linux", "windows-latest": "Windows"}.get(label)
    if expected_os != platform.system() or expected_os != environment.get("RUNNER_OS"):
        return None
    if python_version not in MATRIX_PYTHON or python_version != environment.get("TRACEVEIL_MATRIX_PYTHON"):
        return None
    return f"{label}:py{python_version}"


def _check_tests(step: dict[str, Any], counts: Any) -> str:
    keys = (
        "tests_run", "tests_passed", "tests_failed", "tests_errors", "tests_skipped",
        "expected_failures", "unexpected_successes",
    )
    if type(counts) is not dict or any(type(counts.get(k)) is not int or counts[k] < 0 for k in keys):
        return "invalid_test_summary"
    if counts["tests_passed"] > counts["tests_run"]:
        return "invalid_test_summary"
    step.update({key: counts[key] for key in keys})
    if counts["tests_failed"] or counts["tests_errors"] or counts["unexpected_successes"]:
        return "test_failures_reported"
    if not counts["tests_run"]:
        return "zero_tests_discovered"
    if not counts["tests_passed"]:
        return "no_tests_passed"
    return "ok"


def _check_output(step: dict[str, Any], output: str) -> str:
    name = step["step"]
    try:
        document = json.loads(output)
    except ValueError:
        document = None
    if name == "bundled_demo":
        if type(document) is not dict:
            return "demo_invalid_json"
        return "ok" if document.get("status") == "PASS" else "demo_not_pass"
    if name == "v2_dev_bench":
        failures = ("invalid_bench_json",) if document is None else dev_bench_failure_reasons(document)
        if failures:
            step["failure_reasons"] = list(failures)
            return "benchmark_metrics_failed"
        return "ok"
    if name in ("smoke_prepare", "smoke_audit"):
        expected_mode = "prepare" if name == "smoke_prepare" else "audit"
        if type(document) is not dict:
            return "smoke_invalid_report"
        try:
            validate_v2_report(document)
        except ReportContractError:
            return "smoke_invalid_report"
        if document.get("mode") != expected_mode:
            return "smoke_wrong_mode"
        if type(document.get("exit_code")) is not int or document["exit_code"] != 0:
            return "smoke_not_pass"
        return "ok"
    return _check_tests(step, document)


def run_ci_local(
    *,
    repo_root: Path = REPO_ROOT,
    runner: Runner = _default_substep_runner,
    summary_out: Path | None = None,
    full: bool = False,
) -> tuple[int, dict[str, Any]]:
    """Run one regression suite, then independent demo, benchmark and CLI checks."""
    repo_root = repo_root.resolve()
    env = dict(
        os.environ,
        PYTHONPATH=os.pathsep.join(str(repo_root / path) for path in ("src", "tests")),
        PYTHONDONTWRITEBYTECODE="1",
        PYTHONIOENCODING="utf-8",
        PYTHONUTF8="1",
    )
    steps: list[dict[str, Any]] = []

    def execute(name: str, cmd: list[str], cwd: Path = repo_root) -> bool:
        step: dict[str, Any] = {"step": name}
        try:
            rc, output, _ = runner(cmd, cwd=cwd, env=env)
        except subprocess.TimeoutExpired:
            rc, reason = None, "timeout"
        else:
            reason = _check_output(step, output)
            if rc and reason not in ("zero_tests_discovered", "test_failures_reported"):
                reason = f"nonzero_exit_{rc}"
        step.update(ok=reason == "ok", returncode=rc, reason=reason)
        steps.append(step)
        return step["ok"]

    tests = [sys.executable, str(Path(__file__).resolve()), "unittest"]
    if full:
        tests.append("--full")
    execute("full_regression" if full else "legacy_regression", tests)
    cli = [sys.executable, "-m", "traceveil"]
    execute("bundled_demo", [*cli, "demo", "--json"])
    execute("v2_dev_bench", [*cli, "bench", "--suite", "dev"])

    sample = repo_root / "src/traceveil/v2/data/case504"
    sources = [
        "--source", str(sample / "gateway.jsonl"),
        "--source", str(sample / "app.jsonl"),
        "--kind", "request-jsonl",
    ]
    with tempfile.TemporaryDirectory() as tmp:
        work = Path(tmp)
        candidate = str(work / "smoke.md")
        prepare = [*cli, "prepare", *sources, "--format", "markdown", "--out", candidate]
        if execute("smoke_prepare", prepare, work):
            if not Path(candidate).is_file():
                steps[-1].update(ok=False, reason="smoke_candidate_missing")
            else:
                audit = [
                    *cli, "audit", *sources, "--candidate", candidate,
                    "--profile", "request",
                ]
                execute("smoke_audit", audit, work)

    passed = all(step["ok"] for step in steps)
    current_py = f"{sys.version_info.major}.{sys.version_info.minor}"
    cell = _matrix_cell(env, current_py)
    verified = [cell] if cell and full and passed else []
    all_cells = [f"{label}:py{py}" for label in MATRIX_OS for py in MATRIX_PYTHON]
    summary = {
        "format": "traceveil-v2-ci-summary-v1",
        "version": 1,
        "synthetic_only": True,
        "passed": passed,
        "actual_platform": f"{platform.platform()} / Python {platform.python_version()}",
        "local_cell": cell,
        "verified_local_cells": verified,
        "unverified_cells": [entry for entry in all_cells if entry not in verified],
        "remote_ci_status": "current_job_only" if cell else "unverified_not_triggered",
        "steps": steps,
    }
    if summary_out is not None:
        summary_out.write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8", newline="\n")
    return (0 if passed else 1), summary


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="ci_local", description=__doc__)
    parser.add_argument("action", nargs="?", choices=("unittest",), help=argparse.SUPPRESS)
    parser.add_argument("--full", action="store_true", help="Discover all tests instead of the compatibility subset.")
    parser.add_argument("--summary-out", type=Path, help="Write the CI summary as JSON.")
    args = parser.parse_args(argv)
    if args.action == "unittest":
        return _run_unittest(args.full)
    rc, summary = run_ci_local(summary_out=args.summary_out, full=args.full)
    print(json.dumps(summary, indent=2))
    return rc


if __name__ == "__main__":
    raise SystemExit(main())
