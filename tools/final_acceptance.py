"""End-to-end clean-copy acceptance replay and Round-1 handoff verifier (V2-09-03).

Design invariants:
- Replays legacy 0.1.0 CLI, offline demo, both core tasks (request JSONL and
  Python traceback prepare -> independent audit + tamper negative check),
  unknown third-party review (exit 3), offline dev benchmark (A-E), and
  package audit (V2-08-02) from an isolated clean local copy outside the
  author directory.
- Explicitly fails when any required delivery artifact is missing.
- Reports factual version, verified vs unverified platforms, remaining risks,
  evidence gaps, owner-only external items, and reproducible commands.
- NEVER commits, pushes, signs, uploads, or triggers any external publish.
"""

from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import platform
import shutil
import subprocess
import sys
import tempfile
import time
from typing import Any, Sequence

from tools.bench_quality import dev_bench_failure_reasons

ACCEPTANCE_FORMAT = "traceveil-v2-final-acceptance-v1"
DECLARED_VERSION = "0.1.0"
_SUBPROCESS_TIMEOUT = 150
_DEV_BENCH_ARGS = ("bench", "--suite", "dev", "--seed", "20261216")

REQUIRED_DELIVERY_ARTIFACTS: tuple[str, ...] = (
    "pyproject.toml",
    "README.md",
    "LICENSE",
    "schemas/sysmon.json",
    "examples/sysmon.before.jsonl",
    "scripts/v2_tasks.py",
    "scripts/ci_local.py",
    "scripts/build_windows_desktop.py",
    "src/traceveil/cli.py",
    "src/traceveil/v2/service.py",
    "tools/desktop_build.py",
    "tools/bench_quality.py",
    "tools/wheel_check.py",
    "tools/package_audit.py",
    "src/traceveil/v2/desktop_bundle.py",
    "src/traceveil/v2/bench_runner.py",
    "tools/repro_catalog.py",
    "tools/final_acceptance.py",
    "docs/v2/report-contract-v1.zh-CN.md",
    "docs/v2/local-install-candidate.zh-CN.md",
    "docs/v2/windows-desktop-packaging.zh-CN.md",
    "docs/v2/handoff-v2-round1.zh-CN.md",
)

_IGNORED_COPY_DIRS = frozenset(
    {
        ".git",
        ".concord",
        "__pycache__",
        ".pytest_cache",
        ".mypy_cache",
        ".agents",
        ".codex",
        ".cursor",
        ".cline",
        ".kiro",
        "artifacts",
        "collaboration",
        "build",
        "dist",
    }
)
_IGNORED_DOC_FILES = frozenset({"launcher.zh-CN.md", "dual.zh-CN.md", "start.zh-CN.md"})

_SYNTHETIC_TRACEBACK = (
    "Traceback (most recent call last):\n"
    '  File "/home/demo_dev/service/payments.py", line 42, in charge\n'
    "    raise TimeoutError('upstream gateway timed out for auth_token=SYNTH_TB_SECRET_991122334455')\n"
    "TimeoutError: upstream gateway timed out for auth_token=SYNTH_TB_SECRET_991122334455\n"
)


def stage_clean_acceptance_copy(source_root: Path | str, destination: Path | str) -> Path:
    """Create a clean deliverable copy excluding VCS, caches, and internal briefs."""
    src = Path(source_root).resolve()
    dst = Path(destination).resolve()
    dst.mkdir(parents=True, exist_ok=True)

    for top_file in ("pyproject.toml", "README.md", "LICENSE"):
        if (src / top_file).is_file():
            shutil.copy2(src / top_file, dst / top_file)

    for folder in ("src", "schemas", "examples", "scripts", "tools", "docs"):
        src_folder = src / folder
        if not src_folder.is_dir():
            continue

        def _ignore(dirpath: str, names: list[str]) -> set[str]:
            ignored: set[str] = set()
            is_docs_v2 = Path(dirpath).name == "v2" and Path(dirpath).parent.name == "docs"
            for name in names:
                if name in _IGNORED_COPY_DIRS or name.endswith(".pyc") or name.endswith(".egg-info"):
                    ignored.add(name)
                elif is_docs_v2 and name in _IGNORED_DOC_FILES:
                    ignored.add(name)
            return ignored

        shutil.copytree(src_folder, dst / folder, ignore=_ignore, dirs_exist_ok=True)

    return dst


def _clean_env(copy_root: Path) -> dict[str, str]:
    env = dict(os.environ)
    for key in ("PYTHONHOME", "VIRTUAL_ENV", "PIP_INDEX_URL", "PIP_EXTRA_INDEX_URL"):
        env.pop(key, None)
    env["PYTHONPATH"] = str((copy_root / "src").resolve())
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    env["PYTHONIOENCODING"] = "utf-8"
    env["PIP_NO_INDEX"] = "1"
    return env


def _run_cli(
    args: Sequence[str],
    *,
    cwd: Path,
    env: dict[str, str],
) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, "-m", *args],
        cwd=cwd,
        env=env,
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=_SUBPROCESS_TIMEOUT,
        check=False,
    )


def _as_dict(value: Any) -> dict[str, Any]:
    return value if isinstance(value, dict) else {}


def _read_report(proc: subprocess.CompletedProcess[str]) -> dict[str, Any]:
    try:
        return _as_dict(json.loads(proc.stdout))
    except ValueError:
        return {}


def _check(
    actual: int, *, expected: int = 0, valid: bool = True, **details: Any,
) -> dict[str, Any]:
    return {
        "passed": actual == expected and valid,
        "expected_exit_code": expected,
        "actual_exit_code": actual,
        **details,
    }


class _Replay:
    """Read fixtures from the copy and keep every generated candidate in the work directory."""

    def __init__(self, root: Path, work: Path) -> None:
        self.root = root
        self.work = work
        self.env = _clean_env(root)
        case = root / "src/traceveil/v2/data/case504"
        self.request_args = (
            "--source", case / "gateway.jsonl", "--source", case / "app.jsonl",
            "--kind", "request-jsonl",
        )

    def _cli(self, *args: str | Path) -> subprocess.CompletedProcess[str]:
        return _run_cli(["traceveil", *map(str, args)], cwd=self.work, env=self.env)

    def legacy(self) -> dict[str, Any]:
        examples = self.root / "examples"
        before = examples / "sysmon.before.jsonl"
        schema = self.root / "schemas/sysmon.json"
        output = self.work / "sysmon.after.jsonl"
        transform = self._cli("transform", before, "--schema", schema, "--output", output)
        valid = self._cli("verify", before, examples / "sysmon.valid.jsonl", "--schema", schema)
        leak = self._cli("verify", before, examples / "sysmon.text-leak.jsonl", "--schema", schema)
        valid_count = _read_report(valid).get("issue_count")
        leak_count = _read_report(leak).get("issue_count")
        return _check(
            transform.returncode or valid.returncode,
            valid=(
                output.is_file() and output.stat().st_size > 0
                and type(valid_count) is int and valid_count == 0
                and leak.returncode == 1 and type(leak_count) is int and leak_count > 0
            ),
            valid_issue_count=valid_count,
            leak_expected_exit_code=1,
            leak_actual_exit_code=leak.returncode,
        )

    def demo(self) -> dict[str, Any]:
        proc = self._cli("demo", "--json")
        status = _read_report(proc).get("status")
        return _check(proc.returncode, valid=status == "PASS", status=status)

    def _audit(self, sources: Sequence[str | Path], candidate: Path) -> tuple[int, bool]:
        proc = self._cli("audit", *sources, "--candidate", candidate)
        report = _read_report(proc)
        # An exception can also exit 1. Require evidence of an actual audit decision.
        valid = (
            report.get("format") == "traceveil-v2-report-v1"
            and type(report.get("exit_code")) is int
            and report["exit_code"] == proc.returncode
        )
        return proc.returncode, valid

    def _prepare_and_audit(self, sources: Sequence[str | Path], output: Path) -> tuple[int, bool]:
        prep = self._cli("prepare", *sources, "--format", "markdown", "--out", output)
        code, valid = self._audit(sources, output)
        return prep.returncode or code, valid and output.is_file()

    def request(self) -> dict[str, Any]:
        output = self.work / "req_candidate.md"
        code, valid = self._prepare_and_audit(self.request_args, output)
        tampered = self.work / "req_tampered.md"
        if output.is_file():
            tampered.write_bytes(output.read_bytes() + b"\nDEMO_ONLY_NOT_A_CREDENTIAL\n")
        tamper_code, tamper_valid = self._audit(self.request_args, tampered)
        return _check(
            code, valid=valid and tamper_valid and tamper_code == 1,
            tamper_expected_exit_code=1, tamper_actual_exit_code=tamper_code,
        )

    def traceback(self) -> dict[str, Any]:
        source = self.work / "synthetic_tb.txt"
        source.write_text(_SYNTHETIC_TRACEBACK, encoding="utf-8", newline="\n")
        output = self.work / "tb_candidate.md"
        code, valid = self._prepare_and_audit(("--source", source, "--kind", "python-traceback"), output)
        payload = output.read_bytes() if output.is_file() else b""
        clean = (
            bool(payload) and b"SYNTH_TB_SECRET_991122334455" not in payload
            and b"/home/demo_dev/service/payments.py" not in payload
        )
        return _check(code, valid=valid and clean, secret_and_path_removed=clean)

    def unknown_review(self) -> dict[str, Any]:
        candidate = self.work / "third_party.txt"
        candidate.write_text("Synthetic third-party sanitized note without envelope.\n", encoding="utf-8")
        code, valid = self._audit(self.request_args, candidate)
        return _check(code, expected=3, valid=valid)

    def bench_dev(self) -> dict[str, Any]:
        proc = self._cli(*_DEV_BENCH_ARGS)
        report = _read_report(proc)
        overall = _as_dict(_as_dict(report.get("group_e")).get("overall"))
        return _check(
            proc.returncode, valid=not dev_bench_failure_reasons(report),
            frozen_accessed=_as_dict(report.get("corpus")).get("frozen_accessed"),
            paired_cd_missed_faults=_as_dict(report.get("paired_cd")).get("missed_faults"),
            group_e_summary={key: overall.get(key) for key in (
                "supported_completion_rate", "any_residual_rate",
                "cases_with_any_residual", "query_exact_match_rate",
            )},
        )

    def package_audit(self) -> dict[str, Any]:
        # The repository-only tools package is available from the copy root.
        proc = _run_cli(["tools.package_audit", str(self.root)], cwd=self.root, env=self.env)
        report = _read_report(proc)
        return _check(
            proc.returncode,
            valid=(
                report.get("status") == "pass"
                and report.get("runtime_dependencies") == []
                and report.get("rebuild_logical_differences") == []
                and report.get("installed_from_isolated_environment") is True
                and report.get("existing_output_preserved") is True
            ),
            candidate_sha256=report.get("candidate_sha256"),
            source_manifest_sha256=report.get("source_manifest_sha256"),
        )


def _execute_checks(
    copy_root: Path,
    *,
    include_package_audit: bool,
) -> dict[str, dict[str, Any]]:
    missing = [rel for rel in REQUIRED_DELIVERY_ARTIFACTS if not (copy_root / rel).is_file()]
    checks = {
        "required_artifacts": {
            "passed": not missing,
            "required_count": len(REQUIRED_DELIVERY_ARTIFACTS),
            "missing_artifacts": missing,
        }
    }
    if missing:
        return checks

    with tempfile.TemporaryDirectory(prefix="traceveil-accept-work-") as work:
        replay = _Replay(copy_root, Path(work).resolve())
        checks["legacy_0_1_0"] = replay.legacy()
        checks["demo_offline"] = replay.demo()
        checks["core_task_request_prepare_audit"] = replay.request()
        checks["core_task_traceback_prepare_audit"] = replay.traceback()
        checks["independent_audit_unknown_review"] = replay.unknown_review()
        checks["bench_dev"] = replay.bench_dev()
        if include_package_audit:
            checks["package_audit"] = replay.package_audit()
    return checks


def _platforms(passed: bool) -> tuple[list[str], list[str]]:
    system = platform.system() or "Unknown"
    current = "macOS" if system == "Darwin" else system
    python_version = platform.python_version()
    targets = ["Windows", "Linux", "macOS"]
    if current not in targets:
        targets.append(current)
    if not passed:
        return [], [*targets, "Python versions outside this run"]
    return (
        [f"{current} / Python {python_version}"],
        [p for p in targets if p != current] + ["Python versions outside this run"],
    )


def _reproducible_commands(include_package_audit: bool) -> list[str]:
    replay = "python -m tools.final_acceptance"
    commands = [
        replay if include_package_audit else replay + " --skip-package-audit",
        "python -m traceveil demo --json",
        "python -m traceveil " + " ".join(_DEV_BENCH_ARGS),
    ]
    if include_package_audit:
        commands.append("python -m tools.package_audit .")
    return commands


def run_final_acceptance(
    repo_root: Path | str,
    *,
    include_package_audit: bool = True,
    run_in_clean_copy: bool = True,
) -> dict[str, Any]:
    """Run full clean-copy acceptance replay and assemble the Round-1 handoff report."""
    started = time.perf_counter()
    source = Path(repo_root).resolve()

    if run_in_clean_copy:
        with tempfile.TemporaryDirectory(prefix="traceveil-final-clean-copy-") as tmp_raw:
            staged = stage_clean_acceptance_copy(source, Path(tmp_raw) / "clean_repo")
            checks = _execute_checks(staged, include_package_audit=include_package_audit)
    else:
        checks = _execute_checks(source, include_package_audit=include_package_audit)

    all_passed = bool(checks) and all(item.get("passed") is True for item in checks.values())
    elapsed = round(time.perf_counter() - started, 3)
    verified, unverified = _platforms(all_passed)
    risks = [
        "This replay covers only the current operating system and Python version.",
        "Large-input timing, peak memory and desktop packaging require separate measurements.",
    ]
    if "package_audit" not in checks:
        risks.append("The wheel build and isolated installation checks did not run.")

    return {
        "format": ACCEPTANCE_FORMAT,
        "version": 1,
        "ok": all_passed,
        "candidate_version": DECLARED_VERSION,
        "verified_platforms": verified,
        "unverified_platforms": unverified,
        "elapsed_seconds": elapsed,
        "checks": checks,
        "known_remaining_risks": risks,
        "evidence_gaps_and_owner_items": [
            "The frozen release benchmark requires an owner-approved release manifest.",
            "External tool comparisons, independent adoption and remote CI require separate evidence.",
            "The owner handles publication, signing and contest registration.",
        ],
        "reproducible_commands": _reproducible_commands(include_package_audit),
        "safety_guards": {
            "clean_copy_isolated": bool(run_in_clean_copy),
            "auto_publish_triggered": False,
            "auto_git_commit_triggered": False,
            "auto_upload_triggered": False,
            "zero_known_serious_false_pass": bool(
                all_passed
                and checks.get("independent_audit_unknown_review", {}).get("passed", False)
                and checks.get("bench_dev", {}).get("passed", False)
            ),
        },
    }


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Run TraceVeil V2 clean-copy end-to-end acceptance replay."
    )
    parser.add_argument(
        "--repo",
        default=str(Path(__file__).resolve().parents[1]),
        help="Repository root to copy and verify.",
    )
    parser.add_argument(
        "--skip-package-audit",
        action="store_true",
        help="Skip wheel build/install package audit step (faster smoke).",
    )
    args = parser.parse_args(list(argv) if argv is not None else None)
    report = run_final_acceptance(
        args.repo,
        include_package_audit=not args.skip_package_audit,
        run_in_clean_copy=True,
    )
    sys.stdout.write(json.dumps(report, ensure_ascii=False, indent=2) + "\n")
    return 0 if report["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
