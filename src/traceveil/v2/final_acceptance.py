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

ACCEPTANCE_FORMAT = "traceveil-v2-final-acceptance-v1"
DECLARED_VERSION = "0.1.0"
_SUBPROCESS_TIMEOUT = 150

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
    "src/traceveil/v2/wheel_check.py",
    "src/traceveil/v2/package_audit.py",
    "src/traceveil/v2/desktop_bundle.py",
    "src/traceveil/v2/bench_runner.py",
    "src/traceveil/v2/repro_catalog.py",
    "src/traceveil/v2/final_acceptance.py",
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

    for folder in ("src", "schemas", "examples", "scripts", "docs"):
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


def _try_json(text: str) -> dict[str, Any] | None:
    try:
        parsed = json.loads(text)
    except ValueError:
        return None
    return parsed if isinstance(parsed, dict) else None


def _execute_checks(
    copy_root: Path,
    *,
    include_package_audit: bool,
) -> dict[str, dict[str, Any]]:
    checks: dict[str, dict[str, Any]] = {}
    env = _clean_env(copy_root)

    # 0. Required delivery artifacts presence check.
    missing = [rel for rel in REQUIRED_DELIVERY_ARTIFACTS if not (copy_root / rel).is_file()]
    checks["required_artifacts"] = {
        "passed": len(missing) == 0,
        "required_count": len(REQUIRED_DELIVERY_ARTIFACTS),
        "missing_artifacts": missing,
    }
    if missing:
        return checks

    with tempfile.TemporaryDirectory(prefix="traceveil-accept-work-") as work_raw:
        work = Path(work_raw).resolve()

        # 1. Legacy 0.1.0 transform + verify (valid=0, text-leak=1) compatibility replay.
        legacy_out = work / "sysmon.after.jsonl"
        legacy_schema = copy_root / "schemas/sysmon.json"
        legacy_before = copy_root / "examples/sysmon.before.jsonl"
        legacy_valid = copy_root / "examples/sysmon.valid.jsonl"
        legacy_leak = copy_root / "examples/sysmon.text-leak.jsonl"
        tr = _run_cli(
            [
                "traceveil",
                "transform",
                str(legacy_before),
                "--schema",
                str(legacy_schema),
                "--output",
                str(legacy_out),
            ],
            cwd=work,
            env=env,
        )
        ver_ok = _run_cli(
            [
                "traceveil",
                "verify",
                str(legacy_before),
                str(legacy_valid),
                "--schema",
                str(legacy_schema),
            ],
            cwd=work,
            env=env,
        )
        ver_leak = _run_cli(
            [
                "traceveil",
                "verify",
                str(legacy_before),
                str(legacy_leak),
                "--schema",
                str(legacy_schema),
            ],
            cwd=work,
            env=env,
        )
        ver_ok_json = _try_json(ver_ok.stdout)
        ver_leak_json = _try_json(ver_leak.stdout)
        checks["legacy_0_1_0"] = {
            "passed": bool(
                tr.returncode == 0
                and legacy_out.is_file()
                and legacy_out.stat().st_size > 0
                and ver_ok.returncode == 0
                and ver_ok_json is not None
                and ver_ok_json.get("issue_count") == 0
                and ver_leak.returncode == 1
                and ver_leak_json is not None
                and int(ver_leak_json.get("issue_count", 0)) > 0
            ),
            "expected_exit_code": 0,
            "actual_exit_code": ver_ok.returncode if tr.returncode == 0 else tr.returncode,
            "valid_issue_count": ver_ok_json.get("issue_count") if ver_ok_json else None,
            "leak_expected_exit_code": 1,
            "leak_actual_exit_code": ver_leak.returncode,
        }

        # 2. Offline bundled 504 demo replay.
        demo = _run_cli(["traceveil", "demo", "--json"], cwd=work, env=env)
        demo_json = _try_json(demo.stdout)
        checks["demo_offline"] = {
            "passed": bool(
                demo.returncode == 0
                and demo_json is not None
                and demo_json.get("status") == "PASS"
            ),
            "expected_exit_code": 0,
            "actual_exit_code": demo.returncode,
            "status": demo_json.get("status") if demo_json else None,
        }

        # 3. Core task A: multi-source request JSONL prepare -> independent audit + tamper fail (1).
        gw = copy_root / "src/traceveil/v2/data/case504/gateway.jsonl"
        app = copy_root / "src/traceveil/v2/data/case504/app.jsonl"
        req_out = work / "req_candidate.md"
        req_prep = _run_cli(
            [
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
                str(req_out),
            ],
            cwd=work,
            env=env,
        )
        req_audit = _run_cli(
            [
                "traceveil",
                "audit",
                "--source",
                str(gw),
                "--source",
                str(app),
                "--kind",
                "request-jsonl",
                "--candidate",
                str(req_out),
            ],
            cwd=work,
            env=env,
        )
        # Negative tamper check: inject raw sentinel into candidate -> audit MUST fail with exit 1!
        tampered = work / "req_tampered.md"
        if req_out.is_file():
            tampered.write_text(
                req_out.read_text(encoding="utf-8") + "\nDEMO_ONLY_NOT_A_CREDENTIAL\n",
                encoding="utf-8",
            )
        req_tamper = _run_cli(
            [
                "traceveil",
                "audit",
                "--source",
                str(gw),
                "--source",
                str(app),
                "--kind",
                "request-jsonl",
                "--candidate",
                str(tampered),
            ],
            cwd=work,
            env=env,
        )
        req_audit_json = _try_json(req_audit.stdout)
        checks["core_task_request_prepare_audit"] = {
            "passed": bool(
                req_prep.returncode == 0
                and req_audit.returncode == 0
                and req_tamper.returncode == 1
                and req_out.is_file()
                and req_audit_json is not None
                and req_audit_json.get("format") == "traceveil-v2-report-v1"
                and req_audit_json.get("exit_code") == 0
            ),
            "expected_exit_code": 0,
            "actual_exit_code": req_audit.returncode if req_prep.returncode == 0 else req_prep.returncode,
            "tamper_expected_exit_code": 1,
            "tamper_actual_exit_code": req_tamper.returncode,
        }

        # 4. Core task B: Python traceback prepare -> independent audit (secret & path removed).
        tb_src = work / "synthetic_tb.txt"
        tb_src.write_text(_SYNTHETIC_TRACEBACK, encoding="utf-8", newline="\n")
        tb_out = work / "tb_candidate.md"
        tb_prep = _run_cli(
            [
                "traceveil",
                "prepare",
                "--source",
                str(tb_src),
                "--kind",
                "python-traceback",
                "--format",
                "markdown",
                "--out",
                str(tb_out),
            ],
            cwd=work,
            env=env,
        )
        tb_audit = _run_cli(
            [
                "traceveil",
                "audit",
                "--source",
                str(tb_src),
                "--kind",
                "python-traceback",
                "--candidate",
                str(tb_out),
            ],
            cwd=work,
            env=env,
        )
        tb_text = tb_out.read_text(encoding="utf-8") if tb_out.is_file() else ""
        tb_clean = (
            "SYNTH_TB_SECRET_991122334455" not in tb_text
            and "/home/demo_dev/service/payments.py" not in tb_text
        )
        checks["core_task_traceback_prepare_audit"] = {
            "passed": bool(
                tb_prep.returncode == 0
                and tb_audit.returncode == 0
                and tb_out.is_file()
                and tb_clean
            ),
            "expected_exit_code": 0,
            "actual_exit_code": tb_audit.returncode if tb_prep.returncode == 0 else tb_prep.returncode,
            "secret_and_path_removed": tb_clean,
        }

        # 5. Independent audit on unknown third-party text MUST return 3 (review), never false pass!
        unknown_cand = work / "third_party.txt"
        unknown_cand.write_text("Synthetic third-party sanitized note without envelope.\n", encoding="utf-8")
        unk = _run_cli(
            [
                "traceveil",
                "audit",
                "--source",
                str(gw),
                "--source",
                str(app),
                "--kind",
                "request-jsonl",
                "--candidate",
                str(unknown_cand),
            ],
            cwd=work,
            env=env,
        )
        checks["independent_audit_unknown_review"] = {
            "passed": unk.returncode == 3,
            "expected_exit_code": 3,
            "actual_exit_code": unk.returncode,
        }

        # 6. Offline dev benchmark (A-E) verification.
        bench = _run_cli(
            ["traceveil", "bench", "--suite", "dev", "--seed", "20261216"],
            cwd=work,
            env=env,
        )
        bench_json = _try_json(bench.stdout)
        group_e = (
            bench_json.get("group_e", {}).get("overall", {})
            if isinstance(bench_json, dict)
            else {}
        )
        paired_cd = (
            bench_json.get("paired_cd", {})
            if isinstance(bench_json, dict)
            else {}
        )
        corpus_meta = (
            bench_json.get("corpus", {})
            if isinstance(bench_json, dict)
            else {}
        )
        bench_ok = bool(
            bench.returncode == 0
            and isinstance(group_e, dict)
            and corpus_meta.get("frozen_accessed") is False
            and paired_cd.get("pairing_verified") is True
            and paired_cd.get("missed_faults") == 0
            and paired_cd.get("false_blocks") == 0
            and group_e.get("supported_completion_rate") == 1.0
            and group_e.get("any_residual_rate") == 0.0
            and group_e.get("cases_with_any_residual") == 0
            and group_e.get("query_exact_match_rate") == 1.0
        )
        checks["bench_dev"] = {
            "passed": bench_ok,
            "expected_exit_code": 0,
            "actual_exit_code": bench.returncode,
            "frozen_accessed": corpus_meta.get("frozen_accessed"),
            "paired_cd_missed_faults": paired_cd.get("missed_faults"),
            "group_e_summary": {
                "supported_completion_rate": group_e.get("supported_completion_rate"),
                "any_residual_rate": group_e.get("any_residual_rate"),
                "cases_with_any_residual": group_e.get("cases_with_any_residual"),
                "query_exact_match_rate": group_e.get("query_exact_match_rate"),
            },
        }

        # 7. Isolated wheel build + content audit + outside-repo install smoke (V2-08-02).
        if include_package_audit:
            pkg = _run_cli(
                ["traceveil.v2.package_audit", str(copy_root)],
                cwd=work,
                env=env,
            )
            pkg_json = _try_json(pkg.stdout)
            pkg_ok = bool(
                pkg.returncode == 0
                and isinstance(pkg_json, dict)
                and pkg_json.get("status") == "pass"
                and pkg_json.get("runtime_dependencies") == []
                and pkg_json.get("rebuild_logical_differences") == []
                and pkg_json.get("installed_from_isolated_environment") is True
                and pkg_json.get("existing_output_preserved") is True
            )
            checks["package_audit"] = {
                "passed": pkg_ok,
                "expected_exit_code": 0,
                "actual_exit_code": pkg.returncode,
                "candidate_sha256": pkg_json.get("candidate_sha256") if pkg_json else None,
                "source_manifest_sha256": pkg_json.get("source_manifest_sha256") if pkg_json else None,
            }

    return checks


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

    all_passed = bool(checks) and all(bool(item.get("passed")) for item in checks.values())
    elapsed = round(time.perf_counter() - started, 3)

    return {
        "format": ACCEPTANCE_FORMAT,
        "version": 1,
        "ok": all_passed,
        "candidate_version": DECLARED_VERSION,
        "verified_platforms": [
            f"{platform.platform()} / Python {platform.python_version()}"
        ],
        "unverified_platforms": [
            "Linux (local and remote CI)",
            "macOS (local and remote CI)",
            "Python 3.11",
        ],
        "elapsed_seconds": elapsed,
        "checks": checks,
        "known_remaining_risks": [
            "1 MiB single-source synthetic performance measured 9.90s vs 2.0s time target (peak working set 71.35 MiB meets 200 MiB budget; linearized O(N) verified).",
            "Only Windows Python 3.13 verified on this machine; Linux, macOS, and Python 3.11 remain unverified.",
            "Windows desktop artifact (V2-04-10 traceveil-desktop.exe) is unsigned and locally verified only.",
        ],
        "evidence_gaps_and_owner_items": [
            "Official frozen release benchmark split (requires owner-approved release manifest; only mock-manifest lock tests were run).",
            "Real external third-party redaction tool run (V2-06-08 adapter/protocol verified locally only).",
            "External user adoption and independent reuse receipts (not claimed; only synthetic laboratory verification exists).",
            "Git initial commit review, public remote repository setup, contest registration/school receipts, and remote CI execution (owner-only actions).",
        ],
        "reproducible_commands": [
            "py -3.13 -m traceveil demo --json",
            "py -3.13 -m traceveil bench --suite dev --seed 20261216",
            "py -3.13 -m traceveil.v2.package_audit",
            "py -3.13 scripts/build_windows_desktop.py --smoke",
            "py -3.13 -m traceveil.v2.final_acceptance",
            "py -3.13 -m unittest discover -s tests -q",
        ],
        "safety_guards": {
            "clean_copy_isolated": bool(run_in_clean_copy),
            "auto_publish_triggered": False,
            "auto_git_commit_triggered": False,
            "auto_upload_triggered": False,
            "zero_known_serious_false_pass": bool(
                checks.get("independent_audit_unknown_review", {}).get("passed", False)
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
        default=str(Path(__file__).resolve().parents[3]),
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
