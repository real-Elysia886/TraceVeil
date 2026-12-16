"""Clean-copy cold-start reproduction harness using the V2-01-07 public manifest (V2-01-08).

Copies only explicitly allowlisted public files into an empty temporary
directory, strips any pre-existing PYTHONPATH, verifies module import origins
stay strictly inside the clean copy, and runs offline demo + compatibility
tests without touching or depending on the source workspace.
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
from typing import Any

from .manifest import scan_public_manifest


_ALL_TARGET_PLATFORMS: tuple[str, ...] = ("Windows", "Linux", "macOS")


def _normalized_platform_name() -> str:
    sys_name = platform.system()
    if sys_name == "Darwin":
        return "macOS"
    return sys_name or "Unknown"


def copy_public_tree(repo_root: Path | str, dest_dir: Path | str) -> dict[str, Any]:
    """Copy ONLY manifest-included public files into an empty destination directory."""
    src_root = Path(repo_root).resolve(strict=True)
    dst_root = Path(dest_dir).resolve()
    if dst_root.exists() and any(dst_root.iterdir()):
        raise ValueError("destination_not_empty")
    dst_root.mkdir(parents=True, exist_ok=True)

    manifest = scan_public_manifest(src_root)
    if not manifest["complete"] or not manifest["included"]:
        raise ValueError("incomplete_public_manifest")

    copied: list[str] = []
    for rel in manifest["included"]:
        src_file = src_root / rel
        dst_file = dst_root / rel
        dst_file.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(src_file, dst_file)
        copied.append(rel)

    return {
        "copied_files": copied,
        "copied_count": len(copied),
        "excluded_entries": manifest["counts"]["excluded_entries"],
    }


def _isolated_env(copy_root: Path) -> dict[str, str]:
    env = {k: v for k, v in os.environ.items() if k.upper() != "PYTHONPATH"}
    env["PYTHONPATH"] = str((copy_root / "src").resolve())
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    env["PYTHONIOENCODING"] = "utf-8"
    env["PYTHONUTF8"] = "1"
    return env


def _run_step(
    cmd: list[str],
    *,
    cwd: Path,
    env: dict[str, str],
    timeout: int = 30,
) -> subprocess.CompletedProcess[str]:
    raw = subprocess.run(
        cmd,
        cwd=cwd,
        env=env,
        capture_output=True,
        text=False,
        timeout=timeout,
    )
    return subprocess.CompletedProcess(
        args=raw.args,
        returncode=raw.returncode,
        stdout=(raw.stdout or b"").decode("utf-8", errors="replace"),
        stderr=(raw.stderr or b"").decode("utf-8", errors="replace"),
    )


def verify_clean_copy(
    copy_root: Path | str,
    *,
    python_executable: str | None = None,
) -> dict[str, Any]:
    """Run isolated module-origin, offline demo, and compatibility checks in copy_root."""
    root = Path(copy_root).resolve(strict=True)
    expected_src = (root / "src").resolve()
    py_exe = python_executable or sys.executable
    env = _isolated_env(root)

    # 1. Verify module import locations resolve strictly inside the clean copy.
    origin_script = (
        "import json, pathlib, traceveil, traceveil.v2.demo as d, traceveil.v2.case504_query as q; "
        "paths = [str(pathlib.Path(m.__file__).resolve()) for m in (traceveil, d, q)]; "
        "print(json.dumps({'paths': paths}))"
    )
    origin_proc = _run_step([py_exe, "-c", origin_script], cwd=root, env=env)
    origin_ok = False
    if origin_proc.returncode == 0:
        try:
            loaded = json.loads(origin_proc.stdout)["paths"]
            origin_ok = bool(loaded) and all(
                Path(p).resolve().is_relative_to(expected_src) for p in loaded
            )
        except (ValueError, KeyError, OSError):
            origin_ok = False

    # 2. Run offline human & JSON demo.
    demo_human = _run_step([py_exe, "-m", "traceveil", "demo"], cwd=root, env=env)
    demo_json = _run_step([py_exe, "-m", "traceveil", "demo", "--json"], cwd=root, env=env)
    demo_ok = False
    if demo_human.returncode == 0 and demo_json.returncode == 0:
        try:
            doc = json.loads(demo_json.stdout)
            demo_ok = (
                doc.get("format") == "traceveil-demo-v1"
                and doc.get("synthetic_demo") is True
                and doc.get("status") == "PASS"
                and [c["count"] for c in doc.get("cases", [])] == [2, 0, 1, 1]
            )
        except (ValueError, KeyError, TypeError):
            demo_ok = False

    # 3. Run legacy compatibility tests inside clean copy.
    compat_proc = _run_step(
        [py_exe, "-m", "unittest", "discover", "-s", "tests", "-p", "test_v2_01_03_compat.py", "-q"],
        cwd=root,
        env=env,
    )

    # 4. Run demo tests and v2_tasks tool tests inside clean copy.
    demo_tests_proc = _run_step(
        [py_exe, "-m", "unittest", "discover", "-s", "tests", "-p", "test_v2_01_06_demo.py", "-q"],
        cwd=root,
        env=env,
    )
    tool_tests_proc = _run_step(
        [py_exe, "-m", "unittest", "discover", "-s", "tests", "-p", "test_v2_tasks_tool.py", "-q"],
        cwd=root,
        env=env,
    )

    checks = {
        "module_origin": {"passed": origin_ok, "exit_code": origin_proc.returncode},
        "demo_human": {"passed": demo_human.returncode == 0 and demo_ok, "exit_code": demo_human.returncode},
        "demo_json": {"passed": demo_ok, "exit_code": demo_json.returncode},
        "compat_tests": {"passed": compat_proc.returncode == 0, "exit_code": compat_proc.returncode},
        "demo_tests": {"passed": demo_tests_proc.returncode == 0, "exit_code": demo_tests_proc.returncode},
        "v2_tasks_tool_tests": {"passed": tool_tests_proc.returncode == 0, "exit_code": tool_tests_proc.returncode},
    }
    all_passed = all(item["passed"] for item in checks.values())

    current_os = _normalized_platform_name()
    unverified = [p for p in _ALL_TARGET_PLATFORMS if p != current_os]

    return {
        "format": "traceveil-coldstart-v1",
        "passed": all_passed,
        "environment": {
            "os": current_os,
            "os_release": platform.release(),
            "machine": platform.machine(),
            "python_version": platform.python_version(),
        },
        "verified_platforms": [current_os] if all_passed else [],
        "unverified_platforms": unverified if all_passed else list(_ALL_TARGET_PLATFORMS),
        "independent_third_party_trial_status": "pending_confirmation",
        "checks": checks,
    }


def run_coldstart_reproduction(repo_root: Path | str) -> dict[str, Any]:
    """Copy manifest-allowed files into an empty temp directory and verify cold-start."""
    with tempfile.TemporaryDirectory(prefix="traceveil-coldstart-") as tmp:
        copy_dir = Path(tmp) / "clean-copy"
        copy_info = copy_public_tree(repo_root, copy_dir)
        result = verify_clean_copy(copy_dir)
        result["copied_count"] = copy_info["copied_count"]
        result["excluded_entries"] = copy_info["excluded_entries"]
        return result


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Verify clean-copy offline cold-start reproduction from the public manifest."
    )
    parser.add_argument("root", nargs="?", default=".", help="Repository root to copy from.")
    args = parser.parse_args(argv)
    try:
        report = run_coldstart_reproduction(args.root)
    except (OSError, ValueError):
        sys.stderr.write('{"error":{"code":"coldstart_setup_error"}}\n')
        return 2
    sys.stdout.write(json.dumps(report, ensure_ascii=True, indent=2) + "\n")
    return 0 if report["passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
