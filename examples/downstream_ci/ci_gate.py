#!/usr/bin/env python3
"""Minimal downstream CI exit-code gate using TraceVeil public CLI only (V2-07-02).

Strictly enforces that ONLY exit code 0 enters the downstream export step.
Exit codes 1 (FAIL), 2 (ERROR), and 3 (REVIEW) all halt automatic export.
"""

from __future__ import annotations

import argparse
from collections.abc import Callable
import json
from pathlib import Path
import subprocess
import sys
from typing import Any


def _default_audit_runner(args: list[str]) -> int:
    proc = subprocess.run(
        [sys.executable, "-m", "traceveil", *args],
        capture_output=True,
        text=True,
        encoding="utf-8",
        timeout=30,
    )
    return proc.returncode


def run_downstream_gate(
    audit_args: list[str],
    *,
    export_action: Callable[[], None],
    audit_runner: Callable[[list[str]], int] = _default_audit_runner,
) -> dict[str, Any]:
    """Run public `traceveil audit` and execute export_action ONLY on exit 0."""
    exit_code = int(audit_runner(audit_args))
    exported = False
    if exit_code == 0:
        export_action()
        exported = True
        verdict = "approved_exported"
    elif exit_code == 1:
        verdict = "blocked_fail"
    elif exit_code == 2:
        verdict = "blocked_error"
    else:
        verdict = "blocked_review"

    return {
        "audit_exit_code": exit_code,
        "exported": exported,
        "verdict": verdict,
        "external_platform_run": "unverified",
        "external_reproduction_count": "unknown",
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="ci_gate")
    parser.add_argument("--source", action="append", required=True)
    parser.add_argument("--kind", default="request-jsonl")
    parser.add_argument("--candidate", required=True)
    parser.add_argument("--profile", default="request")
    parser.add_argument("--export-marker", help="File created ONLY when audit exits 0.")
    args = parser.parse_args(argv)

    audit_args = ["audit"]
    for src in args.source:
        audit_args.extend(["--source", src])
    audit_args.extend(["--kind", args.kind, "--candidate", args.candidate, "--profile", args.profile])

    def _export() -> None:
        if args.export_marker:
            Path(args.export_marker).write_text("approved\n", encoding="utf-8", newline="\n")

    summary = run_downstream_gate(audit_args, export_action=_export)
    sys.stdout.write(json.dumps(summary, ensure_ascii=True, indent=2) + "\n")
    return int(summary["audit_exit_code"])


if __name__ == "__main__":
    raise SystemExit(main())
