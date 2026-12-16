#!/usr/bin/env python3
"""Standalone maintainer bug-report helper using ONLY TraceVeil public CLI (V2-07-01).

- Never sends network requests, never creates issues automatically, never reads
  unselected neighboring files.
- Can be disabled completely via ``--disabled`` or ``TRACEVEIL_DISABLE_HELPER=1``.
- Produces a submittable bug-report Markdown file ONLY when both ``traceveil
  prepare`` and independent ``traceveil audit`` exit 0 and user confirmed.
- On blocked/review/error/tamper paths, prints safe diagnostic JSON only and
  produces zero submittable output file.
"""

from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile


def _run_traceveil(args: list[str]) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, "-m", "traceveil", *args],
        capture_output=True,
        text=True,
        encoding="utf-8",
        timeout=30,
    )


def _write_exclusive_text(target: Path, content: str) -> None:
    try:
        fh = target.open("x", encoding="utf-8", newline="\n")
    except FileExistsError:
        raise FileExistsError("output_exists") from None
    try:
        with fh:
            fh.write(content)
    except BaseException:
        target.unlink(missing_ok=True)
        raise


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="prepare_bug_report",
        description="Opt-in local helper preparing a verified TraceVeil bug-report attachment.",
    )
    parser.add_argument("--source", action="append", default=[], help="Explicit log path (repeatable).")
    parser.add_argument("--kind", default="request-jsonl", help="Declared source kind.")
    parser.add_argument("--profile", default="request", help="Audit profile.")
    parser.add_argument("--out", help="New file path for the verified bug-report note (never overwrites).")
    parser.add_argument("--candidate", help="Optional existing candidate path to audit directly instead of generating.")
    parser.add_argument("--cancel", action="store_true", help="Simulate user cancelling before export.")
    parser.add_argument("--disabled", action="store_true", help="Disable helper completely without touching inputs.")
    args = parser.parse_args(argv)

    if args.disabled or os.environ.get("TRACEVEIL_DISABLE_HELPER") == "1":
        sys.stdout.write(json.dumps({"status": "disabled", "note_created": False}) + "\n")
        return 0

    if not args.source:
        sys.stderr.write(json.dumps({"error": {"code": "invalid_arguments"}}) + "\n")
        return 2

    if args.cancel:
        sys.stdout.write(json.dumps({"status": "cancelled", "note_created": False}) + "\n")
        return 0

    if args.out and Path(args.out).exists():
        sys.stderr.write(json.dumps({"error": {"code": "output_exists"}}) + "\n")
        return 2

    source_flags: list[str] = []
    for src in args.source:
        source_flags.extend(["--source", src])

    if args.candidate:
        audit_proc = _run_traceveil(
            ["audit", *source_flags, "--kind", args.kind, "--candidate", args.candidate, "--profile", args.profile]
        )
        if audit_proc.stdout:
            sys.stdout.write(audit_proc.stdout)
        if audit_proc.stderr:
            sys.stderr.write(audit_proc.stderr)
        return audit_proc.returncode

    with tempfile.TemporaryDirectory() as tmp_dir:
        cand_path = Path(tmp_dir) / "verified_candidate.md"
        prep_proc = _run_traceveil(
            [
                "prepare",
                *source_flags,
                "--kind",
                args.kind,
                "--format",
                "markdown",
                "--out",
                str(cand_path),
            ]
        )
        if prep_proc.returncode != 0 or not cand_path.exists():
            if prep_proc.stdout:
                sys.stdout.write(prep_proc.stdout)
            if prep_proc.stderr:
                sys.stderr.write(prep_proc.stderr)
            return prep_proc.returncode

        audit_proc = _run_traceveil(
            [
                "audit",
                *source_flags,
                "--kind",
                args.kind,
                "--candidate",
                str(cand_path),
                "--profile",
                args.profile,
            ]
        )
        if audit_proc.returncode != 0:
            if audit_proc.stdout:
                sys.stdout.write(audit_proc.stdout)
            if audit_proc.stderr:
                sys.stderr.write(audit_proc.stderr)
            return audit_proc.returncode

        if args.out:
            verified_body = cand_path.read_text(encoding="utf-8")
            note = (
                "## Verified Bug-Report Diagnostic (Local Review Required)\n\n"
                "> Visually inspect the block below before manually pasting into an issue. "
                "This helper never uploads or creates issues automatically.\n\n"
                f"{verified_body}"
            )
            try:
                _write_exclusive_text(Path(args.out), note)
            except FileExistsError:
                sys.stderr.write(json.dumps({"error": {"code": "output_exists"}}) + "\n")
                return 2

        sys.stdout.write(audit_proc.stdout)
        return 0


if __name__ == "__main__":
    raise SystemExit(main())
