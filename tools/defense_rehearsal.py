"""Reproducible 3-minute offline defense rehearsal runner (V2-08-04).

Runs all five live demonstration beats in a fresh isolated temporary directory
with network access blocked via CPython audit hooks:
  1. ``demo`` (exit 0) — equal-count 504 mismatch illustration
  2. ``prepare --out`` + ``audit`` (exit 0) — clean verified candidate
  3. Final-byte line mutation 42->88 -> ``audit`` (exit 1)
  4. Final-byte synthetic backfill -> ``audit`` (exit 1)
  5. No-evidence / deleted A1 -> ``audit`` (exit 3)

Strictly separates 0.1.0 kernel contributions, V2 additions, and unverified
external claims (external adoption defaults to ``unverified`` when omitted).
"""

from __future__ import annotations

from pathlib import Path
import tempfile
import time
from typing import Any, Mapping, Sequence

from tools.offline_audit import run_isolated_python_check

TIME_BUDGET_SECONDS = 180.0
CASE504_REL = Path("src/traceveil/v2/data/case504")

CONTRIBUTION_BOUNDARY: dict[str, tuple[str, ...]] = {
    "legacy_0_1_0_kernel": (
        "ordered JSONL schema-driven verify/transform CLI (traceveil-audit-v1)",
        "Aho-Corasick literal text residual scanner in core.py",
    ),
    "v2_new_capabilities": (
        "offline 504 equal-count mismatch demo & clean-copy coldstart",
        "multi-format adapters (request JSONL, Python traceback, terminal text) & policy conflict engine",
        "single-session ephemeral aliasing, finite projection, bounded Markdown/JSONL serializer",
        "independent final-byte audit (privacy residuals, scoped request bijection, traceback chain, coverage guards)",
        "immutable revision-bound VerifiedSnapshot, CLI scan/prepare/audit/bench, desktop Tk workbench, 120-case A-E benchmark",
    ),
    "currently_unverified": (
        "Linux and macOS native execution & remote CI runs",
        "official 40-case frozen release split (locked pending owner approval)",
        "third-party external tool real run & external user two-week reuse adoption",
    ),
}


def run_offline_defense_rehearsal(
    repo_root: Path | str,
    *,
    external_cases: Sequence[Mapping[str, Any]] = (),
    budget_seconds: float = TIME_BUDGET_SECONDS,
) -> dict[str, Any]:
    """Execute a complete timed offline defense rehearsal in a fresh temp directory."""
    root = Path(repo_root)
    project_src = root / "src"
    case_dir = root / CASE504_REL
    decoy_name = "DEFENSE_DECOY_804.log"
    sentinels = ("DEMO_ONLY_NOT_A_CREDENTIAL", "demo_user", "r-17", "r-28", decoy_name)

    t_start = time.perf_counter()
    steps: list[dict[str, Any]] = []

    with tempfile.TemporaryDirectory() as tmp:
        tmp_root = Path(tmp)
        cwd = tmp_root / "stage"
        home = tmp_root / "home"
        cwd.mkdir()
        home.mkdir()
        (cwd / decoy_name).write_text("unused\n", encoding="utf-8")

        gw = cwd / "gateway.jsonl"
        app = cwd / "app.jsonl"
        gw.write_bytes((case_dir / "gateway.jsonl").read_bytes())
        app.write_bytes((case_dir / "app.jsonl").read_bytes())

        def _step(
            name: str,
            args: list[str],
            expected_exit: int,
            *,
            allowed_new: tuple[str, ...] = (),
        ) -> None:
            s0 = time.perf_counter()
            res = run_isolated_python_check(
                name,
                args,
                project_src=project_src,
                cwd=cwd,
                home=home,
                sentinels=sentinels,
                decoy_name=decoy_name,
                allowed_new_cwd_files=allowed_new,
                expected_exit_codes=(expected_exit,),
            )
            steps.append(
                {
                    "step": name,
                    "passed": res.passed,
                    "expected_exit": expected_exit,
                    "actual_exit": res.exit_code,
                    "network_attempts": res.network_attempts,
                    "elapsed_ms": round((time.perf_counter() - s0) * 1000.0, 2),
                }
            )

        # Beat 1: Offline 504 demo (exit 0)
        _step("beat1_demo", ["-m", "traceveil", "demo"], 0)

        # Beat 2: Prepare + Audit clean candidate (exit 0, exit 0)
        share_md = cwd / "share.md"
        _step(
            "beat2_prepare",
            [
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
                str(share_md),
            ],
            0,
            allowed_new=("share.md",),
        )
        _step(
            "beat2_audit_clean",
            [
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
                str(share_md),
                "--profile",
                "request",
            ],
            0,
        )

        clean_text = share_md.read_text(encoding="utf-8")

        # Beat 3: Mutate ONLY final bytes line 42 -> 88 -> exit 1 (FAIL)
        mut_line = cwd / "share_line88.md"
        mut_line.write_text(clean_text.replace('"line":42', '"line":88', 1), encoding="utf-8", newline="\n")
        _step(
            "beat3_audit_line_mutation",
            [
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
                str(mut_line),
                "--profile",
                "request",
            ],
            1,
        )

        # Beat 4: Backfill ONLY final bytes title with synthetic username -> exit 1 (FAIL)
        mut_backfill = cwd / "share_backfill.md"
        mut_backfill.write_text(
            clean_text.replace('"question":""', '"question":"check demo_user"', 1),
            encoding="utf-8",
            newline="\n",
        )
        _step(
            "beat4_audit_backfill_residual",
            [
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
                str(mut_backfill),
                "--profile",
                "request",
            ],
            1,
        )

        # Beat 5: Delete A1 (no alignment proof / insufficient evidence) -> exit 3 (REVIEW)
        kept = [ln for ln in clean_text.splitlines(keepends=True) if '"source":2,"record":1' not in ln]
        mut_noev = cwd / "share_dropped_a1.md"
        mut_noev.write_text("".join(kept), encoding="utf-8", newline="\n")
        _step(
            "beat5_audit_no_evidence_review",
            [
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
                str(mut_noev),
                "--profile",
                "request",
            ],
            3,
        )

    total_elapsed = round(time.perf_counter() - t_start, 3)
    all_passed = all(s["passed"] for s in steps) and total_elapsed <= budget_seconds
    total_network = sum(s["network_attempts"] for s in steps)

    return {
        "format": "traceveil-v2-defense-rehearsal-v1",
        "version": 1,
        "offline_verified": total_network == 0,
        "passed": all_passed,
        "total_elapsed_seconds": total_elapsed,
        "budget_seconds": budget_seconds,
        "within_budget": total_elapsed <= budget_seconds,
        "external_adoption_status": "owner_supplied" if external_cases else "unverified",
        "external_case_count": len(external_cases),
        "contribution_boundary": {k: list(v) for k, v in CONTRIBUTION_BOUNDARY.items()},
        "steps": steps,
    }
