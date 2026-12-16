"""Reproducible Windows desktop build & real-window smoke script (V2-04-10).

Usage:
    py -3.13 scripts/build_windows_desktop.py --check
    py -3.13 scripts/build_windows_desktop.py --build --out-dir <temp_dir>
    py -3.13 scripts/build_windows_desktop.py --smoke --out-dir <temp_dir>
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import sys
import tempfile
from typing import Sequence

REPO_ROOT = Path(__file__).resolve().parents[1]
SRC_DIR = REPO_ROOT / "src"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

from traceveil.v2.desktop_bundle import (  # noqa: E402
    build_windows_desktop_artifact,
    check_build_script_config,
    run_headless_double_smoke,
    run_real_window_smoke,
)


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Build and verify TraceVeil V2 Windows desktop artifact outside the source tree."
    )
    parser.add_argument(
        "--check",
        action="store_true",
        help="Run static build-script & environment check (Layer 1) plus headless double regression.",
    )
    parser.add_argument(
        "--build",
        action="store_true",
        help="Build the reproducible Windows desktop artifact into --out-dir (Layer 2).",
    )
    parser.add_argument(
        "--smoke",
        action="store_true",
        help="Build into --out-dir and run real-window smoke from an empty working directory (Layer 3).",
    )
    parser.add_argument(
        "--out-dir",
        dest="out_dir",
        default=None,
        help="External output directory (must not be inside the repository root).",
    )
    parser.add_argument(
        "--mode",
        choices=("auto", "pyinstaller", "venv_launcher"),
        default="auto",
        help="Windows desktop packaging mode (default: auto).",
    )
    args = parser.parse_args(list(argv) if argv is not None else None)

    if not (args.check or args.build or args.smoke):
        args.check = True

    if args.out_dir is not None:
        resolved_out = Path(args.out_dir).resolve()
        try:
            resolved_out.relative_to(REPO_ROOT.resolve())
        except ValueError:
            pass
        else:
            print(
                json.dumps(
                    {
                        "ok": False,
                        "error": "out_dir_must_be_outside_repo_root",
                    },
                    ensure_ascii=False,
                )
            )
            return 2

    summary: dict[str, object] = {}
    check_res = check_build_script_config(REPO_ROOT)
    summary["build_script_check"] = check_res
    if args.check and not (args.build or args.smoke):
        summary["headless_double_regression"] = run_headless_double_smoke()
        ok = bool(check_res["ok"] and summary["headless_double_regression"]["ok"])  # type: ignore[index]
        summary["ok"] = ok
        print(json.dumps(summary, ensure_ascii=False, indent=2))
        return 0 if ok else 1

    if not check_res["can_build_real_windows_artifact"]:
        summary["ok"] = False
        summary["handoff_reason"] = "missing_windows_or_tkinter_or_clean_build_config"
        print(json.dumps(summary, ensure_ascii=False, indent=2))
        return 1

    def _run_with_out(out_path: Path) -> int:
        build_res = build_windows_desktop_artifact(REPO_ROOT, out_path, mode=args.mode)
        summary["artifact_build"] = build_res.to_public_dict()
        if not args.smoke:
            summary["ok"] = True
            print(json.dumps(summary, ensure_ascii=False, indent=2))
            return 0
        with tempfile.TemporaryDirectory(prefix="traceveil-empty-cwd-") as empty_cwd:
            smoke_res = run_real_window_smoke(
                build_res.executable_path,
                work_dir=Path(empty_cwd),
                forbidden_dev_paths=(str(REPO_ROOT), str(Path.home())),
            )
        summary["real_window_smoke"] = smoke_res
        ok = bool(smoke_res["ok"])
        summary["ok"] = ok
        print(json.dumps(summary, ensure_ascii=False, indent=2))
        return 0 if ok else 1

    if args.out_dir is not None:
        return _run_with_out(Path(args.out_dir))
    with tempfile.TemporaryDirectory(prefix="traceveil-desktop-out-") as tmp_out:
        return _run_with_out(Path(tmp_out))


if __name__ == "__main__":
    raise SystemExit(main())
