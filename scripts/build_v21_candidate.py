"""Build or inspect an offline TraceVeil development wheel candidate.

For detached --verify or --inspect-inventory, copy tools/package_audit.py next
to this script. No source checkout or TraceVeil installation is required.
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import re
import sys
from typing import Any


PROJECT_ROOT = Path(__file__).resolve().parents[1]
_SAFE_ERROR_CODE_RE = re.compile(r"[a-z][a-z0-9_]{0,63}")


def _write_json(value: dict[str, Any]) -> None:
    print(json.dumps(value, ensure_ascii=True, sort_keys=True, allow_nan=False))


class _ArgumentParser(argparse.ArgumentParser):
    def error(self, message: str) -> None:
        _write_json({"error": {"code": "invalid_arguments"}})
        raise SystemExit(2)


def _parser() -> argparse.ArgumentParser:
    parser = _ArgumentParser(description=__doc__)
    modes = parser.add_mutually_exclusive_group(required=True)
    modes.add_argument("--build", action="store_true")
    modes.add_argument("--verify", action="store_true")
    modes.add_argument("--inspect-inventory", action="store_true")
    parser.add_argument("--out-dir", type=Path, metavar="DIRECTORY")
    parser.add_argument("--wheel", type=Path, metavar="WHEEL")
    parser.add_argument("--manifest", type=Path, metavar="MANIFEST_JSON")
    parser.add_argument("--no-smoke", action="store_true")
    parser.add_argument("--install-smoke", action="store_true")
    return parser


def _valid_arguments(args: argparse.Namespace) -> bool:
    if args.build:
        return (
            args.out_dir is not None
            and args.wheel is None
            and args.manifest is None
            and not args.install_smoke
        )
    if args.verify:
        return args.wheel is not None and args.out_dir is None and not args.no_smoke
    return (
        args.wheel is not None
        and args.out_dir is None
        and args.manifest is None
        and not args.no_smoke
        and not args.install_smoke
    )


def main(argv: list[str] | None = None) -> int:
    args = _parser().parse_args(argv)
    if not _valid_arguments(args):
        _write_json({"error": {"code": "invalid_arguments"}})
        return 2

    guard = Path(__file__).resolve().with_name("package_audit.py")
    if not guard.is_file():
        guard = PROJECT_ROOT / "tools" / "package_audit.py"
    if not guard.is_file():
        _write_json({"error": {"code": "candidate_guard_unavailable"}})
        return 2
    sys.path.insert(0, str(guard.parent))
    try:
        from package_audit import (
            PackageAuditError,
            build_wheel_candidate,
            inspect_wheel_inventory,
            verify_wheel_candidate,
        )
    except ImportError:
        _write_json({"error": {"code": "candidate_guard_unavailable"}})
        return 2

    try:
        if args.build:
            report = build_wheel_candidate(
                PROJECT_ROOT, args.out_dir, install_smoke=not args.no_smoke
            )
        elif args.verify:
            report = verify_wheel_candidate(
                args.wheel,
                manifest_path=args.manifest,
                install_smoke=args.install_smoke,
            )
        else:
            report = inspect_wheel_inventory(args.wheel)
        _write_json(report)
    except PackageAuditError as exc:
        code = exc.code if _SAFE_ERROR_CODE_RE.fullmatch(exc.code) else "candidate_guard_failed"
        _write_json({"error": {"code": code}})
        return 2
    except Exception:
        _write_json({"error": {"code": "candidate_guard_internal_error"}})
        return 2

    if args.inspect_inventory and report.get("eligible_candidate") is not True:
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
