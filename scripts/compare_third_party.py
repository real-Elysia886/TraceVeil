"""Probe local tools or compare explicitly imported offline candidate outputs."""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import re
import sys
import os
import stat
from typing import Any


PROJECT_ROOT = Path(__file__).resolve().parents[1]
_SAFE_ERROR_CODE_RE = re.compile(r"[a-z][a-z0-9_]{0,63}")
_KINDS = {
    "request-jsonl": ("REQUEST_JSONL", "request"),
    "python-traceback": ("PYTHON_TRACEBACK", "traceback"),
    "terminal-text": ("TERMINAL_TEXT", "terminal"),
}


def _encoded_json(value: dict[str, Any]) -> bytes:
    return (json.dumps(value, ensure_ascii=True, sort_keys=True, allow_nan=False) + "\n").encode("utf-8")


def _write_error(code: str) -> None:
    print(json.dumps({"error": {"code": code}}, ensure_ascii=True, sort_keys=True))


class _ArgumentParser(argparse.ArgumentParser):
    def error(self, message: str) -> None:
        _write_error("invalid_arguments")
        raise SystemExit(2)


def _parser() -> argparse.ArgumentParser:
    parser = _ArgumentParser(description=__doc__, allow_abbrev=False)
    modes = parser.add_mutually_exclusive_group(required=True)
    modes.add_argument("--probe-tool", metavar="NAME")
    modes.add_argument("--demo-comparison", action="store_true")
    modes.add_argument("--import-candidate", type=Path, metavar="CANDIDATE")
    parser.add_argument("--source", type=Path, action="append", metavar="SOURCE")
    parser.add_argument("--kind", choices=tuple(_KINDS))
    parser.add_argument("--tool-name")
    parser.add_argument("--tool-version")
    parser.add_argument("--tool-settings-json", metavar="JSON")
    parser.add_argument("--local-tool-metadata-json", metavar="JSON")
    parser.add_argument("--evidence-source", choices=(
        "stub_fixture", "handwritten_synthetic", "user_supplied_candidate", "measured_local_tool",
    ))
    query = parser.add_mutually_exclusive_group()
    query.add_argument("--status", type=int)
    query.add_argument("--allow-module", action="append", metavar="MODULE")
    compatibility = parser.add_mutually_exclusive_group()
    compatibility.add_argument("--comparable", action="store_true")
    compatibility.add_argument("--unconvertible", action="store_true")
    parser.add_argument("--split", choices=("dev", "validation", "frozen"))
    parser.add_argument("--out", type=Path, metavar="REPORT_JSON")
    return parser


def _valid_arguments(args: argparse.Namespace) -> bool:
    if args.import_candidate is not None:
        if not (args.source and args.kind and args.tool_name and args.tool_name.strip()):
            return False
        if args.allow_module is not None and args.kind != "python-traceback":
            return False
        if args.status is not None and args.kind not in {"request-jsonl", "terminal-text"}:
            return False
        return True
    import_only = (
        args.source, args.kind, args.tool_name, args.tool_version,
        args.tool_settings_json, args.local_tool_metadata_json, args.evidence_source,
        args.status, args.allow_module, args.split,
    )
    if any(value is not None for value in import_only) or args.comparable or args.unconvertible:
        return False
    return args.probe_tool is None or bool(args.probe_tool.strip()) and args.out is None


def _strict_object_json(raw: str | None) -> dict[str, Any] | None:
    if raw is None:
        return None

    def object_pairs(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        result: dict[str, Any] = {}
        for key, value in pairs:
            if key in result:
                raise ValueError("duplicate_json_key")
            result[key] = value
        return result

    def reject_constant(value: str) -> Any:
        raise ValueError("nonfinite_json_number")

    value = json.loads(raw, object_pairs_hook=object_pairs, parse_constant=reject_constant)
    if type(value) is not dict:
        raise ValueError("json_object_required")
    # Exponent overflow (for example 1e999) is also disallowed.
    json.dumps(value, allow_nan=False)
    return value


def main(argv: list[str] | None = None) -> int:
    args = _parser().parse_args(argv)
    if not _valid_arguments(args):
        _write_error("invalid_arguments")
        return 2
    try:
        tool_settings = _strict_object_json(args.tool_settings_json)
        local_metadata = _strict_object_json(args.local_tool_metadata_json)
    except (ValueError, TypeError, RecursionError):
        _write_error("invalid_json_option")
        return 2

    source_root = PROJECT_ROOT / "src"
    if (source_root / "traceveil" / "v2" / "third_party_adapter.py").is_file():
        sys.path.insert(0, str(source_root))
    try:
        from traceveil.v2.contracts import ContractError, InputKind, LocalDiagnosticQuery, QueryKind
        from traceveil.v2.third_party_adapter import (
            ExternalCandidateEntry,
            ThirdPartyAdapterError,
            compare_baselines_and_third_party,
            load_comparison_sources,
            probe_local_python_tool,
            read_local_comparison_file,
        )
    except ImportError:
        _write_error("comparison_unavailable")
        return 2

    try:
        exit_code = 0
        if args.probe_tool is not None:
            report = probe_local_python_tool(args.probe_tool)
        elif args.demo_comparison:
            report = compare_baselines_and_third_party()
        else:
            kind_name, profile = _KINDS[args.kind]
            query = None
            if args.status is not None:
                query = LocalDiagnosticQuery(QueryKind.HTTP_STATUS, status_filter=args.status)
            elif args.allow_module is not None:
                query = LocalDiagnosticQuery(
                    QueryKind.MISSING_MODULE, allowed_modules=frozenset(args.allow_module)
                )
            sources = load_comparison_sources(args.source, kind=getattr(InputKind, kind_name))
            raw_candidate = read_local_comparison_file(args.import_candidate)
            entry = ExternalCandidateEntry(
                candidate_id="imported-1",
                sources=sources,
                profile=profile,
                raw_candidate_bytes=raw_candidate,
                comparable_format=not args.unconvertible,
                query=query,
            )
            report = compare_baselines_and_third_party(
                sources=sources,
                entries=(entry,),
                tool_name=args.tool_name,
                tool_version=args.tool_version,
                tool_settings=tool_settings,
                evidence_source=args.evidence_source or "user_supplied_candidate",
                query=query,
                local_tool_metadata=local_metadata,
                split=args.split or "dev",
            )
            exit_code = report["third_party_stream"]["items"][0]["exit_code"]
            if type(exit_code) is not int or exit_code not in (0, 1, 3):
                raise ValueError("invalid_comparison_exit_code")
        encoded = _encoded_json(report)
        if args.out is not None:
            raw_out = str(args.out)
            if raw_out.startswith(("\\\\", "//")) or Path(raw_out).drive.startswith("\\\\"):
                raise ThirdPartyAdapterError("nonlocal_output_forbidden")
            absolute_out = args.out.absolute()
            for component in (absolute_out, *absolute_out.parents):
                try:
                    info = component.lstat()
                except FileNotFoundError:
                    continue
                if stat.S_ISLNK(info.st_mode) or getattr(info, "st_file_attributes", 0) & 0x400:
                    raise ThirdPartyAdapterError("symlink_output_forbidden")
            with args.out.open("xb") as stream:
                stream.write(encoded)
        sys.stdout.write(encoded.decode("utf-8"))
        return exit_code
    except (ThirdPartyAdapterError, ContractError) as exc:
        code = getattr(exc, "code", None)
        _write_error(code if type(code) is str and _SAFE_ERROR_CODE_RE.fullmatch(code) else "comparison_failed")
        return 2
    except FileExistsError:
        _write_error("output_exists")
        return 2
    except OSError:
        _write_error("comparison_io_failed")
        return 2
    except Exception:
        _write_error("comparison_internal_error")
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
