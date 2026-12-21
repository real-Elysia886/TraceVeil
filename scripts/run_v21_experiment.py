"""Local preregistration, experiment, and verification entry point for V2.1."""

from __future__ import annotations

import argparse
import json
import os
from pathlib import Path, PureWindowsPath
import re
import stat
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from traceveil.v2.bench_runner import (  # noqa: E402
    preregister_dev_val_manifest,
    run_v21_dev_val_experiment,
    verify_v21_experiment_report,
    load_challenge_cases_file,
)

MAX_INPUT_BYTES = 16 * 1024 * 1024
SAFE_CODE_RE = re.compile(r"^[a-z][a-z0-9_]{0,63}$")


class _SafeCLIError(Exception):
    def __init__(self, code: str) -> None:
        self.code = code if SAFE_CODE_RE.fullmatch(code) else "experiment_failed"
        super().__init__(self.code)


class _ArgumentParser(argparse.ArgumentParser):
    def __init__(self, *args: object, **kwargs: object) -> None:
        kwargs["allow_abbrev"] = False
        super().__init__(*args, **kwargs)

    def error(self, message: str) -> None:
        del message
        _emit_error("invalid_arguments")
        raise SystemExit(2)


def _emit_error(code: str) -> None:
    safe_code = code if SAFE_CODE_RE.fullmatch(code) else "experiment_failed"
    print(json.dumps({"error": {"code": safe_code}}, separators=(",", ":")), file=sys.stderr)


def _path_is_reparse_point(path: Path) -> bool:
    try:
        info = path.lstat()
    except FileNotFoundError:
        return False
    return stat.S_ISLNK(info.st_mode) or bool(getattr(info, "st_file_attributes", 0) & 0x400)


def _is_network_path(path: Path) -> bool:
    windows_path = PureWindowsPath(str(path))
    if windows_path.anchor.startswith("\\\\"):
        return True
    if os.name == "nt" and windows_path.drive:
        try:
            import ctypes

            return ctypes.windll.kernel32.GetDriveTypeW(windows_path.root) == 4
        except (AttributeError, OSError):
            return True
    return False


def _checked_path(raw_path: str, *, require_file: bool) -> Path:
    if type(raw_path) is not str or not raw_path:
        raise _SafeCLIError("invalid_path")
    try:
        path = Path(raw_path)
        if not path.is_absolute():
            path = path.absolute()
        windows_path = PureWindowsPath(str(path))
        if windows_path.drive and windows_path.drive.endswith(":"):
            import ctypes

            if ctypes.windll.kernel32.GetDriveTypeW(windows_path.root) == 4:
                raise _SafeCLIError("unsafe_path")
        if _is_network_path(path):
            raise _SafeCLIError("unsafe_path")
        for candidate in (path, *path.parents):
            if _path_is_reparse_point(candidate):
                raise _SafeCLIError("unsafe_path")
        if require_file:
            if not path.exists() or not path.is_file():
                raise _SafeCLIError("input_unavailable")
            if path.stat().st_size > MAX_INPUT_BYTES:
                raise _SafeCLIError("input_too_large")
        else:
            if path.exists() or path.is_symlink():
                raise _SafeCLIError("output_exists")
            if not path.parent.is_dir():
                raise _SafeCLIError("invalid_output_path")
    except _SafeCLIError:
        raise
    except Exception as exc:
        raise _SafeCLIError("invalid_path") from exc
    return path


def _reject_duplicate_keys(pairs: list[tuple[str, object]]) -> dict[str, object]:
    result: dict[str, object] = {}
    for key, value in pairs:
        if key in result:
            raise _SafeCLIError("duplicate_json_key")
        result[key] = value
    return result


def _reject_nonfinite(value: str) -> None:
    del value
    raise _SafeCLIError("invalid_json")


def _read_json(path_value: str) -> object:
    path = _checked_path(path_value, require_file=True)
    try:
        with path.open("rb") as stream:
            contents = stream.read(MAX_INPUT_BYTES + 1)
        if len(contents) > MAX_INPUT_BYTES:
            raise _SafeCLIError("input_too_large")
        return json.loads(
            contents.decode("utf-8"),
            object_pairs_hook=_reject_duplicate_keys,
            parse_constant=_reject_nonfinite,
        )
    except _SafeCLIError:
        raise
    except (UnicodeError, json.JSONDecodeError):
        raise _SafeCLIError("invalid_json") from None
    except Exception as exc:
        raise _SafeCLIError("input_unavailable") from exc


def _build_parser() -> _ArgumentParser:
    parser = _ArgumentParser(description="Run or verify the local V2.1 synthetic experiment.")
    operation = parser.add_mutually_exclusive_group(required=True)
    operation.add_argument("--preregister", action="store_true")
    operation.add_argument("--run", action="store_true")
    operation.add_argument("--verify-report")
    parser.add_argument("--seed", type=int, default=20261216)
    parser.add_argument("--challenge-file")
    parser.add_argument("--preregistration")
    parser.add_argument("--out")
    return parser


def _write_exclusive(path_value: str, payload: bytes) -> None:
    path = _checked_path(path_value, require_file=False)
    try:
        with path.open("xb") as stream:
            stream.write(payload)
            stream.flush()
            os.fsync(stream.fileno())
    except FileExistsError:
        raise _SafeCLIError("output_exists") from None
    except _SafeCLIError:
        raise
    except Exception as exc:
        raise _SafeCLIError("output_write_failed") from exc


def _serialize_result(result: object) -> bytes:
    try:
        text = json.dumps(result, ensure_ascii=True, sort_keys=True, separators=(",", ":"), allow_nan=False)
    except (TypeError, ValueError, OverflowError):
        raise _SafeCLIError("experiment_internal_error") from None
    return (text + "\n").encode("utf-8")


def _safe_exception_code(exc: Exception) -> str:
    code = getattr(exc, "code", None)
    if type(code) is str and SAFE_CODE_RE.fullmatch(code):
        return code
    if isinstance(exc, (ValueError, TypeError, OSError)):
        return "experiment_failed"
    return "experiment_internal_error"


def main(argv: list[str] | None = None) -> int:
    args = _build_parser().parse_args(argv)
    if args.challenge_file is not None and not args.run:
        raise _SafeCLIError("invalid_arguments")
    if args.preregistration is not None and not args.verify_report:
        raise _SafeCLIError("invalid_arguments")
    if args.verify_report is not None and args.seed != 20261216:
        raise _SafeCLIError("invalid_arguments")
    if args.preregister:
        result = preregister_dev_val_manifest(seed=args.seed)
        exit_code = 0
    elif args.run:
        challenge_cases = load_challenge_cases_file(args.challenge_file) if args.challenge_file else None
        result = run_v21_dev_val_experiment(seed=args.seed, challenge_cases=challenge_cases)
        exit_code = 0 if result.get("all_gates_passed") is True else 1
    else:
        report = _read_json(args.verify_report)
        preregistration = _read_json(args.preregistration) if args.preregistration else None
        result = verify_v21_experiment_report(report, preregistration)
        exit_code = 0 if result.get("valid") is True else 1

    serialized = _serialize_result(result)
    if args.out is not None:
        _write_exclusive(args.out, serialized)
    sys.stdout.buffer.write(serialized)
    return exit_code


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except SystemExit:
        raise
    except Exception as error:
        _emit_error(_safe_exception_code(error))
        raise SystemExit(2) from None
