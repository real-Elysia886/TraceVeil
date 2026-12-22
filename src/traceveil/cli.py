"""Local-only CLI. Input values and underlying errors never reach stderr."""

import argparse
import json
import sys
from pathlib import Path

from .core import TraceVeilError, load_schema, transform, verify
from .v2.contracts import LocalDiagnosticQuery, QueryKind


def _valid_module_name(value):
    return bool(value) and all(part.isidentifier() for part in value.split("."))


def _local_query(args):
    kind = QueryKind(args.query or "http_status")
    return LocalDiagnosticQuery(
        kind=kind,
        status_filter=args.status,
        allowed_modules=frozenset(args.allow_module),
    )


def _validate_local_query_args(args, *, audit=False):
    statuses = args.status or []
    if len(statuses) > 1:
        raise TraceVeilError("invalid_status_filter")
    status = statuses[0] if statuses else None
    args.status = status
    if status is not None and not 100 <= status <= 599:
        raise TraceVeilError("invalid_status_filter")
    if args.query == "http_status" and args.status is None:
        raise TraceVeilError("invalid_status_filter")
    if args.query == "missing_module" and args.status is not None:
        raise TraceVeilError("incompatible_query_fields")
    if args.query == "default" and (args.status is not None or args.allow_module):
        raise TraceVeilError("incompatible_query_fields")
    if any(not _valid_module_name(name) for name in args.allow_module):
        raise TraceVeilError("invalid_allowed_modules")
    if args.allow_module and args.status is not None:
        raise TraceVeilError("incompatible_query_fields")
    if args.query == "missing_module" and not args.allow_module and args.command == "prepare":
        pass
    if args.query is None and args.status is None:
        args.query = "missing_module" if args.allow_module else "default"


MAX_SCHEMA_BYTES = 1024 * 1024
MAX_LINE_BYTES = 1024 * 1024
MAX_INPUT_BYTES = 128 * 1024 * 1024
MAX_RECORDS = 100_000


class _Parser(argparse.ArgumentParser):
    def error(self, message):
        raise TraceVeilError("invalid_arguments")


def _pairs(items):
    result = {}
    for name, value in items:
        if name in result:
            raise TraceVeilError("duplicate_json_key")
        result[name] = value
    return result


def _constant(value):
    raise TraceVeilError("nonfinite_json_number")


def _decode(raw, first=False):
    try:
        text = raw.decode("utf-8-sig" if first else "utf-8")
        return json.loads(text, object_pairs_hook=_pairs, parse_constant=_constant)
    except UnicodeError:
        raise TraceVeilError("invalid_utf8") from None
    except RecursionError:
        raise TraceVeilError("input_too_deep") from None
    except (ValueError, OverflowError) as exc:
        if isinstance(exc, TraceVeilError):
            raise
        raise TraceVeilError("invalid_json") from None


def _read_schema(path):
    with Path(path).open("rb") as stream:
        raw = stream.read(MAX_SCHEMA_BYTES + 1)
    if len(raw) > MAX_SCHEMA_BYTES:
        raise TraceVeilError("schema_too_large")
    return load_schema(_decode(raw, first=True))


def _read_records(path):
    records, total = [], 0
    with Path(path).open("rb") as stream:
        while True:
            raw = stream.readline(MAX_LINE_BYTES + 1)
            if not raw:
                break
            index = len(records) + 1
            total += len(raw)
            if len(raw) > MAX_LINE_BYTES or total > MAX_INPUT_BYTES or index > MAX_RECORDS:
                raise TraceVeilError("input_limit_exceeded", index)
            try:
                record = _decode(raw, first=index == 1)
                if type(record) is not dict:
                    raise TraceVeilError("record_not_object")
            except TraceVeilError as exc:
                raise TraceVeilError(exc.code, index) from None
            records.append(record)
    return records


def _write_new(path, text):
    """Exclusive creation prevents overwriting sources, keys, or earlier results."""
    try:
        stream = Path(path).open("x", encoding="utf-8", newline="\n")
    except FileExistsError:
        raise TraceVeilError("output_exists") from None
    try:
        with stream:
            stream.write(text)
    except BaseException:
        Path(path).unlink(missing_ok=True)
        raise


def _parser():
    parser = _Parser(prog="traceveil", description="Audit consistent renaming in ordered JSONL logs.")
    parser.add_argument("--version", action="version", version="traceveil 0.1.0")
    commands = parser.add_subparsers(dest="command", required=True)
    audit = commands.add_parser("verify", help="Compare original and pseudonymized logs locally.")
    audit.add_argument("before")
    audit.add_argument("after")
    audit.add_argument("--schema", required=True)
    audit.add_argument("--report")
    audit.add_argument("--max-issues", type=int, default=100)
    rename = commands.add_parser("transform", help="Reference entity-only HMAC renaming; text stays unchanged.")
    rename.add_argument("input")
    rename.add_argument("--schema", required=True)
    rename.add_argument("--output", required=True)
    rename.add_argument("--key-file", help="Optional binary key; otherwise use a fresh, unsaved random key.")
    demo = commands.add_parser("demo", help="Run the offline synthetic 504 correlation demonstration.")
    demo.add_argument("--json", action="store_true", help="Print the checked synthetic demonstration summary as JSON.")
    scan = commands.add_parser("scan", help="Scan one explicitly selected local source without creating share files.")
    scan.add_argument("source", nargs="?", default="-", help="Input path, or '-' / omitted for standard input.")
    scan.add_argument("--kind", required=True, help="request-jsonl, python-traceback, terminal-text, or an unknown kind for review.")
    prepare = commands.add_parser("prepare", help="Create and independently verify a local share candidate.")
    prepare.add_argument("--source", action="append", default=[], help="Explicit source path; repeat for multiple sources.")
    prepare.add_argument("--kind", action="append", default=[], help="Source kind; repeat once per source or supply one kind for all.")
    prepare.add_argument("--format", choices=("markdown", "jsonl"), default="markdown")
    prepare.add_argument("--out", help="Exclusively create a new file with the verified candidate bytes.")
    prepare.add_argument("--question", default="")
    prepare.add_argument("--query", choices=("default", "http_status", "missing_module"), default=None)
    prepare.add_argument("--status", type=int, action="append", default=[])
    prepare.add_argument("--allow-module", action="append", default=[])
    audit = commands.add_parser("audit", help="Independently verify a candidate against explicitly selected local sources.")
    audit.add_argument("--source", action="append", default=[], help="Explicit source path; repeat for multiple sources.")
    audit.add_argument("--kind", action="append", default=[], help="Source kind; repeat once per source or supply one kind for all.")
    audit.add_argument("--candidate", action="append", required=True, help="One candidate path, or '-' for standard input.")
    audit.add_argument("--profile", action="append", default=[], help="Optional profile: request, traceback, terminal, mixed, or demo_504.")
    audit.add_argument("--query", choices=("default", "http_status", "missing_module"), default=None)
    audit.add_argument("--status", type=int, action="append", default=[])
    audit.add_argument("--allow-module", action="append", default=[])
    audit.add_argument(
        "--external-map",
        choices=("auto", "none", "external-jsonl-v1", "external-bundle-v1"),
        default="auto",
    )
    audit.add_argument("--credential-out", help="Exclusively write local audit provenance JSON.")
    bench = commands.add_parser("bench", help="Run the offline synthetic A-E benchmark (dev default; release locked).")
    bench.add_argument("--suite", choices=("dev", "validation", "release"), default="dev")
    bench.add_argument("--seed", type=int, default=20261216)
    bench.add_argument("--release-manifest", help="Explicit owner-approved manifest required for --suite release.")
    bench.add_argument("--history-dir", help="Required for --suite release. Directory storing non-overwriting release benchmark records.")
    return parser


def main(argv=None):
    try:
        args = _parser().parse_args(argv)
        if args.command == "demo":
            from .v2.demo import build_demo_summary, render_demo_summary
            summary = build_demo_summary()
            text = json.dumps(summary, ensure_ascii=True, indent=2) + "\n" if args.json else render_demo_summary(summary)
            sys.stdout.write(text)
            return 0
        if args.command == "scan":
            from .v2.contracts import InputKind
            from .v2.ingest import file_input, read_sources, stdin_input
            from .v2.scan_service import scan_source, unsupported_input_report

            kinds = {
                "request-jsonl": InputKind.REQUEST_JSONL,
                "request_jsonl": InputKind.REQUEST_JSONL,
                "python-traceback": InputKind.PYTHON_TRACEBACK,
                "python_traceback": InputKind.PYTHON_TRACEBACK,
                "terminal-text": InputKind.TERMINAL_TEXT,
                "terminal_text": InputKind.TERMINAL_TEXT,
            }
            declared_kind = kinds.get(args.kind)
            if declared_kind is None:
                report = unsupported_input_report()
            else:
                request = stdin_input(declared_kind=declared_kind) if args.source == "-" else file_input(
                    args.source, declared_kind=declared_kind,
                )
                source, = read_sources(
                    [request],
                    stdin=getattr(sys.stdin, "buffer", None) if request.origin.value == "stdin" else None,
                )
                report = scan_source(source)
            sys.stdout.write(report.to_public_json(indent=2))
            return int(report.exit_code)
        if args.command == "prepare":
            from .v2.contracts import EnvelopeFormat, InputKind
            from .v2.ingest import file_input, read_sources, stdin_input
            from .v2.safe_io import ensure_output_not_input, write_exclusive_bytes
            from .v2.service import prepare_candidate

            _validate_local_query_args(args)
            source_paths = list(args.source) if args.source else ["-"]
            kind_names = {
                "request-jsonl": InputKind.REQUEST_JSONL,
                "request_jsonl": InputKind.REQUEST_JSONL,
                "python-traceback": InputKind.PYTHON_TRACEBACK,
                "python_traceback": InputKind.PYTHON_TRACEBACK,
                "terminal-text": InputKind.TERMINAL_TEXT,
                "terminal_text": InputKind.TERMINAL_TEXT,
                "unknown": InputKind.UNKNOWN,
            }
            if not args.kind:
                selected_kinds = [InputKind.UNKNOWN] * len(source_paths)
            elif len(args.kind) == 1:
                kind = kind_names.get(args.kind[0])
                if kind is None:
                    raise TraceVeilError("invalid_arguments")
                selected_kinds = [kind] * len(source_paths)
            elif len(args.kind) == len(source_paths):
                selected_kinds = [kind_names.get(name) for name in args.kind]
                if any(kind is None for kind in selected_kinds):
                    raise TraceVeilError("invalid_arguments")
            else:
                raise TraceVeilError("invalid_arguments")

            if (args.query == "http_status" or args.status is not None) and InputKind.REQUEST_JSONL not in selected_kinds:
                raise TraceVeilError("incompatible_query_fields")
            if (args.query == "missing_module" or args.allow_module) and InputKind.PYTHON_TRACEBACK not in selected_kinds:
                raise TraceVeilError("incompatible_query_fields")

            requests = [
                stdin_input(declared_kind=kind) if path == "-"
                else file_input(path, declared_kind=kind)
                for path, kind in zip(source_paths, selected_kinds)
            ]
            sources = read_sources(
                requests,
                stdin=getattr(sys.stdin, "buffer", None) if any(path == "-" for path in source_paths) else None,
                question=args.question,
            )
            envelope = EnvelopeFormat.MARKDOWN if args.format == "markdown" else EnvelopeFormat.JSONL
            outcome = prepare_candidate(
                sources, envelope_format=envelope, question=args.question,
                query=None if args.query == "default" and args.status is None and not args.allow_module else _local_query(args),
            )
            if args.out is not None and outcome.exit_code == 0 and outcome.snapshot is not None:
                ensure_output_not_input(args.out, source_paths)
                write_exclusive_bytes(args.out, outcome.snapshot.payload_bytes)
            sys.stdout.write(outcome.report.to_public_json(indent=2))
            return outcome.exit_code
        if args.command == "audit":
            from .v2.contracts import InputKind, MAX_CANDIDATE_BYTES, SUPPORTED_PROFILES
            from .v2.ingest import file_input, read_sources, stdin_input
            from .v2.safe_io import ensure_output_not_input, write_exclusive_bytes
            from .v2.service import audit_candidate

            _validate_local_query_args(args, audit=True)
            source_paths = list(args.source)
            if not source_paths or len(args.candidate) != 1 or len(args.profile) > 1:
                raise TraceVeilError("invalid_arguments")
            candidate_path = args.candidate[0]
            if candidate_path == "-" and "-" in source_paths:
                # The CLI has one stdin stream. It cannot be both a source and a candidate.
                raise TraceVeilError("invalid_arguments")

            kind_names = {
                "request-jsonl": InputKind.REQUEST_JSONL,
                "request_jsonl": InputKind.REQUEST_JSONL,
                "python-traceback": InputKind.PYTHON_TRACEBACK,
                "python_traceback": InputKind.PYTHON_TRACEBACK,
                "terminal-text": InputKind.TERMINAL_TEXT,
                "terminal_text": InputKind.TERMINAL_TEXT,
                "unknown": InputKind.UNKNOWN,
            }
            if not args.kind:
                selected_kinds = [InputKind.UNKNOWN] * len(source_paths)
            elif len(args.kind) == 1:
                kind = kind_names.get(args.kind[0])
                if kind is None:
                    raise TraceVeilError("invalid_arguments")
                selected_kinds = [kind] * len(source_paths)
            elif len(args.kind) == len(source_paths):
                selected_kinds = [kind_names.get(name) for name in args.kind]
                if any(kind is None for kind in selected_kinds):
                    raise TraceVeilError("invalid_arguments")
            else:
                raise TraceVeilError("invalid_arguments")

            profile = args.profile[0] if args.profile else None
            if profile is not None and profile not in SUPPORTED_PROFILES:
                raise TraceVeilError("invalid_arguments")
            if (args.query == "http_status" or args.status is not None) and profile not in (None, "request", "mixed", "demo_504"):
                raise TraceVeilError("incompatible_query_fields")
            if (args.query == "http_status" or args.status is not None) and InputKind.REQUEST_JSONL not in selected_kinds:
                raise TraceVeilError("incompatible_query_fields")
            if (args.query == "missing_module" or args.allow_module) and InputKind.PYTHON_TRACEBACK not in selected_kinds:
                raise TraceVeilError("incompatible_query_fields")
            if (args.query == "missing_module" or args.allow_module) and profile is not None and profile not in ("traceback", "mixed"):
                raise TraceVeilError("incompatible_query_fields")

            requests = [
                stdin_input(declared_kind=kind) if path == "-"
                else file_input(path, declared_kind=kind)
                for path, kind in zip(source_paths, selected_kinds)
            ]
            sources = read_sources(
                requests,
                stdin=getattr(sys.stdin, "buffer", None) if "-" in source_paths else None,
            )

            candidate_bytes = None
            try:
                if candidate_path == "-":
                    candidate_stream = getattr(sys.stdin, "buffer", None)
                    if candidate_stream is not None:
                        candidate_bytes = candidate_stream.read(MAX_CANDIDATE_BYTES + 1)
                else:
                    with Path(candidate_path).open("rb") as candidate_stream:
                        candidate_bytes = candidate_stream.read(MAX_CANDIDATE_BYTES + 1)
            except (OSError, ValueError):
                pass
            if type(candidate_bytes) is not bytes:
                raise TraceVeilError("candidate_read_error") from None

            outcome = audit_candidate(
                sources, candidate_bytes, profile=profile,
                query=None if args.query == "default" and args.status is None and not args.allow_module else _local_query(args),
                external_mapping=args.external_map,
                evidence_source="user_supplied_candidate",
            )
            if args.credential_out is not None:
                ensure_output_not_input(args.credential_out, [*source_paths, candidate_path])
                credential_bytes = (
                    json.dumps(outcome.to_local_credential(), ensure_ascii=True, indent=2) + "\n"
                ).encode("utf-8")
                write_exclusive_bytes(args.credential_out, credential_bytes)
            sys.stdout.write(outcome.report.to_public_json(indent=2))
            return int(outcome.report.exit_code)
        if args.command == "bench":
            from .v2.bench_runner import run_benchmark_suite
            from .v2.bench_spec import BenchSpecError

            try:
                if args.suite == "release":
                    from .v2.release_bench import run_release_benchmark

                    manifest_path = Path(args.release_manifest) if args.release_manifest else None
                    history_dir = Path(args.history_dir) if args.history_dir else None
                    summary = run_release_benchmark(manifest_path, history_dir=history_dir)
                else:
                    summary = run_benchmark_suite(suite=args.suite, seed=args.seed)
            except BenchSpecError as exc:
                raise TraceVeilError(exc.code) from None
            sys.stdout.write(json.dumps(summary, ensure_ascii=True, indent=2) + "\n")
            return 0
        if args.command == "verify":
            schema = _read_schema(args.schema)
            report = verify(_read_records(args.before), _read_records(args.after), schema, max_issues=args.max_issues)
            text = json.dumps(report, ensure_ascii=True, indent=2) + "\n"
            if args.report:
                _write_new(args.report, text)
            sys.stdout.write(text)
            return 0 if report["status"] == "PASS" else 1
        schema = _read_schema(args.schema)
        key = None
        if args.key_file:
            with Path(args.key_file).open("rb") as stream:
                key = stream.read(4097)
            if not key or len(key) > 4096:
                raise TraceVeilError("invalid_key_file")
        output = transform(_read_records(args.input), schema, key=key)
        text = "".join(json.dumps(record, ensure_ascii=True, separators=(",", ":")) + "\n" for record in output)
        _write_new(args.output, text)
        sys.stdout.write(json.dumps({"status": "WRITTEN", "records": len(output), "text_fields_changed": False}) + "\n")
        return 0
    except TraceVeilError as exc:
        error = {"code": exc.code}
        if exc.record_index is not None:
            error["record_index"] = exc.record_index
    except OSError:
        error = {"code": "io_error"}
    except RecursionError:
        error = {"code": "input_too_deep"}
    except Exception:
        # Do not disclose source values via a traceback from an unexpected failure.
        error = {"code": "internal_error"}
    sys.stderr.write(json.dumps({"error": error}, ensure_ascii=True) + "\n")
    return 2
