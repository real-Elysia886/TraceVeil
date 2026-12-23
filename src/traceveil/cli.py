"""Local-only CLI. Input values and underlying errors never reach stderr."""

import argparse
from collections.abc import Sequence
import json
import sys
from pathlib import Path

from .core import TraceVeilError, load_schema, transform, verify
from .v2.contracts import (
    MAX_CANDIDATE_BYTES,
    SUPPORTED_PROFILES,
    AuditReport,
    EnvelopeFormat,
    InputKind,
    LocalDiagnosticQuery,
    QueryKind,
    SectionStatus,
    Source,
)
from .v2.ingest import file_input, read_sources, stdin_input
from .v2.safe_io import ensure_output_not_input, write_exclusive_bytes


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
    except TraceVeilError:
        raise
    except (ValueError, OverflowError):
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


_KIND_NAMES = {name: kind for kind in InputKind for name in (kind.value, kind.value.replace("_", "-"))}


def _local_query(args: argparse.Namespace) -> LocalDiagnosticQuery | None:
    """Infer the shorthand query and keep CLI error codes independent of input I/O."""
    if len(args.status) > 1:
        raise TraceVeilError("invalid_status_filter")
    status = args.status[0] if args.status else None
    if status is not None and not 100 <= status <= 599:
        raise TraceVeilError("invalid_status_filter")
    if args.query is not None:
        kind = QueryKind(args.query)
    elif status is not None:
        kind = QueryKind.HTTP_STATUS
    elif args.allow_module:
        kind = QueryKind.MISSING_MODULE
    else:
        return None

    if kind is QueryKind.DEFAULT:
        if status is not None or args.allow_module:
            raise TraceVeilError("incompatible_query_fields")
        return None
    if kind is QueryKind.HTTP_STATUS and status is None:
        raise TraceVeilError("invalid_status_filter")
    if kind is QueryKind.MISSING_MODULE and status is not None:
        raise TraceVeilError("incompatible_query_fields")
    return LocalDiagnosticQuery(kind, status_filter=status, allowed_modules=frozenset(args.allow_module))


def _read_sources(
    paths: list[str],
    kinds: list[InputKind],
    *,
    question: str = "",
) -> tuple[Source, ...]:
    requests = (
        stdin_input(declared_kind=kind) if path == "-" else file_input(path, declared_kind=kind)
        for path, kind in zip(paths, kinds, strict=True)
    )
    return read_sources(requests, question=question)


def _query_sources(
    paths: list[str],
    kind_names: list[str],
    query: LocalDiagnosticQuery | None,
    *,
    profile: str | None = None,
    question: str = "",
) -> tuple[Source, ...]:
    if not kind_names:
        kinds = [InputKind.UNKNOWN] * len(paths)
    else:
        if len(kind_names) not in (1, len(paths)):
            raise TraceVeilError("invalid_arguments")
        try:
            kinds = [_KIND_NAMES[name] for name in kind_names]
        except KeyError:
            raise TraceVeilError("invalid_arguments") from None
        if len(kinds) == 1:
            kinds *= len(paths)

    if profile is not None and profile not in SUPPORTED_PROFILES:
        raise TraceVeilError("invalid_arguments")
    if query is not None:
        if query.kind is QueryKind.HTTP_STATUS:
            if InputKind.REQUEST_JSONL not in kinds or profile not in (None, "request", "mixed", "demo_504"):
                raise TraceVeilError("incompatible_query_fields")
        elif query.kind is QueryKind.MISSING_MODULE:
            if InputKind.PYTHON_TRACEBACK not in kinds or profile not in (None, "traceback", "mixed"):
                raise TraceVeilError("incompatible_query_fields")
    return _read_sources(paths, kinds, question=question)


def _read_candidate(path: str) -> bytes:
    try:
        if path == "-":
            stream = getattr(sys.stdin, "buffer", None)
            data = stream.read(MAX_CANDIDATE_BYTES + 1) if stream is not None else None
        else:
            with Path(path).open("rb") as stream:
                data = stream.read(MAX_CANDIDATE_BYTES + 1)
    except (OSError, ValueError):
        raise TraceVeilError("candidate_read_error") from None
    if type(data) is not bytes:
        raise TraceVeilError("candidate_read_error")
    return data


def _print_report(report: AuditReport) -> int:
    sys.stdout.write(report.to_public_json(indent=2))
    return int(report.exit_code)


def _scan(args: argparse.Namespace) -> int:
    from .v2.scan_service import scan_source, unsupported_input_report

    kind = _KIND_NAMES.get(args.kind, InputKind.UNKNOWN)
    if kind is InputKind.UNKNOWN:
        return _print_report(unsupported_input_report())
    source, = _read_sources([args.source], [kind])
    return _print_report(scan_source(source))


def _prepare(args: argparse.Namespace) -> int:
    from .v2.service import prepare_candidate

    query = _local_query(args)
    paths = args.source or ["-"]
    sources = _query_sources(paths, args.kind, query, question=args.question)
    outcome = prepare_candidate(
        sources,
        envelope_format=EnvelopeFormat(args.format),
        question=args.question,
        query=query,
    )
    if args.out is not None and outcome.exit_code == 0 and outcome.snapshot is not None:
        ensure_output_not_input(args.out, paths)
        write_exclusive_bytes(args.out, outcome.snapshot.payload_bytes)
    return _print_report(outcome.report)


def _audit(args: argparse.Namespace) -> int:
    from .v2.service import audit_candidate

    query = _local_query(args)
    if not args.source or len(args.candidate) != 1 or len(args.profile) > 1:
        raise TraceVeilError("invalid_arguments")
    candidate = args.candidate[0]
    if candidate == "-" and "-" in args.source:
        raise TraceVeilError("invalid_arguments")
    profile = args.profile[0] if args.profile else None
    sources = _query_sources(args.source, args.kind, query, profile=profile)
    outcome = audit_candidate(
        sources,
        _read_candidate(candidate),
        profile=profile,
        query=query,
        external_mapping=args.external_map,
        evidence_source="user_supplied_candidate",
    )
    if args.credential_out is not None:
        ensure_output_not_input(args.credential_out, [*args.source, candidate])
        text = json.dumps(outcome.to_local_credential(), ensure_ascii=True, indent=2) + "\n"
        write_exclusive_bytes(args.credential_out, text.encode("utf-8"))
    return _print_report(outcome.report)


def _disclose(args: argparse.Namespace) -> int:
    """Create a minimum-disclosure witness and audit its exact bytes locally."""
    from .v2.disclosure import (
        audit_request_disclosure,
        _plan_request_disclosure_with_adapters,
        render_request_disclosure,
    )
    from .v2.project import project_validated_sources
    from .v2.render import sanitize_question_text
    from .v2.contracts import SHARE_FORMAT_V2, ShareHeader

    if len(args.status) != 1 or not args.source:
        raise TraceVeilError("invalid_status_filter")
    query = _local_query(args)
    if query is None or query.kind is not QueryKind.HTTP_STATUS:
        raise TraceVeilError("invalid_status_filter")
    sources = _query_sources(
        args.source,
        args.kind,
        query,
        profile="request",
        question=args.question,
    )
    plan, parsed_requests = _plan_request_disclosure_with_adapters(
        sources, target_status=args.status[0]
    )
    if plan.status is not SectionStatus.PASS:
        report = {**plan.to_public_dict(), "exit_code": plan.exit_code}
        sys.stdout.write(json.dumps(report, ensure_ascii=True, indent=2) + "\n")
        return plan.exit_code

    projection = project_validated_sources(
        sources,
        profile="request",
        question=args.question,
        query=query,
        parsed_requests=parsed_requests,
    )
    # Drop full parsed source fields before the independent audit reparses them.
    del parsed_requests
    rendered = render_request_disclosure(
        projection,
        plan,
        envelope_format=EnvelopeFormat(args.format),
    )
    checked = audit_request_disclosure(
        sources,
        rendered.payload_bytes,
        target_status=args.status[0],
        expected_header=ShareHeader(
            format=SHARE_FORMAT_V2,
            version=2,
            profile="request",
            question=sanitize_question_text(args.question),
        ).to_dict(),
    )
    report = {
        **checked.to_public_dict(),
        "plan": plan.to_public_dict(),
        "candidate": rendered.to_public_dict(),
    }
    if args.out is not None and checked.exit_code == 0:
        ensure_output_not_input(args.out, args.source)
        write_exclusive_bytes(args.out, rendered.payload_bytes)
    sys.stdout.write(json.dumps(report, ensure_ascii=True, indent=2) + "\n")
    return checked.exit_code


def _demo(args: argparse.Namespace) -> int:
    from .v2.demo import build_demo_summary, render_demo_summary

    summary = build_demo_summary()
    text = json.dumps(summary, ensure_ascii=True, indent=2) + "\n" if args.json else render_demo_summary(summary)
    sys.stdout.write(text)
    return 0


def _bench(args: argparse.Namespace) -> int:
    from .v2.bench_spec import BenchSpecError

    try:
        if args.suite == "release":
            from .v2.release_bench import run_release_benchmark

            manifest = Path(args.release_manifest) if args.release_manifest else None
            history = Path(args.history_dir) if args.history_dir else None
            summary = run_release_benchmark(manifest, history_dir=history)
        else:
            from .v2.bench_runner import run_benchmark_suite

            summary = run_benchmark_suite(suite=args.suite, seed=args.seed)
    except BenchSpecError as exc:
        raise TraceVeilError(exc.code) from None
    sys.stdout.write(json.dumps(summary, ensure_ascii=True, indent=2) + "\n")
    return 0


def _verify(args: argparse.Namespace) -> int:
    schema = _read_schema(args.schema)
    report = verify(_read_records(args.before), _read_records(args.after), schema, max_issues=args.max_issues)
    text = json.dumps(report, ensure_ascii=True, indent=2) + "\n"
    if args.report:
        _write_new(args.report, text)
    sys.stdout.write(text)
    return 0 if report["status"] == "PASS" else 1


def _transform(args: argparse.Namespace) -> int:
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


def _add_query_arguments(command: argparse.ArgumentParser) -> None:
    command.add_argument(
        "--source", action="append", default=[],
        help="Local input path or '-' for stdin. Repeat for each source.",
    )
    command.add_argument(
        "--kind", action="append", default=[],
        help="request-jsonl, python-traceback, terminal-text or unknown. Supply one for all inputs or one per source.",
    )
    command.add_argument("--query", choices=tuple(kind.value for kind in QueryKind))
    command.add_argument("--status", type=int, action="append", default=[], help="Select one HTTP status (100-599).")
    command.add_argument(
        "--allow-module", action="append", default=[],
        help="Allow one exact missing module name. Repeat for additional names.",
    )


def _parser() -> argparse.ArgumentParser:
    parser = _Parser(prog="traceveil", description="Prepare and audit pseudonymized logs locally.")
    parser.add_argument("--version", action="version", version="traceveil 0.1.0")
    commands = parser.add_subparsers(dest="command", required=True)

    compare = commands.add_parser("verify", help="Compare original and pseudonymized logs locally.")
    compare.set_defaults(handler=_verify)
    compare.add_argument("before")
    compare.add_argument("after")
    compare.add_argument("--schema", required=True)
    compare.add_argument("--report")
    compare.add_argument("--max-issues", type=int, default=100)

    rename = commands.add_parser("transform", help="Rename entities with HMAC and keep text unchanged.")
    rename.set_defaults(handler=_transform)
    rename.add_argument("input")
    rename.add_argument("--schema", required=True)
    rename.add_argument("--output", required=True)
    rename.add_argument("--key-file", help="Optional binary key. The default is a fresh, unsaved random key.")

    demo = commands.add_parser("demo", help="Run the offline synthetic 504 correlation demonstration.")
    demo.set_defaults(handler=_demo)
    demo.add_argument("--json", action="store_true", help="Print the checked demonstration summary as JSON.")

    scan = commands.add_parser("scan", help="Scan one local source without creating share files.")
    scan.set_defaults(handler=_scan)
    scan.add_argument("source", nargs="?", default="-", help="Input path. Use '-' or omit it for stdin.")
    scan.add_argument(
        "--kind", required=True,
        help="request-jsonl, python-traceback or terminal-text. Other kinds need review.",
    )

    prepare = commands.add_parser(
        "prepare", help="Create and independently verify a local share candidate.",
        description="Read stdin if --source is omitted. Write a candidate only after verification passes.",
    )
    prepare.set_defaults(handler=_prepare)
    _add_query_arguments(prepare)
    prepare.add_argument("--format", choices=tuple(fmt.value for fmt in EnvelopeFormat), default="markdown")
    prepare.add_argument("--out", help="Create a new file with the verified candidate bytes.")
    prepare.add_argument("--question", default="", help="Question to sanitize and include in the candidate.")

    audit = commands.add_parser(
        "audit", help="Independently verify a candidate against local sources.",
        description="Specify at least one --source and one --candidate. Only one input may use stdin.",
    )
    audit.set_defaults(handler=_audit)
    _add_query_arguments(audit)
    audit.add_argument("--candidate", action="append", required=True, help="One candidate path, or '-' for stdin.")
    audit.add_argument(
        "--profile", action="append", default=[],
        help="Optional profile from " + ", ".join(sorted(SUPPORTED_PROFILES)),
    )
    audit.add_argument(
        "--external-map", choices=("auto", "none", "external-jsonl-v1", "external-bundle-v1"), default="auto",
    )
    audit.add_argument("--credential-out", help="Create a new file with local audit provenance JSON.")

    disclose = commands.add_parser(
        "disclose", help="Create the smallest currently supported HTTP witness and audit it locally.",
        description="Keep every answer endpoint, project only required fields, and write only after independent audit passes.",
    )
    disclose.set_defaults(handler=_disclose)
    _add_query_arguments(disclose)
    disclose.add_argument("--format", choices=tuple(fmt.value for fmt in EnvelopeFormat), default="markdown")
    disclose.add_argument("--out", help="Create a new file with the verified witness bytes.")
    disclose.add_argument("--question", default="", help="Optional question included in the witness header.")

    bench = commands.add_parser("bench", help="Run the offline synthetic A-E benchmark. Release is locked by default.")
    bench.set_defaults(handler=_bench)
    bench.add_argument("--suite", choices=("dev", "validation", "release"), default="dev")
    bench.add_argument("--seed", type=int, default=20261216)
    bench.add_argument("--release-manifest", help="Explicit owner-approved manifest required for --suite release.")
    bench.add_argument("--history-dir", help="Required for --suite release. Stores non-overwriting benchmark records.")
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    try:
        args = _parser().parse_args(argv)
        return args.handler(args)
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
