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
from .v2.ingest import SOURCE_ENCODINGS, file_input, read_sources, stdin_input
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
    encoding: str = "utf-8",
) -> tuple[Source, ...]:
    requests = (
        stdin_input(declared_kind=kind) if path == "-" else file_input(path, declared_kind=kind)
        for path, kind in zip(paths, kinds, strict=True)
    )
    return read_sources(requests, question=question, encoding=encoding)


def _query_sources(
    paths: list[str],
    kind_names: list[str],
    query: LocalDiagnosticQuery | None,
    *,
    profile: str | None = None,
    question: str = "",
    encoding: str = "utf-8",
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
    return _read_sources(paths, kinds, question=question, encoding=encoding)


def _read_candidate(path: str, limit: int = MAX_CANDIDATE_BYTES) -> bytes:
    try:
        if path == "-":
            stream = getattr(sys.stdin, "buffer", None)
            data = stream.read(limit + 1) if stream is not None else None
        else:
            with Path(path).open("rb") as stream:
                data = stream.read(limit + 1)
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
    source, = _read_sources([args.source], [kind], encoding=args.encoding)
    return _print_report(scan_source(source))


def _layout(args: argparse.Namespace, query: LocalDiagnosticQuery | None, count: int):
    from .v2.http_layout import DEFAULT_HTTP_LAYOUT, read_http_layout

    if not args.layout:
        return DEFAULT_HTTP_LAYOUT
    if (len(args.layout) != 1 or args.layout[0] == "-" or getattr(args, "demo", False)
            or query is None or query.kind is not QueryKind.HTTP_STATUS
            or any(_KIND_NAMES.get(k) is not InputKind.REQUEST_JSONL for k in getattr(args, "kind", []))):
        raise TraceVeilError("incompatible_query_fields")
    layout = read_http_layout(Path(args.layout[0]))
    layout.scopes(count)
    return layout


def _layout_kinds(args: argparse.Namespace) -> list[str]:
    return ["request-jsonl"] if args.layout and not args.kind else args.kind


def _prepare(args: argparse.Namespace) -> int:
    from .v2.service import prepare_candidate

    query = _local_query(args)
    paths = args.source or ["-"]
    layout = _layout(args, query, len(paths))
    sources = _query_sources(paths, _layout_kinds(args), query, question=args.question, encoding=args.encoding)
    outcome = prepare_candidate(
        sources,
        envelope_format=EnvelopeFormat(args.format),
        question=args.question,
        query=query,
        **layout.options(len(sources)),
    )
    if args.out is not None and outcome.exit_code == 0 and outcome.snapshot is not None:
        ensure_output_not_input(args.out, [*paths, *args.layout])
        write_exclusive_bytes(args.out, outcome.snapshot.payload_bytes)
    return _print_report(outcome.report)


def _brief_json(report: dict) -> str:
    """Use readable guidance on a capable console. Pipes retain ASCII-safe JSON."""
    if getattr(sys.stdout, "isatty", lambda: False)():
        text = json.dumps(report, ensure_ascii=False, indent=2)
        try:
            text.encode(getattr(sys.stdout, "encoding", None) or "ascii")
        except (UnicodeError, LookupError):
            pass
        else:
            return text
    return json.dumps(report, ensure_ascii=True, indent=2)


def _brief(args: argparse.Namespace) -> int:
    from .v2.brief import MAX_BRIEF_BYTES, audit_brief, prepare_brief

    query = _local_query(args)
    if args.demo:
        from .v2.demo_sample import BUNDLED_CASE504_DIR

        if args.source or args.kind or args.query or args.allow_module or args.allow_event:
            raise TraceVeilError("incompatible_query_fields")
        paths = [str(BUNDLED_CASE504_DIR / name) for name in ("gateway.jsonl", "app.jsonl")]
        query = query or LocalDiagnosticQuery(QueryKind.HTTP_STATUS, status_filter=504)
    else:
        if query is None:
            raise TraceVeilError("invalid_brief_query")
        paths = args.source or ["-"]
    kind = "request-jsonl" if query.kind is QueryKind.HTTP_STATUS else "python-traceback"
    layout = _layout(args, query, len(paths))
    sources = _query_sources(paths, args.kind or [kind], query, encoding=args.encoding)
    options = {"allowed_events": args.allow_event, "lang": args.lang or "zh", "layout": layout,
               "ask_table": args.ask_table}
    if args.command == "audit":
        candidate = _read_candidate(args.candidate[0], MAX_BRIEF_BYTES)
        if args.reply:
            from .v2.reply import MAX_REPLY_BYTES, check_reply_from_reader
            result = check_reply_from_reader(
                sources, candidate, lambda: _read_candidate(args.reply[0], MAX_REPLY_BYTES), query, **options,
            )
        else:
            result = audit_brief(sources, candidate, query, **options)
    else:
        result = prepare_brief(sources, query, **options)
        if args.out is not None and result.exit_code == 0 and result.payload_bytes is not None:
            ensure_output_not_input(args.out, [*paths, *args.layout])
            write_exclusive_bytes(args.out, result.payload_bytes)
    report = result.to_public_dict(lang=options["lang"])
    if args.encoding != "utf-8":
        report["source_encoding"] = args.encoding
        report["working_encoding"] = "utf-8"
    if args.demo:
        report["synthetic_demo"] = True
    sys.stdout.write(_brief_json(report) + "\n")
    return result.exit_code


def _audit(args: argparse.Namespace) -> int:
    from .v2.service import audit_candidate

    query = _local_query(args)
    if (not args.source and not (args.brief and args.demo)) or len(args.candidate) != 1 or len(args.profile) > 1:
        raise TraceVeilError("invalid_arguments")
    candidate = args.candidate[0]
    if len(args.reply) > 1 or [*args.source, candidate, *args.reply].count("-") > 1:
        raise TraceVeilError("invalid_arguments")
    if args.brief:
        if (args.disclosure or args.question is not None or args.profile
                or args.credential_out is not None or args.external_map != "auto"):
            raise TraceVeilError("incompatible_query_fields")
        return _brief(args)
    if args.lang is not None or args.allow_event or args.demo or args.reply or args.ask_table:
        raise TraceVeilError("incompatible_query_fields")
    layout = _layout(args, query, len(args.source))
    if args.disclosure:
        from .v2.disclosure import audit_request_disclosure

        if (
            query is None
            or query.kind is not QueryKind.HTTP_STATUS
            or args.profile not in ([], ["request"])
            or args.credential_out is not None
            or args.external_map != "auto"
        ):
            raise TraceVeilError("incompatible_query_fields")
        sources = _query_sources(
            args.source, _layout_kinds(args), query, profile="request", question=args.question or "",
            encoding=args.encoding,
        )
        result = audit_request_disclosure(
            sources,
            _read_candidate(args.candidate[0]),
            target_status=query.status_filter,
            question=args.question or "",
            header_version=2,
            **layout.options(len(sources)),
        )
        sys.stdout.write(json.dumps(result.to_public_dict(), ensure_ascii=True, indent=2) + "\n")
        return result.exit_code
    if args.question is not None:
        raise TraceVeilError("invalid_arguments")
    profile = args.profile[0] if args.profile else None
    sources = _query_sources(args.source, _layout_kinds(args), query, profile=profile, encoding=args.encoding)
    outcome = audit_candidate(
        sources,
        _read_candidate(candidate),
        profile=profile,
        query=query,
        external_mapping=args.external_map,
        evidence_source="user_supplied_candidate",
        **layout.options(len(sources)),
    )
    if args.credential_out is not None:
        ensure_output_not_input(args.credential_out, [*args.source, *args.layout, candidate])
        text = json.dumps(outcome.to_local_credential(), ensure_ascii=True, indent=2) + "\n"
        write_exclusive_bytes(args.credential_out, text.encode("utf-8"))
    return _print_report(outcome.report)


def _disclose(args: argparse.Namespace) -> int:
    """Create a minimum-disclosure witness and audit its exact bytes locally."""
    from .v2.disclosure import (
        audit_request_disclosure,
        _request_disclosure_header,
        _plan_request_disclosure_with_adapters,
        render_request_disclosure,
    )
    from .v2.project import project_validated_sources

    if len(args.status) != 1 or not args.source:
        raise TraceVeilError("invalid_status_filter")
    query = _local_query(args)
    if query is None or query.kind is not QueryKind.HTTP_STATUS:
        raise TraceVeilError("invalid_status_filter")
    layout = _layout(args, query, len(args.source))
    sources = _query_sources(
        args.source,
        _layout_kinds(args),
        query,
        profile="request",
        question=args.question,
        encoding=args.encoding,
    )
    plan, parsed_requests = _plan_request_disclosure_with_adapters(
        sources, target_status=args.status[0], **layout.options(len(sources))
    )
    if plan.status is not SectionStatus.PASS:
        report = {**plan.to_public_dict(), "exit_code": plan.exit_code}
        sys.stdout.write(json.dumps(report, ensure_ascii=True, indent=2) + "\n")
        return plan.exit_code

    disclosure_header = _request_disclosure_header(args.question, parsed_requests, version=2)

    projection = project_validated_sources(
        sources,
        profile="request",
        question="",
        query=query,
        parsed_requests=parsed_requests,
        **layout.options(len(sources)),
    )
    # Drop full parsed source fields before the independent audit reparses them.
    del parsed_requests
    rendered = render_request_disclosure(
        projection,
        plan,
        envelope_format=EnvelopeFormat(args.format),
        question=disclosure_header.question,
    )
    checked = audit_request_disclosure(
        sources,
        rendered.payload_bytes,
        target_status=args.status[0],
        question=args.question,
        header_version=2,
        **layout.options(len(sources)),
    )
    report = {
        **checked.to_public_dict(),
        "plan": plan.to_public_dict(),
        "candidate": rendered.to_public_dict(),
    }
    if args.out is not None and checked.exit_code == 0:
        ensure_output_not_input(args.out, [*args.source, *args.layout])
        write_exclusive_bytes(args.out, rendered.payload_bytes)
    sys.stdout.write(json.dumps(report, ensure_ascii=True, indent=2) + "\n")
    return checked.exit_code


def _diagnose_local(args: argparse.Namespace):
    from .v2.diagnosis import demo_diagnosis, diagnose

    if args.demo:
        if args.layout or args.source or len(args.status) > 1 or args.candidate:
            raise TraceVeilError("incompatible_query_fields")
        return demo_diagnosis(args.status[0] if args.status else 504)
    if not args.source or len(args.candidate) != 1 or len(args.status) != 1 or (
        [*args.source, *args.candidate].count("-") > 1
    ):
        raise TraceVeilError("invalid_arguments")
    query = LocalDiagnosticQuery(QueryKind.HTTP_STATUS, status_filter=args.status[0])
    layout = _layout(args, query, len(args.source))
    sources = _query_sources(args.source, ["request-jsonl"], query, encoding=args.encoding)
    return diagnose(sources, _read_candidate(args.candidate[0]), query.status_filter, layout=layout)


def _explain(args: argparse.Namespace) -> int:
    diagnosis = _diagnose_local(args)
    report = diagnosis.to_public_dict()
    report["synthetic_demo"] = args.demo
    report["replay_written"] = False
    if args.replay_out and diagnosis.replay_bytes is not None:
        ensure_output_not_input(args.replay_out, [*args.source, *args.candidate, *args.layout])
        write_exclusive_bytes(args.replay_out, diagnosis.replay_bytes)
        report["replay_written"] = True
    if args.json:
        sys.stdout.write(json.dumps(report, indent=2) + "\n")
    else:
        print(diagnosis.describe())
        print(f"完整核验退出码 {diagnosis.exit_code}，请用 audit 查看分项结论。")
        if args.replay_out:
            print("已保存三条合成记录的复现文件。" if report["replay_written"] else "本例不满足等数错联复现条件，未写文件。")
    return diagnosis.exit_code


def _replay(args: argparse.Namespace) -> int:
    from .v2.replay import replay, same_reduction

    verify_local = bool(args.demo or args.source or args.status or args.candidate or args.layout)
    if [args.packet, *args.source, *args.candidate].count("-") > 1:
        raise TraceVeilError("invalid_arguments")
    packet = _read_candidate(args.packet)
    report = replay(packet)
    code = 0 if report["reproduced"] else 1
    if verify_local:
        evidence = _diagnose_local(args)
        match = same_reduction(packet, evidence.replay_bytes)
        report["local_check"] = {
            "matches_reduction": match,
            "synthetic_demo": args.demo,
            "audit_exit_code": evidence.exit_code,
            "reason": evidence.reason,
        }
        if not match:
            code = evidence.exit_code if evidence.exit_code in (2, 3) else 1
    report["exit_code"] = code
    sys.stdout.write(json.dumps(report, indent=2) + "\n")
    return code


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

    explain = commands.add_parser(
        "explain", help="Locate a changed HTTP answer in a full share or aligned third-party JSONL.",
        description="Reports positions only. Retains the complete audit exit code, including 1 for a detected mismatch.",
    )
    explain.set_defaults(handler=_explain)
    explain.add_argument("--demo", action="store_true", help="Use a synthetic wrong association. Expected exit code 1.")
    explain.add_argument("--source", action="append", default=[], help="Original request JSONL. Repeat in original order.")
    explain.add_argument("--candidate", action="append", default=[])
    explain.add_argument("--status", type=int, action="append", default=[])
    explain.add_argument("--json", action="store_true", help="Emit a machine-readable local diagnosis.")
    explain.add_argument("--replay-out", help="New synthetic replay file, only for a verified equal-count alias error.")

    replay = commands.add_parser("replay", help="Recheck a synthetic equal-count counterexample offline.")
    replay.set_defaults(handler=_replay)
    replay.add_argument("packet", help="A JSON file produced by explain --replay-out.")
    replay.add_argument("--demo", action="store_true", help="Compare with the synthetic HTTP 504 or 200 example.")
    replay.add_argument("--source", action="append", default=[],
                        help="Optionally recompute the same reduction from local originals in their original order.")
    replay.add_argument("--candidate", action="append", default=[], help="Full local candidate for the same check.")
    replay.add_argument("--status", type=int, action="append", default=[], help="Local HTTP query to verify.")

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
    audit.add_argument(
        "--disclosure", action="store_true",
        help="Audit a minimum-disclosure request witness instead of a full-source candidate.",
    )
    audit.add_argument(
        "--question", default=None,
        help="Local question used to independently verify a disclosure title.",
    )
    audit.add_argument("--credential-out", help="Create a new file with local audit provenance JSON.")

    brief = commands.add_parser(
        "brief", help="Prepare a verified Markdown handoff for an issue or AI conversation.",
        description="Select --status for request JSONL or --allow-module for Python tracebacks. "
                    "Without --out only the local verification report is printed. No data is sent.",
    )
    brief.set_defaults(handler=_brief)
    _add_query_arguments(brief)
    brief.add_argument("--out", help="Create a new file only after the final brief passes verification.")
    audit.add_argument("--brief", action="store_true", help="Check a brief against the originals and local query.")
    audit.add_argument("--reply", action="append", default=[], metavar="FILE",
                       help="With --brief, also verify a recipient's cited fact table. Use - for stdin.")
    for command in (brief, audit):
        command.add_argument("--ask-table", action="store_true",
                             help="Use the fixed brief that requests a cited Markdown table instead of free text.")
        command.add_argument("--demo", action="store_true", help="Use only the packaged synthetic HTTP logs for a brief.")
        command.add_argument("--lang", choices=("zh", "en"), help="Brief and report guidance language, default zh.")
        command.add_argument("--allow-event", action="append", default=[],
                             help="Approve an additional exact public event identifier for a brief. Repeatable.")

    disclose = commands.add_parser(
        "disclose", help="Create and independently audit a minimal HTTP query witness.",
        description="Keep every answer endpoint, project only required fields, and write only after independent audit passes.",
    )
    disclose.set_defaults(handler=_disclose)
    _add_query_arguments(disclose)
    disclose.add_argument("--format", choices=tuple(fmt.value for fmt in EnvelopeFormat), default="markdown")
    disclose.add_argument("--out", help="Create a new file with the verified witness bytes.")
    disclose.add_argument("--question", default="", help="Optional question included in the witness header.")
    for command in (scan, brief, prepare, disclose, audit, explain, replay):
        command.add_argument("--source-encoding", action="append", default=[], choices=SOURCE_ENCODINGS,
                             help="Explicit source encoding, shared by all inputs. Default utf-8. "
                                  "utf-8-sig and utf-16 require a BOM. Candidates and replies stay UTF-8.")
    for command in (brief, prepare, disclose, audit, explain, replay):
        command.add_argument("--layout", action="append", default=[], metavar="FILE",
                             help="Local HTTP field paths and source groups in a traceveil-http-layout-v1 JSON file.")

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
        encodings = getattr(args, "source_encoding", [])
        if len(encodings) > 1 or encodings and (getattr(args, "demo", False)
                                               or args.command == "replay" and not args.source):
            raise TraceVeilError("invalid_source_encoding")
        args.encoding = encodings[0] if encodings else "utf-8"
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
