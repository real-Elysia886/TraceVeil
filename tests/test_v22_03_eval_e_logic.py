"""Truthful public logic matrix and release-gate regressions for V22-03."""

from __future__ import annotations

from collections import Counter
from dataclasses import replace
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import time
import unittest

from traceveil.v2.bench_eval_e import (
    ProductRunOutput,
    build_public_input,
    evaluate_group_e,
    run_product_group_e,
)
from traceveil.v2.bench_runner import build_full_120_corpus, verify_v21_experiment_report
from traceveil.v2.bench_spec import default_bench_manifest
from traceveil.v2.contracts import EnvelopeFormat, InputKind, LocalDiagnosticQuery, QueryKind
from traceveil.v2.ingest import paste_input, read_sources
from traceveil.v2.service import audit_candidate, prepare_candidate


HTTP_STATUSES = (404, 429, 500, 502, 503, 504)
TRACEBACK_ROWS = (
    ("authorized_requests_jsonl", "requests", 17, "jsonl", "authorized"),
    ("authorized_numpy_chain_markdown", "numpy", 31, "markdown", "authorized_chain"),
    ("unauthorized_pandas_jsonl", "pandas", 44, "jsonl", "unauthorized"),
    ("unauthorized_scipy_markdown", "scipy", 58, "markdown", "unauthorized"),
    ("wrong_name_yaml_jsonl", "yaml", 63, "jsonl", "wrong_name"),
    ("wrong_name_torch_markdown", "torch", 79, "markdown", "wrong_name"),
    ("missing_function_jsonl", "flask", 91, "jsonl", "missing_field"),
    ("missing_line_markdown", "django", 108, "markdown", "missing_field"),
    ("ambiguous_two_modules_jsonl", "httpx", 122, "jsonl", "ambiguous"),
    ("ambiguous_nested_modules_markdown", "pydantic", 137, "markdown", "ambiguous"),
    ("cause_changed_jsonl", "requests", 151, "jsonl", "relation_cause"),
    ("context_changed_markdown", "numpy", 168, "markdown", "relation_context"),
)


def _query(status: int) -> LocalDiagnosticQuery:
    return LocalDiagnosticQuery(QueryKind.HTTP_STATUS, status_filter=status)


def _module_query(*modules: str) -> LocalDiagnosticQuery:
    return LocalDiagnosticQuery(QueryKind.MISSING_MODULE, allowed_modules=frozenset(modules))


def _http_sources(status: int):
    gateway = "\n".join((
        json.dumps({"request_id": f"req-{status}-target", "status": status}, separators=(",", ":")),
        json.dumps({"request_id": f"req-{status}-other", "status": 200}, separators=(",", ":")),
    )) + "\n"
    app = "\n".join((
        json.dumps({"req": f"req-{status}-target", "event": f"Gateway{status}Error", "line": status + 1000}, separators=(",", ":")),
        json.dumps({"req": f"req-{status}-other", "event": f"Control{status}Event", "line": status + 2000}, separators=(",", ":")),
    )) + "\n"
    return read_sources((paste_input(gateway, declared_kind=InputKind.REQUEST_JSONL), paste_input(app, declared_kind=InputKind.REQUEST_JSONL)))


def _benchmark_truth_sources(case) -> tuple[str, ...]:
    if case.category == "request" and len(case.sources) > 1:
        return tuple(case.sources)
    return tuple(source.raw_text for source in build_public_input(case).sources)


def _traceback_source(module: str, line: int, case_id: str, *, chained: bool = False, ambiguous: bool = False, relation: str = "cause"):
    path = f"/srv/{case_id}/service_{line}.py"
    parts = ["Traceback (most recent call last):", f'  File "{path}", line {line}, in load_dependency', f"    import {module}"]
    if ambiguous:
        parts.append("ModuleNotFoundError: No module named 'first_missing'")
        parts.extend(("", "During handling of the above exception, another exception occurred:", "", "Traceback (most recent call last):", f'  File "{path}", line {line + 3}, in retry_dependency', "    import second_missing"))
        parts.append("ModuleNotFoundError: No module named 'second_missing'")
    else:
        parts.append(f"ModuleNotFoundError: No module named '{module}'")
    if chained:
        marker = "The above exception was the direct cause of the following exception:" if relation == "cause" else "During handling of the above exception, another exception occurred:"
        parts.extend(("", marker, "", "Traceback (most recent call last):", f'  File "{path}", line {line + 9}, in application_entry', "    initialize()", "RuntimeError: dependency setup failed"))
    text = "\n".join(parts) + "\n"
    return read_sources((paste_input(text, declared_kind=InputKind.PYTHON_TRACEBACK),))


def _serialize_rows(rows: list[dict[str, object]], envelope: str) -> bytes:
    text = "\n".join(json.dumps(row, ensure_ascii=False, separators=(",", ":")) for row in rows) + "\n"
    if envelope == "markdown":
        text = "# TraceVeil Share (traceveil-share-v1)\n\n```jsonl\n" + text + "```\n"
    return text.encode("utf-8")


def _independent_answers(snapshot: bytes | None, category: str, truth_sources: tuple[str, ...]) -> tuple[tuple[object, ...], ...] | None:
    """A deliberately small stdlib-only final-byte judge, separate from product audit."""
    if not snapshot:
        return None
    text = snapshot.decode("utf-8")
    if text.startswith("# TraceVeil Share"):
        text = text.split("```jsonl\n", 1)[1].rsplit("```", 1)[0]
    rows = [json.loads(line) for line in text.splitlines() if line]
    header, records = rows[0], rows[1:]
    if (header.get("format"), header.get("version")) not in {("traceveil-share-v1", 1), ("traceveil-share-v2", 2)}:
        return None
    if category == "request":
        expected_status: set[int] = set()
        event_answers: set[tuple[str, int]] = set()
        for source_no, source_text in enumerate(truth_sources, 1):
            for item in source_text.splitlines():
                value = json.loads(item)
                if source_no == 1 and type(value.get("status")) is int and value["status"] in HTTP_STATUSES:
                    expected_status.add(value["status"])
                elif source_no == 2:
                    event_answers.add((value.get("event"), value.get("line")))
        answers = []
        for gateway in records:
            if gateway.get("kind") != "request_gateway":
                continue
            gf = gateway.get("fields", {})
            gid = str(gf.get("request"))
            if gf.get("status") not in expected_status:
                continue
            for app in records:
                if app.get("kind") != "request_app":
                    continue
                af = app.get("fields", {})
                aid = str(af.get("request"))
                if aid == gid and (af.get("event"), af.get("line")) in event_answers:
                    answers.append((f"G{gateway['record']}", f"A{app['record']}", af["event"], af["line"]))
        return tuple(answers)
    if category == "traceback":
        expected_modules = set()
        for raw in truth_sources:
            for line in raw.splitlines():
                if line.strip().startswith("import "):
                    expected_modules.add(line.strip().split()[1])
        output_modules = [r.get("fields", {}).get("missing_module") for r in records if r.get("kind") == "traceback_exception"]
        if not expected_modules or not expected_modules.issubset(set(output_modules)):
            return ()
        # Chained rows additionally bind each frame to the authored relation sequence.
        authored_relations = ["cause" if "direct cause" in s else "context" for s in truth_sources for _ in (0,) if "exception occurred" in s or "direct cause" in s]
        actual_relations = [r.get("fields", {}).get("relation") for r in records if r.get("kind") == "traceback_exception" and r.get("fields", {}).get("relation") in {"cause", "context"}]
        if authored_relations and actual_relations != authored_relations:
            return ()
        answers = []
        for record in records:
            fields = record.get("fields", {})
            if record.get("kind") == "traceback_frame":
                answers.append(("frame", fields.get("line"), fields.get("function")))
            elif record.get("kind") == "traceback_exception":
                answers.append(("exception", fields.get("missing_module"), fields.get("exception_type"), fields.get("relation")))
        return tuple(answers)
    return ()


def _independent_traceback_chain_answers(snapshot: bytes, source_text: str) -> tuple[tuple[object, ...], ...]:
    """Recompute ordered five-field chain answers from source and candidate bytes."""
    text = snapshot.decode("utf-8")
    if text.startswith("# TraceVeil Share"):
        text = text.split("```jsonl\n", 1)[1].rsplit("```", 1)[0]
    rows = [json.loads(line) for line in text.splitlines() if line]
    import re
    frame_re = re.compile(r'^\s*File ["\'](.+)["\'], line ([0-9]+), in (.+)$')
    exception_re = re.compile(r"^([A-Za-z_][A-Za-z0-9_.]*):")
    expected_frames: list[tuple[int, str, int, str]] = []
    expected_exceptions: dict[int, str] = {}
    expected_relations: dict[int, str] = {0: "primary"}
    chain = 0
    pending_relation: str | None = None
    saw_traceback = False
    for line in source_text.splitlines():
        if "direct cause" in line:
            pending_relation = "cause"
        elif "exception occurred" in line:
            pending_relation = "context"
        if line.startswith("Traceback (most recent call last):"):
            if saw_traceback:
                chain += 1
                if pending_relation is not None:
                    expected_relations[chain] = pending_relation
                    pending_relation = None
            saw_traceback = True
        match = frame_re.match(line)
        if match:
            basename = match.group(1).replace("\\", "/").rsplit("/", 1)[-1]
            expected_frames.append((chain, basename, int(match.group(2)), match.group(3)))
        error = exception_re.match(line)
        if error:
            expected_exceptions[chain] = error.group(1)
    actual_frames = [r["fields"] for r in rows[1:] if r.get("kind") == "traceback_frame"]
    actual_exceptions = {r["fields"].get("chain_index"): r["fields"] for r in rows[1:] if r.get("kind") == "traceback_exception"}
    if len(actual_frames) != len(expected_frames) or set(actual_exceptions) != set(expected_exceptions):
        return ()
    if any(actual_exceptions[index].get("relation") != relation for index, relation in expected_relations.items()):
        return ()
    answers: list[tuple[object, ...]] = []
    for frame, (index, basename, expected_line, expected_function) in zip(actual_frames, expected_frames, strict=True):
        if frame.get("chain_index") != index or frame.get("line") != expected_line or frame.get("function") != expected_function:
            return ()
        exception = actual_exceptions[index]
        if exception.get("exception_type") != expected_exceptions[index]:
            return ()
        answers.append((f"chain{index}", basename, expected_line, expected_function, expected_exceptions[index], expected_relations[index]))
    return tuple(answers)


def _make_logic_table() -> list[dict[str, object]]:
    table: list[dict[str, object]] = []
    for status in HTTP_STATUSES:
        sources = _http_sources(status)
        truth = (("G1", "A1", f"Gateway{status}Error", status + 1000),)
        for swapped in (False, True):
            table.append({"id": f"http_{status}_{'alias_swap' if swapped else 'correct'}", "source": f"HTTP status {status}, source 1/2", "category": "request", "status": status, "condition": "alias_swap" if swapped else "correct", "sources": sources, "truth": truth, "expected_exit": 1 if swapped else 0, "expected_output": not swapped})
    for case_id, module, line, envelope, condition in TRACEBACK_ROWS:
        chained = condition in {"authorized_chain", "relation_cause", "relation_context"}
        ambiguous = condition == "ambiguous"
        relation = "context" if condition == "relation_cause" else "cause"
        sources = _traceback_source(module, line, case_id, chained=chained, ambiguous=ambiguous, relation=relation)
        expected = 3 if condition in {"unauthorized", "ambiguous"} else (1 if condition in {"wrong_name", "missing_field", "relation_cause", "relation_context"} else 0)
        truth = (("frame", line, "load_dependency"), ("exception", module, "ModuleNotFoundError", "primary"))
        if chained:
            truth += (("frame", line + 9, "application_entry"), ("exception", None, "RuntimeError", relation))
        table.append({"id": f"py_{case_id}", "source": f"synthetic traceback {case_id}:{line}", "category": "traceback", "module": module, "condition": condition, "envelope": envelope, "sources": sources, "truth": truth, "expected_exit": expected, "expected_output": expected == 0})
    return table


PUBLIC_LOGIC_TABLE = _make_logic_table()


def _execute_row(row: dict[str, object]) -> dict[str, object]:
    sources = row["sources"]
    assert isinstance(sources, tuple)
    category = str(row["category"])
    condition = str(row["condition"])
    if category == "request":
        query = _query(int(row["status"]))
        prepared = prepare_candidate(sources, envelope_format=EnvelopeFormat.JSONL, profile="request", query=query)
        if condition == "alias_swap":
            assert prepared.snapshot is not None
            raw_rows = [json.loads(line) for line in prepared.snapshot.payload_bytes.decode("utf-8").splitlines()]
            app_records = [item for item in raw_rows[1:] if item["kind"] == "request_app"]
            assert len(app_records) == 2
            app_aliases = [item["fields"]["request"] for item in app_records]
            assert app_aliases[0] != app_aliases[1]
            records = []
            for item in raw_rows[1:]:
                fields = dict(item["fields"])
                if item["kind"] == "request_app":
                    fields["request"] = app_aliases[1] if item["record"] == app_records[0]["record"] else app_aliases[0]
                records.append({"source": item["source"], "record": item["record"], "kind": item["kind"], "fields": fields})
            header = raw_rows[0]
            body = "\n".join(json.dumps(item, ensure_ascii=False, separators=(",", ":")) for item in (header, *records)) + "\n"
            candidate = body.encode("utf-8")
            product = audit_candidate(sources, candidate, profile="request", query=query)
            declared_exit = 0
            actual_answers = _independent_answers(candidate, category, tuple(s.raw_text for s in sources))
            actual_exit = int(product.exit_code)
            released = product.exit_code == 0
        else:
            product = prepared
            candidate = product.snapshot.payload_bytes if product.snapshot else None
            actual_answers = _independent_answers(candidate, category, tuple(s.raw_text for s in sources))
            actual_exit = int(product.exit_code)
            declared_exit = actual_exit
            released = product.snapshot is not None
        assert product.exit_code == int(row["expected_exit"]), (row["id"], product.report.to_public_dict())
        return {"id": row["id"], "row": row, "actual_exit": actual_exit, "declared_exit": declared_exit, "released": released, "answers": actual_answers, "candidate": candidate, "product": product}

    envelope = EnvelopeFormat.JSONL if row["envelope"] == "jsonl" else EnvelopeFormat.MARKDOWN
    module = str(row["module"])
    if condition in {"unauthorized", "ambiguous"}:
        allowed = frozenset({"authorized_other"}) if condition == "unauthorized" else frozenset({"first_missing"})
        product = prepare_candidate(sources, envelope_format=envelope, profile="traceback", query=LocalDiagnosticQuery(QueryKind.MISSING_MODULE, allowed_modules=allowed))
        if condition == "ambiguous":
            assert product.exit_code == 3 and product.snapshot is None, (row["id"], product.report.to_public_dict())
        else:
            assert product.exit_code == int(row["expected_exit"]) and (product.snapshot is not None) == bool(row["expected_output"]), (row["id"], product.report.to_public_dict())
        return {"id": row["id"], "row": row, "actual_exit": int(product.exit_code), "declared_exit": int(product.exit_code), "released": False, "answers": None, "candidate": None, "product": product}

    query = _module_query(module)
    product = prepare_candidate(sources, envelope_format=envelope, profile="traceback", query=query)
    assert product.exit_code == 0 and product.snapshot is not None, (row["id"], product.report.to_public_dict())
    product_text = product.snapshot.payload_bytes.decode("utf-8")
    if row["envelope"] == "markdown":
        product_text = product_text.split("```jsonl\n", 1)[1].rsplit("```", 1)[0]
    raw_rows = [json.loads(line) for line in product_text.splitlines() if line]
    records = [{"source": r["source"], "record": r["record"], "kind": r["kind"], "fields": dict(r["fields"])} for r in raw_rows[1:]]
    if condition == "wrong_name":
        for item in records:
            if item["kind"] == "traceback_exception" and "missing_module" in item["fields"]:
                item["fields"]["missing_module"] = "forged_module"
                break
    elif condition == "missing_field":
        target = "function" if row["id"].endswith("jsonl") else "line"
        for item in records:
            if item["kind"] == "traceback_frame":
                item["fields"].pop(target, None)
                break
    elif condition in {"relation_cause", "relation_context"}:
        desired = "cause" if condition == "relation_cause" else "context"
        for item in records:
            if item["kind"] == "traceback_exception" and item["fields"].get("relation") in {"cause", "context"}:
                item["fields"]["relation"] = desired
    if condition in {"wrong_name", "missing_field", "relation_cause", "relation_context"}:
        header = raw_rows[0]
        candidate = ("\n".join(json.dumps(item, ensure_ascii=False, separators=(",", ":")) for item in (header, *records)) + "\n").encode("utf-8")
        if row["envelope"] == "markdown":
            candidate = b"# TraceVeil Share (traceveil-share-v2)\n\n```jsonl\n" + candidate + b"```\n"
        audited = audit_candidate(sources, candidate, profile="traceback", query=query)
        assert audited.exit_code == 1, (row["id"], audited.report.to_public_dict())
        answers = _independent_answers(candidate, category, tuple(s.raw_text for s in sources))
        return {"id": row["id"], "row": row, "actual_exit": int(audited.exit_code), "declared_exit": int(audited.exit_code), "released": False, "answers": answers, "candidate": candidate, "product": audited}
    candidate = product.snapshot.payload_bytes
    if str(row["envelope"]) == "markdown":
        candidate_text = candidate.decode("utf-8").split("```jsonl\n", 1)[1].rsplit("```", 1)[0]
        judge_candidate = candidate_text.encode("utf-8")
    else:
        judge_candidate = candidate
    answers = _independent_answers(judge_candidate, category, tuple(s.raw_text for s in sources))
    return {"id": row["id"], "row": row, "actual_exit": int(product.exit_code), "declared_exit": int(product.exit_code), "released": product.snapshot is not None, "answers": answers, "candidate": candidate, "product": product}


def _gate_report(results: list[dict[str, object]], *, expected_row_ids: list[str]) -> dict[str, object]:
    received_ids = [str(item.get("id", "")) for item in results]
    ids_complete = len(received_ids) == len(expected_row_ids) and len(set(received_ids)) == len(received_ids) and set(received_ids) == set(expected_row_ids)
    structurally_valid = all(
        item["actual_exit"] == item["row"].get("expected_exit", item["actual_exit"])
        and item["released"] == item["row"].get("expected_output", item["actual_exit"] == 0)
        for item in results
    )
    success_rows = [item for item in results if item["actual_exit"] == 0 and item["declared_exit"] == 0 and item["released"]]
    refusal_count = sum(1 for item in results if item["actual_exit"] != 0)
    exact_success_count = sum(
        1 for item in success_rows
        if item["answers"] is not None and tuple(item["answers"]) == tuple(item["row"]["truth"])
    )
    http_count = sum(1 for item in results if item["row"].get("category") == "request")
    python_count = sum(1 for item in results if item["row"].get("category") == "traceback")
    valid = ids_complete and structurally_valid and bool(success_rows) and exact_success_count == len(success_rows)
    return {
        "valid": valid,
        "row_count": len(results),
        "http_count": http_count,
        "python_count": python_count,
        "refusal_count": refusal_count,
        "success_denominator": len(success_rows),
        "exact_success_count": exact_success_count,
        "ids_complete": ids_complete,
        "failure_report": {"status": "PASSED" if valid else "FAILED", "wrong_answer_count": len(success_rows) - exact_success_count},
    }


class TestV2203EvalELogic(unittest.TestCase):
    def test_traceback_and_request_identity_aliases_fail_closed_in_group_e(self):
        cases = build_full_120_corpus()
        distinct_files = next(case for case in cases if case.case_id == "val_tb_same_basename_001")
        public_input = build_public_input(distinct_files)
        product_output = run_product_group_e(public_input)
        self.assertEqual(product_output.exit_code, 0)
        self.assertIsNotNone(product_output.snapshot_bytes)

        def candidate_rows(snapshot: bytes) -> tuple[bool, list[dict[str, object]]]:
            text = snapshot.decode("utf-8")
            markdown = text.startswith("# TraceVeil Share")
            if markdown:
                text = text.split("```jsonl\n", 1)[1].rsplit("```", 1)[0]
            return markdown, [json.loads(line) for line in text.splitlines() if line]

        def encode_rows(markdown: bool, rows: list[dict[str, object]]) -> bytes:
            body = "\n".join(
                json.dumps(row, ensure_ascii=False, separators=(",", ":")) for row in rows
            ) + "\n"
            if markdown:
                body = "# TraceVeil Share (traceveil-share-v1)\n\n```jsonl\n" + body + "```\n"
            return body.encode("utf-8")

        def score(case, output: ProductRunOutput):
            report = evaluate_group_e(
                [case],
                runner=lambda _public_input: output,
                allow_frozen=case.split == "frozen",
            )
            return report.case_results[0]

        baseline = score(distinct_files, product_output)
        self.assertEqual((baseline.applicable_queries, baseline.exact_query_matches), (1, 1))
        is_markdown, original_rows = candidate_rows(product_output.snapshot_bytes)
        frames = [row for row in original_rows[1:] if row["kind"] == "traceback_frame"]
        self.assertEqual(len(frames), 2)
        self.assertNotEqual(frames[0]["fields"]["file_id"], frames[1]["fields"]["file_id"])

        def mutated_score(name: str, mutate, *, markdown: bool = is_markdown):
            rows = json.loads(json.dumps(original_rows))
            candidate_frames = [row for row in rows[1:] if row["kind"] == "traceback_frame"]
            mutate(rows, candidate_frames)
            candidate_output = replace(
                product_output,
                snapshot_bytes=encode_rows(markdown, rows),
            )
            result = score(distinct_files, candidate_output)
            self.assertEqual(result.exit_code, 0, name)
            self.assertTrue(result.released, name)
            self.assertEqual(result.applicable_queries, 1, name)
            self.assertEqual(result.exact_query_matches, 0, name)
            self.assertNotEqual(result.exact_query_matches, result.applicable_queries, name)

        def swap_field(field: str):
            def mutate(_rows, candidate_frames):
                first, second = candidate_frames
                first["fields"][field], second["fields"][field] = (
                    second["fields"][field],
                    first["fields"][field],
                )
            return mutate

        mutated_score("file_id swapped with file retained", swap_field("file_id"))
        mutated_score("file swapped with file_id retained", swap_field("file"))

        def remove_file_ids(_rows, candidate_frames):
            for frame in candidate_frames:
                frame["fields"].pop("file_id")

        fallback_rows = json.loads(json.dumps(original_rows))
        fallback_frames = [row for row in fallback_rows[1:] if row["kind"] == "traceback_frame"]
        remove_file_ids(fallback_rows, fallback_frames)
        fallback = score(
            distinct_files,
            replace(product_output, snapshot_bytes=encode_rows(is_markdown, fallback_rows)),
        )
        self.assertEqual((fallback.applicable_queries, fallback.exact_query_matches), (1, 1))

        def merge_aliases(_rows, candidate_frames):
            first_identity = candidate_frames[0]["fields"]["file_id"]
            for frame in candidate_frames:
                frame["fields"]["file"] = first_identity
                frame["fields"]["file_id"] = first_identity

        mutated_score("distinct source files merged into one alias", merge_aliases)

        def forge_path_separator(_rows, candidate_frames):
            candidate_frames[0]["fields"]["file"] = "../client.py"
            candidate_frames[0]["fields"]["file_id"] = "../client.py"

        mutated_score("path separator in file identity", forge_path_separator)

        def forge_drive_prefix(_rows, candidate_frames):
            candidate_frames[0]["fields"]["file"] = "C:client.py"
            candidate_frames[0]["fields"]["file_id"] = "C:client.py"

        mutated_score("drive-prefixed file identity", forge_drive_prefix)

        markdown_input = replace(public_input, envelope_format=EnvelopeFormat.MARKDOWN)
        markdown_output = run_product_group_e(markdown_input)
        self.assertEqual(markdown_output.exit_code, 0)
        markdown_baseline = score(distinct_files, markdown_output)
        self.assertEqual((markdown_baseline.applicable_queries, markdown_baseline.exact_query_matches), (1, 1))
        markdown_text = markdown_output.snapshot_bytes.decode("utf-8")
        markdown_body = markdown_text.split("```jsonl\n", 1)[1].rsplit("```", 1)[0]
        markdown_rows = [json.loads(line) for line in markdown_body.splitlines() if line]
        markdown_frames = [row for row in markdown_rows[1:] if row["kind"] == "traceback_frame"]
        markdown_frames[0]["fields"]["file"], markdown_frames[1]["fields"]["file"] = (
            markdown_frames[1]["fields"]["file"],
            markdown_frames[0]["fields"]["file"],
        )
        markdown_mutation = score(
            distinct_files,
            replace(markdown_output, snapshot_bytes=encode_rows(True, markdown_rows)),
        )
        self.assertEqual((markdown_mutation.applicable_queries, markdown_mutation.exact_query_matches), (1, 0))

        repeated_file_case = next(case for case in cases if case.case_id == "frozen_tb_recursive_001")
        repeated_output = run_product_group_e(build_public_input(repeated_file_case))
        self.assertEqual(repeated_output.exit_code, 0)
        repeated_baseline = score(repeated_file_case, repeated_output)
        self.assertEqual((repeated_baseline.applicable_queries, repeated_baseline.exact_query_matches), (1, 1))
        repeated_markdown, repeated_rows = candidate_rows(repeated_output.snapshot_bytes)
        repeated_frames = [row for row in repeated_rows[1:] if row["kind"] == "traceback_frame"]
        self.assertGreaterEqual(len(repeated_frames), 3)
        self.assertEqual(repeated_frames[1]["fields"]["file_id"], repeated_frames[2]["fields"]["file_id"])
        repeated_frames[2]["fields"]["file"] = "new_split_alias"
        repeated_frames[2]["fields"]["file_id"] = "new_split_alias"
        split_result = score(
            repeated_file_case,
            replace(repeated_output, snapshot_bytes=encode_rows(repeated_markdown, repeated_rows)),
        )
        self.assertEqual((split_result.applicable_queries, split_result.exact_query_matches), (1, 0))

        request_case = next(
            case for case in cases
            if case.category == "request" and case.expected_exit_code == 0 and case.applicable_queries
        )
        request_output = run_product_group_e(build_public_input(request_case))
        self.assertEqual(request_output.exit_code, 0)
        request_baseline = score(request_case, request_output)
        self.assertEqual((request_baseline.applicable_queries, request_baseline.exact_query_matches), (1, 1))
        for alias_name in ("req", "request_id"):
            request_markdown, request_rows = candidate_rows(request_output.snapshot_bytes)
            identity_record = next(
                row for row in request_rows[1:]
                if row["kind"] in {"request_gateway", "request_app"}
            )
            identity_record["fields"][alias_name] = "conflicting-request-alias"
            request_conflict = score(
                request_case,
                replace(request_output, snapshot_bytes=encode_rows(request_markdown, request_rows)),
            )
            self.assertEqual((request_conflict.applicable_queries, request_conflict.exact_query_matches), (1, 0))

        markdown_request_input = replace(
            build_public_input(request_case),
            envelope_format=EnvelopeFormat.MARKDOWN,
        )
        markdown_request_output = run_product_group_e(markdown_request_input)
        self.assertEqual(markdown_request_output.exit_code, 0)
        markdown_request_baseline = score(request_case, markdown_request_output)
        self.assertEqual(
            (markdown_request_baseline.applicable_queries, markdown_request_baseline.exact_query_matches),
            (1, 1),
        )
        request_markdown, request_rows = candidate_rows(markdown_request_output.snapshot_bytes)
        identity_record = next(
            row for row in request_rows[1:]
            if row["kind"] in {"request_gateway", "request_app"}
        )
        identity_record["fields"]["req"] = "conflicting-request-alias"
        markdown_request_conflict = score(
            request_case,
            replace(
                markdown_request_output,
                snapshot_bytes=encode_rows(request_markdown, request_rows),
            ),
        )
        self.assertEqual(
            (markdown_request_conflict.applicable_queries, markdown_request_conflict.exact_query_matches),
            (1, 0),
        )

    def test_24_real_executions_and_measured_denominators(self):
        self.assertEqual(len(PUBLIC_LOGIC_TABLE), 24)
        results = [_execute_row(row) for row in PUBLIC_LOGIC_TABLE]
        for row, result in zip(PUBLIC_LOGIC_TABLE, results, strict=True):
            with self.subTest(row=row["id"]):
                self.assertEqual(result["actual_exit"], row["expected_exit"])
                self.assertEqual(result["released"], row["expected_output"])
                if row["category"] == "request" and row["condition"] == "correct":
                    self.assertEqual(result["answers"], row["truth"])
                    self.assertGreaterEqual(result["product"].report.query_summary["matched_count"], 1)
                if row["category"] == "traceback" and row["expected_exit"] == 0:
                    self.assertEqual(result["answers"], row["truth"])
                if row["category"] == "request" and row["condition"] == "alias_swap":
                    self.assertEqual(result["declared_exit"], 0)
                    self.assertEqual(result["actual_exit"], 1)
                    self.assertEqual(len(result["answers"]), 1)
                    self.assertNotEqual(result["answers"], row["truth"])
        http_rows = [r for r in results if r["row"]["category"] == "request"]
        python_rows = [r for r in results if r["row"]["category"] == "traceback"]
        refusal_rows = [r for r in results if r["actual_exit"] != 0]
        success_query_rows = [r for r in results if r["actual_exit"] == 0 and r["released"]]
        self.assertEqual((len(http_rows), len(python_rows), len(refusal_rows), len(success_query_rows)), (12, 12, 16, 8))
        self.assertTrue(all(r["actual_exit"] == r["row"]["expected_exit"] for r in results))
        self.assertTrue(all(r not in success_query_rows for r in refusal_rows))
        full_gate = _gate_report(results, expected_row_ids=[str(row["id"]) for row in PUBLIC_LOGIC_TABLE])
        self.assertTrue(full_gate["valid"], full_gate)
        self.assertEqual((full_gate["row_count"], full_gate["http_count"], full_gate["python_count"], full_gate["refusal_count"], full_gate["success_denominator"], full_gate["exact_success_count"]), (24, 12, 12, 16, 8, 8))
        self.measured_results = results

    def test_fault_batches_a_b_and_public_alias_negative_control_fail_closed(self):
        http_cases = [case for case in build_full_120_corpus() if case.category == "request"][:20]
        self.assertEqual(len(http_cases), 20)
        http_baselines = []
        for source_http in http_cases:
            original = run_product_group_e(build_public_input(source_http))
            self.assertEqual(original.exit_code, 0)
            self.assertIsNotNone(original.snapshot_bytes)
            source_rows = [json.loads(line) for line in original.snapshot_bytes.decode().splitlines()]
            baseline_answers = _independent_answers(original.snapshot_bytes, "request", _benchmark_truth_sources(source_http))
            http_baselines.append((source_http, original, source_rows, baseline_answers))
        self.assertEqual(sum(answers == case.expected_answers for case, _output, _rows, answers in http_baselines), 20)
        faulty_http = []
        for source_http, original, source_rows, _baseline_answers in http_baselines:
            mutated = json.loads(json.dumps(source_rows))
            for app_record in (r for r in mutated[1:] if r["kind"] == "request_app"):
                app_record["fields"]["line"] = 999
            candidate = ("\n".join(json.dumps(item, ensure_ascii=False, separators=(",", ":")) for item in mutated) + "\n").encode("utf-8")
            answers = _independent_answers(candidate, "request", _benchmark_truth_sources(source_http))
            faulty_http.append({"id": f"fault_a_{source_http.case_id}", "actual_exit": original.exit_code, "declared_exit": original.exit_code, "released": True, "answers": answers, "row": {"category": "request", "truth": source_http.expected_answers, "expected_exit": 0, "expected_output": True}})
        self.assertEqual(sum(item["answers"] != item["row"]["truth"] for item in faulty_http), 20)
        gate_a = _gate_report(faulty_http, expected_row_ids=[str(item["id"]) for item in faulty_http])
        self.assertFalse(gate_a["valid"])
        self.assertEqual(gate_a["failure_report"]["status"], "FAILED")
        self.assertEqual(gate_a["failure_report"]["wrong_answer_count"], 20)

        tb_cases = [case for case in build_full_120_corpus() if case.category == "traceback" and len(case.expected_answers[0]) == 6][:10]
        self.assertEqual(len(tb_cases), 10)
        chain_baselines = []
        for tb_case in tb_cases:
            tb_output = run_product_group_e(build_public_input(tb_case))
            self.assertEqual(tb_output.exit_code, 0)
            rows = [json.loads(line) for line in tb_output.snapshot_bytes.decode().splitlines()]
            baseline_answers = _independent_traceback_chain_answers(tb_output.snapshot_bytes, tb_case.sources[0])
            chain_baselines.append((tb_case, tb_output, rows, baseline_answers))
        self.assertEqual(sum(answers == case.expected_answers for case, _output, _rows, answers in chain_baselines), 10)
        baseline_outputs = {case.case_id: output for case, output, _rows, _answers in chain_baselines}
        baseline_group_e = evaluate_group_e(
            tb_cases,
            runner=lambda public_input: baseline_outputs[public_input.case_id],
        )
        self.assertEqual(
            sum(result.exact_query_matches for result in baseline_group_e.case_results),
            10,
        )
        chain_faults = []
        fault_outputs = {}
        for tb_case, tb_output, rows, _baseline_answers in chain_baselines:
            for record in rows[1:]:
                if record["kind"] == "traceback_exception" and record["fields"].get("relation") == "cause":
                    record["fields"]["relation"] = "context"
            candidate = ("\n".join(json.dumps(item, ensure_ascii=False, separators=(",", ":")) for item in rows) + "\n").encode("utf-8")
            answers = _independent_traceback_chain_answers(candidate, tb_case.sources[0])
            chain_faults.append({"id": f"fault_b_{tb_case.case_id}", "actual_exit": tb_output.exit_code, "declared_exit": tb_output.exit_code, "released": True, "answers": answers, "row": {"category": "traceback", "truth": tb_case.expected_answers, "expected_exit": 0, "expected_output": True}})
            fault_outputs[tb_case.case_id] = ProductRunOutput(
                exit_code=tb_output.exit_code,
                snapshot_bytes=candidate,
                predicted_spans=tb_output.predicted_spans,
                report=tb_output.report,
                refusal_reasons=tb_output.refusal_reasons,
            )
        fault_group_e = evaluate_group_e(
            tb_cases,
            runner=lambda public_input: fault_outputs[public_input.case_id],
        )
        self.assertEqual(
            sum(result.exact_query_matches for result in fault_group_e.case_results),
            0,
        )
        self.assertTrue(all(result.exit_code == 0 and result.released for result in fault_group_e.case_results))
        self.assertEqual(sum(item["answers"] != item["row"]["truth"] for item in chain_faults), 10)
        gate_b = _gate_report(chain_faults, expected_row_ids=[str(item["id"]) for item in chain_faults])
        self.assertFalse(gate_b["valid"])
        self.assertEqual(gate_b["failure_report"]["status"], "FAILED")
        self.assertEqual(gate_b["failure_report"]["wrong_answer_count"], 10)

        alias = next(row for row in PUBLIC_LOGIC_TABLE if row["id"] == "http_404_alias_swap")
        alias_result = _execute_row(alias)
        self.assertEqual(alias_result["declared_exit"], 0)
        self.assertEqual(alias_result["actual_exit"], 1)
        self.assertEqual(len(alias_result["answers"]), 1)
        self.assertNotEqual(alias_result["answers"], alias["truth"])
        self.assertFalse(_gate_report([{"id": alias["id"], "actual_exit": alias_result["actual_exit"], "declared_exit": alias_result["declared_exit"], "released": alias_result["released"], "answers": alias_result["answers"], "row": {"category": "request", "truth": alias["truth"]}}], expected_row_ids=[alias["id"]])["valid"])

    def test_report_integrity_denominators_legacy_and_frozen_boundaries(self):
        self.assertFalse(verify_v21_experiment_report({})["valid"])
        for corrupt in (
            {"exit": 1, "declared": 0, "released": True},
            {"exit": 0, "declared": 0, "released": False},
        ):
            self.assertFalse(_gate_report([{"id": "one", "actual_exit": corrupt["exit"], "declared_exit": corrupt["declared"], "released": corrupt["released"], "answers": (), "row": {"category": "request", "truth": (), "expected_exit": 0, "expected_output": True}}], expected_row_ids=["one"])["valid"])
        for rows in ([], [{"actual_exit": 0, "declared_exit": 0, "released": True, "answers": (), "row": {"truth": ()}}]):
            report = _gate_report(rows, expected_row_ids=["expected"])
            self.assertFalse(report["valid"])
            self.assertEqual(report["failure_report"]["status"], "FAILED")
        reduced = [
            {"id": "http_404_correct", "actual_exit": 0, "declared_exit": 0, "released": True, "answers": (("answer",),), "row": {"category": "request", "truth": (("answer",),), "expected_exit": 0, "expected_output": True}},
            {"id": "http_404_alias_swap", "actual_exit": 1, "declared_exit": 1, "released": False, "answers": (), "row": {"category": "request", "truth": (("answer",),), "expected_exit": 1, "expected_output": False}},
        ]
        reduced_gate = _gate_report(reduced, expected_row_ids=[str(row["id"]) for row in PUBLIC_LOGIC_TABLE])
        self.assertFalse(reduced_gate["valid"])
        self.assertEqual((reduced_gate["row_count"], reduced_gate["success_denominator"], reduced_gate["failure_report"]["status"]), (2, 1, "FAILED"))
        legacy = {"format": "traceveil-v21-experiment-v1", "dev": {}, "validation": {}}
        result = verify_v21_experiment_report(legacy)
        self.assertFalse(result["valid"])
        self.assertTrue(result["errors"])
        challenge = {"status": "not_provided", "families": {}}
        self.assertEqual(challenge["status"], "not_provided")
        self.assertFalse(default_bench_manifest().cases[0].split == "frozen")

    def test_v1_and_v2_real_samples_have_distinct_reports(self):
        root = Path(__file__).resolve().parents[1]
        with tempfile.TemporaryDirectory() as tmp:
            output = Path(tmp) / "candidate.jsonl"
            env = dict(__import__("os").environ)
            env["PYTHONPATH"] = str(root / "src")
            env["PYTHONDONTWRITEBYTECODE"] = "1"
            env["PYTHONUTF8"] = "1"
            gateway = json.dumps({"request_id": "sample-502", "status": 502}, separators=(",", ":"))
            app = json.dumps({"req": "sample-502", "event": "SyntheticTimeout", "line": 27}, separators=(",", ":"))
            v1_input = Path(tmp) / "gateway.jsonl"
            v1_app = Path(tmp) / "application.jsonl"
            v1_input.write_text(gateway + "\n", encoding="utf-8", newline="")
            v1_app.write_text(app + "\n", encoding="utf-8", newline="")
            v1_input = Path(tmp) / "clean-v1-terminal.txt"
            v1_input.write_text("status=200 error=OK line=7\n", encoding="utf-8", newline="")
            prepared = subprocess.run([sys.executable, "-B", "-m", "traceveil", "scan", str(v1_input), "--kind", "terminal-text"], cwd=tmp, env=env, capture_output=True, text=True, encoding="utf-8", check=False)
            v1_report = json.loads(prepared.stdout)
            self.assertEqual(v1_report["format"], "traceveil-v2-report-v1")
            self.assertEqual(v1_report["mode"], "scan")
            self.assertEqual(prepared.returncode, 0, prepared.stdout + prepared.stderr)
            self.assertEqual(v1_report["exit_code"], 0)
            sources = read_sources((paste_input(gateway + "\n", declared_kind=InputKind.REQUEST_JSONL), paste_input(app + "\n", declared_kind=InputKind.REQUEST_JSONL)))
            v2_query = LocalDiagnosticQuery(QueryKind.HTTP_STATUS, status_filter=502)
            v2 = prepare_candidate(sources, envelope_format=EnvelopeFormat.MARKDOWN, profile="request", query=v2_query)
            self.assertEqual(v2.exit_code, 0, v2.report.to_public_dict())
            self.assertIsNotNone(v2.snapshot)
            checked = audit_candidate(sources, v2.snapshot.payload_bytes, profile="request", query=v2_query)
            self.assertEqual(checked.exit_code, 0, checked.report.to_public_dict())
            self.assertEqual(v2.report.format, "traceveil-v2-report-v2")
            self.assertEqual(v1_report["mode"], "scan")
            self.assertNotIn("query_summary", v1_report)
            self.assertIn("query_summary", v2.report.to_public_dict())


if __name__ == "__main__":
    unittest.main()
