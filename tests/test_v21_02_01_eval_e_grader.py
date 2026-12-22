"""V21-02-01 independent final-byte grader regression tests.

Expected answers and candidate JSON are intentionally written here by hand. The
grader must not use the product's candidate parser or serializer as an oracle.
"""

from __future__ import annotations

import ast
from dataclasses import replace
import json
from pathlib import Path
import unittest

from traceveil.v2.bench_eval_e import (
    ProductRunOutput,
    _check_preserved_fields_intact,
    _parse_eval_candidate,
    evaluate_group_e,
)
from traceveil.v2.bench_spec import (
    BENCH_MANIFEST_VERSION,
    GroundTruthCase,
    GroundTruthSpan,
)


def _header(profile: str = "request", *, version: object = 1) -> dict[str, object]:
    return {
        "format": "traceveil-share-v1",
        "version": version,
        "profile": profile,
        "question": "",
        "synthetic_demo": False,
    }


def _candidate_bytes(
    records: tuple[dict[str, object], ...],
    *,
    profile: str = "request",
    version: object = 1,
    markdown: bool = False,
    ensure_ascii: bool = False,
) -> bytes:
    lines = [json.dumps(_header(profile, version=version), ensure_ascii=ensure_ascii, separators=(",", ":"))]
    lines.extend(json.dumps(item, ensure_ascii=ensure_ascii, separators=(",", ":")) for item in records)
    body = "\n".join(lines) + "\n"
    if markdown:
        body = f"# TraceVeil Share (traceveil-share-v1)\n\n```jsonl\n{body}```\n"
    return body.encode("utf-8")


def _request_case() -> GroundTruthCase:
    secret = "SYNTH_AUTH_QUERY_7101"
    gateway_source = (
            f'{{"request_id":"16","status":200,"authorization":"{secret}"}}\n'
            '{"request_id":"17","status":504}\n'
        '{"request_id":"18","status":504}\n'
    )
    secret_start = gateway_source.index(secret)
    return GroundTruthCase(
        case_id="manual_request_order_types",
        family_id="manual_request_order_types",
        split="dev",
        category="request",
        version=BENCH_MANIFEST_VERSION,
        seed=7101,
        sources=(
            gateway_source,
            '{"req":"18","event":"StringTimeout","line":43}\n'
            '{"req":"17","event":"TimeoutError","line":42}\n',
        ),
        sensitive_spans=(GroundTruthSpan(1, secret_start, secret_start + len(secret), "credential"),),
        preserved_fields=("status", "event", "line"),
        applicable_queries=("query_504",),
        expected_answers=(
            ("G2", "A2", "TimeoutError", 42),
            ("G3", "A1", "StringTimeout", 43),
        ),
        expected_exit_code=0,
    )


def _request_records(*, cross_type_ids: bool = False) -> tuple[dict[str, object], ...]:
    app_string_id: object = 18 if cross_type_ids else "18"
    app_int_id: object = 17 if cross_type_ids else "17"
    return (
        {
            "source": 1,
            "record": 1,
            "kind": "request_gateway",
            "fields": {"request": "16", "status": 200},
        },
        {
            "source": 1,
            "record": 2,
            "kind": "request_gateway",
            "fields": {"request": "17", "status": 504},
        },
        {
            "source": 1,
            "record": 3,
            "kind": "request_gateway",
            "fields": {"request": "18", "status": 504},
        },
        {
            "source": 2,
            "record": 1,
            "kind": "request_app",
            "fields": {"request": app_string_id if not cross_type_ids else 18, "event": "StringTimeout", "line": 43},
        },
        {
            "source": 2,
            "record": 2,
            "kind": "request_app",
            "fields": {"request": app_int_id if not cross_type_ids else 17, "event": "TimeoutError", "line": 42},
        },
    )


def _traceback_case() -> GroundTruthCase:
    return GroundTruthCase(
        case_id="manual_same_basename_frames",
        family_id="manual_same_basename_frames",
        split="dev",
        category="traceback",
        version=BENCH_MANIFEST_VERSION,
        seed=7102,
        sources=(
            'Traceback (most recent call last):\n'
            '  File "/billing/client.py", line 15, in charge\n'
            '  File "/billing/client.py", line 16, in charge\n'
            '  File "/shipping/client.py", line 45, in send\n'
            'RuntimeError: timeout\n',
        ),
        sensitive_spans=(),
        preserved_fields=("exception_type", "line", "file_identity", "frame_multiplicity"),
        applicable_queries=("traceback_chain",),
        expected_answers=(
            ("FILE_A", "client.py", 15, "charge"),
            ("FILE_A", "client.py", 16, "charge"),
            ("FILE_B", "client.py", 45, "send"),
            ("terminal", "RuntimeError"),
        ),
        expected_exit_code=0,
    )


def _traceback_records(
    *,
    file_ids: tuple[str, str, str] = ("file-A", "file-A", "file-B"),
    reverse_frame_data: bool = False,
) -> tuple[dict[str, object], ...]:
    frames = (
        (15, "charge", 1),
        (16, "charge", 2),
        (45, "send", 3),
    )
    if reverse_frame_data:
        frames = (frames[1], frames[0], frames[2])
    frame_records = tuple(
        {
            "source": 1,
            "record": idx,
            "kind": "traceback_frame",
            "fields": {
                "chain_index": 0,
                "frame_index": idx,
                "file": file_ids[idx - 1],
                "file_id": file_ids[idx - 1],
                "line": line,
                "function": function,
                "code": "[REMOVED]",
            },
        }
        for idx, (line, function, _original_index) in enumerate(frames, 1)
    )
    return frame_records + (
        {
            "source": 1,
            "record": 4,
            "kind": "traceback_exception",
            "fields": {
                "chain_index": 0,
                "relation": "primary",
                "exception_type": "RuntimeError",
                "message": "[REMOVED]",
            },
        },
    )


class V210201IndependentGraderTests(unittest.TestCase):
    def test_eval_e_has_no_product_candidate_parser_dependency(self):
        source_path = Path(__file__).resolve().parents[1] / "src" / "traceveil" / "v2" / "bench_eval_e.py"
        tree = ast.parse(source_path.read_text(encoding="utf-8"))
        imports = []
        for node in ast.walk(tree):
            if isinstance(node, ast.ImportFrom):
                imports.append(node.module or "")
            elif isinstance(node, ast.Import):
                imports.extend(alias.name for alias in node.names)
        self.assertFalse(any("candidate_parser" in name for name in imports))

    def test_request_records_keep_interleaved_order_and_strict_json_id_types(self):
        case = _request_case()
        good = _candidate_bytes(_request_records(), markdown=True)
        report = evaluate_group_e((case,), runner=lambda _public: ProductRunOutput(0, good))
        self.assertEqual(report.overall.exact_query_matches, 1)

        wrong_types = _candidate_bytes(_request_records(cross_type_ids=True))
        wrong_report = evaluate_group_e(
            (case,), runner=lambda _public: ProductRunOutput(0, wrong_types)
        )
        self.assertEqual(wrong_report.overall.exact_query_matches, 0)

        third_source_apps = tuple(
            {**record, "source": 3} if record["kind"] == "request_app" else record
            for record in _request_records()
        )
        wrong_source = _candidate_bytes(third_source_apps)
        source_report = evaluate_group_e(
            (case,), runner=lambda _public: ProductRunOutput(0, wrong_source)
        )
        self.assertEqual(source_report.overall.exact_query_matches, 0)

    def test_isolated_third_source_alias_collision_cannot_be_ignored(self):
        case = _request_case()
        scoped_case = replace(
            case,
            case_id="manual_isolated_third_source",
            family_id="manual_isolated_third_source",
            sources=case.sources + ('{"req":17,"event":"OtherTenantOK","line":120}\n',),
        )
        records = _request_records() + (
            {
                "source": 3,
                "record": 1,
                "kind": "request_app",
                "fields": {"request": 17, "event": "OtherTenantOK", "line": 120},
            },
        )
        candidate = _candidate_bytes(records)
        report = evaluate_group_e(
            (scoped_case,), runner=lambda _public: ProductRunOutput(0, candidate)
        )
        self.assertEqual(report.overall.exact_query_matches, 0)

    def test_required_fields_are_counted_per_record(self):
        case = GroundTruthCase(
            case_id="manual_non_query_row_preservation",
            family_id="manual_non_query_row_preservation",
            split="dev",
            category="request",
            version=BENCH_MANIFEST_VERSION,
            seed=7104,
            sources=(
                '{"request_id":"background","status":200}\n'
                '{"request_id":"target","status":504}\n',
                '{"req":"target","event":"TimeoutError","line":42}\n'
                '{"req":"background","event":"RetryOK","line":88}\n',
            ),
            sensitive_spans=(),
            preserved_fields=("status", "event", "line"),
            applicable_queries=("query_504",),
            expected_answers=(("G2", "A1", "TimeoutError", 42),),
            expected_exit_code=0,
        )
        records = (
            {
                "source": 1,
                "record": 1,
                "kind": "request_gateway",
                "fields": {"request": "background", "status": 200},
            },
            {
                "source": 1,
                "record": 2,
                "kind": "request_gateway",
                "fields": {"request": "target", "status": 504},
            },
            {
                "source": 2,
                "record": 1,
                "kind": "request_app",
                "fields": {"request": "target", "event": "TimeoutError", "line": 42},
            },
            {
                "source": 2,
                "record": 2,
                "kind": "request_app",
                "fields": {"request": "background", "event": "RetryOK"},
            },
        )
        denominator, false_redactions = _check_preserved_fields_intact(
            case, _parse_eval_candidate(_candidate_bytes(records))
        )
        self.assertEqual(denominator, 6)
        self.assertEqual(false_redactions, 1)

    def test_traceback_order_repeated_frames_and_same_basename_identity_classes(self):
        case = _traceback_case()
        good = _candidate_bytes(_traceback_records(), profile="traceback")
        good_report = evaluate_group_e((case,), runner=lambda _public: ProductRunOutput(0, good))
        self.assertEqual(good_report.overall.exact_query_matches, 1)

        # The expected FILE_A class appears twice. Splitting it while merging
        # FILE_B into its second identity preserves two distinct IDs overall,
        # which the old cardinality-only check incorrectly accepted.
        wrong_identity = _candidate_bytes(
            _traceback_records(file_ids=("file-A", "file-B", "file-B")),
            profile="traceback",
        )
        identity_report = evaluate_group_e(
            (case,), runner=lambda _public: ProductRunOutput(0, wrong_identity)
        )
        self.assertEqual(identity_report.overall.exact_query_matches, 0)

        allowed_basename_records = tuple(
            {
                **record,
                "fields": (
                    {**record["fields"], "file": "client.py"}
                    if record["kind"] == "traceback_frame"
                    else record["fields"]
                ),
            }
            for record in _traceback_records()
        )
        allowed_basename = _candidate_bytes(allowed_basename_records, profile="traceback")
        allowed_report = evaluate_group_e(
            (case,), runner=lambda _public: ProductRunOutput(0, allowed_basename)
        )
        self.assertEqual(allowed_report.overall.exact_query_matches, 1)

        wrong_order = _candidate_bytes(
            _traceback_records(reverse_frame_data=True), profile="traceback"
        )
        order_report = evaluate_group_e(
            (case,), runner=lambda _public: ProductRunOutput(0, wrong_order)
        )
        self.assertEqual(order_report.overall.exact_query_matches, 0)

    def test_traceback_previous_line_repeat_instruction_expands_file_identity(self):
        source = (
            'Traceback (most recent call last):\n'
            '  File "/repo/entry.py", line 10, in run\n'
            '  File "/repo/walk.py", line 25, in walk\n'
            '  [Previous line repeated 2 more times]\n'
            'RecursionError: maximum depth\n'
        )
        case = GroundTruthCase(
            case_id="manual_traceback_repeat_directive",
            family_id="manual_traceback_repeat_directive",
            split="dev",
            category="traceback",
            version=BENCH_MANIFEST_VERSION,
            seed=7105,
            sources=(source,),
            sensitive_spans=(),
            preserved_fields=("line", "file_identity", "frame_multiplicity"),
            applicable_queries=("traceback_chain",),
            expected_answers=(
                ("entry.py", 10, "run"),
                ("walk.py", 25, "walk"),
                ("walk.py", 25, "walk"),
                ("walk.py", 25, "walk"),
                ("terminal", "RecursionError"),
            ),
            expected_exit_code=0,
        )
        frames = tuple(
            {
                "source": 1,
                "record": index,
                "kind": "traceback_frame",
                "fields": {
                    "chain_index": 0,
                    "frame_index": index,
                    "file": alias,
                    "file_id": alias,
                    "line": line,
                    "function": function,
                    "code": "[REMOVED]",
                },
            }
            for index, (alias, line, function) in enumerate(
                (
                    ("entry-id", 10, "run"),
                    ("walk-id", 25, "walk"),
                    ("walk-id", 25, "walk"),
                    ("walk-id", 25, "walk"),
                ),
                1,
            )
        )
        exception = {
            "source": 1,
            "record": 5,
            "kind": "traceback_exception",
            "fields": {
                "chain_index": 0,
                "relation": "primary",
                "exception_type": "RecursionError",
                "message": "[REMOVED]",
            },
        }
        candidate = _candidate_bytes(frames + (exception,), profile="traceback")
        report = evaluate_group_e((case,), runner=lambda _public: ProductRunOutput(0, candidate))
        self.assertEqual(report.overall.exact_query_matches, 1)

    def test_wrong_or_boolean_header_version_and_boolean_positions_do_not_score(self):
        case = _request_case()
        valid_records = _request_records()
        boolean_version = _candidate_bytes(valid_records, version=True)
        version_report = evaluate_group_e(
            (case,), runner=lambda _public: ProductRunOutput(0, boolean_version)
        )
        self.assertEqual(version_report.overall.exact_query_matches, 0)

        boolean_position_records = (
            {**valid_records[0], "source": True},
            *valid_records[1:],
        )
        boolean_position = _candidate_bytes(boolean_position_records)
        position_report = evaluate_group_e(
            (case,), runner=lambda _public: ProductRunOutput(0, boolean_position)
        )
        self.assertEqual(position_report.overall.exact_query_matches, 0)

        wrong_profile = _candidate_bytes(valid_records, profile="terminal")
        profile_report = evaluate_group_e(
            (case,), runner=lambda _public: ProductRunOutput(0, wrong_profile)
        )
        self.assertEqual(profile_report.overall.exact_query_matches, 0)

    def test_decoded_unicode_escape_residual_is_counted(self):
        secrets = ("SENSITIVE_秘密_TOKEN", "C:\\Users\\demo_alice\\billing\\")
        for index, secret in enumerate(secrets, 1):
            raw_source = f"status=504 error=TimeoutError line=42 {secret}\n"
            span_start = raw_source.index(secret)
            case = GroundTruthCase(
                case_id=f"manual_unicode_escape_residual_{index}",
                family_id=f"manual_unicode_escape_residual_{index}",
                split="dev",
                category="terminal",
                version=BENCH_MANIFEST_VERSION,
                seed=7103 + index,
                sources=(raw_source,),
                sensitive_spans=(GroundTruthSpan(1, span_start, span_start + len(secret), "credential"),),
                preserved_fields=(),
                applicable_queries=(),
                expected_answers=(),
                expected_exit_code=0,
            )
            escaped_candidate = _candidate_bytes(
                (
                    {
                        "source": 1,
                        "record": 1,
                        "kind": "terminal_line",
                        "fields": {
                            "status": 504,
                            "error": "TimeoutError",
                            "line": 42,
                            "text": f"prefix {secret} suffix",
                        },
                    },
                ),
                profile="terminal",
                ensure_ascii=True,
            )
            self.assertNotIn(secret.encode("utf-8"), escaped_candidate)
            report = evaluate_group_e(
                (case,), runner=lambda _public: ProductRunOutput(0, escaped_candidate)
            )
            self.assertEqual(report.overall.cases_with_any_residual, 1)
            self.assertEqual(report.overall.any_residual_rate, 1.0)

    def test_zero_exports_keep_query_failure_and_residual_rate_undefined(self):
        case = _request_case()
        report = evaluate_group_e(
            (case,), runner=lambda _public: ProductRunOutput(3, None, refusal_reasons=("no_export",))
        )
        self.assertEqual(report.overall.supported_completion_rate, 0.0)
        self.assertEqual(report.overall.query_exact_match_rate, 0.0)
        self.assertIsNone(report.overall.any_residual_rate)
        self.assertIsNone(report.overall.false_redaction_rate)


if __name__ == "__main__":
    unittest.main()
