"""Regression tests for generation, parsing, and scan-path improvements."""

from __future__ import annotations

import json
import sys
from pathlib import Path
import random
import tempfile
import unittest
from unittest.mock import patch

from traceveil.v2.adapter_jsonl import RequestJSONLConfig, _object_value_spans, adapt_jsonl_source
from traceveil.v2.contracts import (
    ContractError,
    EnvelopeFormat,
    FindingCategory,
    InputKind,
    Location,
    PolicyAction,
    TextSpan,
)
from traceveil.v2.detect_entities import (
    _is_placeholder_value,
    detect_entities_in_record,
    detect_entities_in_text,
)
from traceveil.v2.detect_secrets import detect_high_risk_in_text
from traceveil.v2.ingest import file_input, paste_input, read_sources
from traceveil.v2.perf_bench import LOCKED_SAMPLE_BYTES, build_1mib_representative_sample, compare_outputs_modulo_aliases
from traceveil.v2.policy import ManualAnnotation
from traceveil.v2 import project as project_module
from traceveil.v2.policy import resolve_policy
from traceveil.v2.project import project_sources
from traceveil.v2.render import render_projection
from traceveil.v2.service import PrepareSession, prepare_candidate
import traceveil.v2.scan_service
from traceveil.v2.scan_service import scan_source


def _make_http_bytes(target_bytes: int, *, long_event_chars: int = 0) -> tuple[bytes, bytes]:
    gateway_lines: list[bytes] = []
    app_lines: list[bytes] = []
    total = 0
    index = 0

    def add_pair(pair_index: int, status: int, event: str, line: int) -> int:
        request_id = f"req-{pair_index:06d}"
        gateway = {
            "request_id": request_id,
            "status": status,
            "authorization": "[REDACTED]",
            "user": "repeat-user",
            "host": "svc.example.test",
            "email": "operator@example.test",
            "ip": "192.0.2.7",
        }
        app = {
            "req": request_id,
            "event": event,
            "line": line,
            "file": "C:\\Users\\示例用户\\服务样例\\client.py",
        }
        gw_end = b"\r\n" if pair_index % 2 else b"\n"
        app_end = b"\n" if pair_index % 2 else b"\r\n"
        gw_line = json.dumps(gateway, ensure_ascii=pair_index % 2 == 0, separators=(",", ":")).encode("utf-8") + gw_end
        app_line = json.dumps(app, ensure_ascii=pair_index % 2 != 0, separators=(",", ":")).encode("utf-8") + app_end
        gateway_lines.append(gw_line)
        app_lines.append(app_line)
        return len(gw_line) + len(app_line)

    if long_event_chars:
        total += add_pair(1, 504, "TimeoutError", 42)
        total += add_pair(2, 200, "RequestOK" + ("x" * long_event_chars), 88)
    while total < target_bytes:
        index += 1
        status = 504 if index % 10 == 1 else 200
        total += add_pair(index, status, "TimeoutError" if status == 504 else "RequestOK", 42 if status == 504 else 88)
    return b"".join(gateway_lines), b"".join(app_lines)


def _sources(gateway: bytes, app: bytes):
    return read_sources(
        [
            paste_input(gateway.decode("utf-8"), declared_kind=InputKind.REQUEST_JSONL),
            paste_input(app.decode("utf-8"), declared_kind=InputKind.REQUEST_JSONL),
        ]
    )


def _rng(seed: int):
    return random.Random(seed).randbytes


def _render_pair(sources, seed: int):
    projection = project_sources(
        sources,
        profile="request",
        allowed_basenames={"client.py"},
        rng=_rng(seed),
    )
    rendered = render_projection(
        projection,
        envelope_format=EnvelopeFormat.JSONL,
        allowed_basenames={"client.py"},
    )
    return projection, rendered


def _same_report():
    return {
        "format": "traceveil-v2-report-v1",
        "version": 1,
        "mode": "prepare",
        "profile": "request",
        "exit_code": 0,
        "synthetic_demo": False,
        "sections": {},
        "metrics": {},
        "issue_count": 0,
        "limited": False,
        "issues": [],
    }


class V210402GenScanPerfTests(unittest.TestCase):
    def test_four_tier_request_matrix_is_semantically_alias_equivalent(self):
        gateway, app = _make_http_bytes(3 * 1024)
        medium = _make_http_bytes(64 * 1024)
        locked = build_1mib_representative_sample(target_bytes=LOCKED_SAMPLE_BYTES)
        upper = _make_http_bytes(1_850_000, long_event_chars=910_000)

        for label, pair in (
            ("small", (gateway, app)),
            ("medium", medium),
            ("1mib", _make_http_bytes(LOCKED_SAMPLE_BYTES)),
            ("upper", upper),
        ):
            with self.subTest(tier=label):
                sources = _sources(*pair)
                first_projection, first = _render_pair(sources, 101)
                second_projection, second = _render_pair(sources, 202)
                self.assertEqual(first_projection.status, second_projection.status)
                self.assertEqual(first.render_count, 1)
                self.assertEqual(second.render_count, 1)
                result = compare_outputs_modulo_aliases(
                    _same_report(), first.payload_bytes, _same_report(), second.payload_bytes
                )
                self.assertTrue(result["equivalent"], result)
                self.assertEqual(len(first.records), len(second.records))
                self.assertEqual(first.records[0].position_key, second.records[0].position_key)

        self.assertEqual(len(locked[0]) + len(locked[1]), LOCKED_SAMPLE_BYTES)

    def test_four_tier_inputs_include_unicode_repeated_entities_and_mixed_newlines(self):
        for target in (3 * 1024, 64 * 1024, LOCKED_SAMPLE_BYTES, 1_850_000):
            with self.subTest(target=target):
                gateway, app = _make_http_bytes(target, long_event_chars=910_000 if target > 1_800_000 else 0)
                self.assertGreaterEqual(len(gateway) + len(app), target)
                self.assertIn("示例用户".encode("unicode_escape"), gateway + app)
                self.assertIn("\r\n", (gateway + app).decode("utf-8"))
                self.assertIn(b"\n", gateway + app)
                self.assertIn(b"operator@example.test", gateway)
                if target > 1_800_000:
                    self.assertGreater(max(map(len, app.splitlines())), 900_000)

    def test_locked_sample_parses_all_records_and_retains_exact_504_count(self):
        gateway, app = build_1mib_representative_sample(target_bytes=LOCKED_SAMPLE_BYTES)
        sources = _sources(gateway, app)
        parsed = [adapt_jsonl_source(source) for source in sources]
        self.assertEqual([len(item.records) for item in parsed], [5059, 5059])
        matches = sum(record.raw_fields.get("status") == 504 for record in parsed[0].records)
        self.assertEqual(matches, 506)
        projection, rendered = _render_pair(sources, 404)
        self.assertEqual(len(projection.records), 10_118)
        self.assertEqual(rendered.render_count, 1)
        self.assertEqual(len(rendered.payload_bytes), 2_458_079)

    def test_secret_and_entity_fast_guards_keep_high_risk_categories(self):
        cases = (
            "-----BEGIN RSA PRIVATE KEY-----abc-----END RSA PRIVATE KEY-----",
            "postgresql://user:password@db.example.test:5432/app",
            "Server=db.example.test;Password=synthetic-secret;",
            "Bearer SYNTHETIC_BEARER_TOKEN_12345",
            "ghp_abcdefghijklmnopqrstuvwxyz123456",
            "AKIA1234567890ABCDEF",
            "sk-abcdefghijklmnop",
            "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJkZW1vIn0.SYNTHETIC_SIG_999",
        )
        findings = [finding for case in cases for finding in detect_high_risk_in_text(case)]
        secret_rules = {finding.rule_id for finding in findings}
        self.assertTrue({"secret.pem_block", "secret.connection_uri", "secret.connection_kv", "secret.auth_scheme", "secret.token_pattern"} <= secret_rules)
        text = "C:\\Users\\示例用户\\client.py /home/demo_user/client.py user@example.test 192.0.2.7 2001:db8::1 service.example.test"
        entities = detect_entities_in_text(text, allowed_basenames={"client.py"})
        categories = {finding.category for finding in entities}
        self.assertTrue(
            {
                FindingCategory.PATH_PREFIX,
                FindingCategory.FILENAME,
                FindingCategory.EMAIL,
                FindingCategory.HOST,
                FindingCategory.IP_ADDRESS,
            } <= categories
        )
        self.assertTrue(all(finding.matched_text is None for finding in (*findings, *entities)))

    def test_entity_guards_keep_invalid_address_and_path_boundaries(self):
        findings = detect_entities_in_text("host=bad..test ip=999.999.999.999 path=/tmp/x C:\\temp\\x.py")
        rendered = [(item.rule_id, item.location.span.start, item.location.span.end) for item in findings if item.location.span]
        self.assertTrue(any(rule == "entity.path_prefix" for rule, _, _ in rendered))
        self.assertTrue(any(rule == "entity.filename" for rule, _, _ in rendered))
        self.assertFalse(any(rule in {"entity.ipv4", "entity.ipv6"} for rule, _, _ in rendered))

    def test_nil_uuid_placeholder_precheck_preserves_uuid_semantics(self):
        self.assertTrue(_is_placeholder_value("00000000-0000-0000-0000-000000000000"))
        self.assertFalse(_is_placeholder_value("12345678-1234-1234-1234-123456789abc"))
        self.assertFalse(_is_placeholder_value("synthetic-not-a-uuid"))

    def test_all_nil_uuid_wrappers_remain_placeholders_through_scan(self):
        nil_uuids = (
            "{00000000000000000000000000000000}",
            "urn:uuid:00000000000000000000000000000000",
            "urn:uuid:{00000000000000000000000000000000}",
            "urn:uuid:{00000000-0000-0000-0000-000000000000}",
        )
        expected_lengths = (34, 41, 43, 47)
        for value, expected_length in zip(nil_uuids, expected_lengths):
            with self.subTest(value_length=len(value)):
                self.assertEqual(len(value), expected_length)
                self.assertTrue(_is_placeholder_value(value))
                raw_line = json.dumps({"request_id": value, "status": 504})
                findings = detect_entities_in_record(
                    {"request_id": value, "status": 504}, raw_line,
                )
                self.assertEqual(findings, ())

                source = read_sources([
                    paste_input(raw_line + "\n", declared_kind=InputKind.REQUEST_JSONL)
                ])[0]
                report = scan_source(source)
                self.assertEqual(report.exit_code, 0)
                self.assertEqual(report.metrics.effective_entities, 0)

    def test_nonzero_uuid_request_id_remains_detected(self):
        value = "12345678-1234-1234-1234-123456789abc"
        raw_line = json.dumps({"request_id": value, "status": 504})
        findings = detect_entities_in_record({"request_id": value}, raw_line)
        self.assertTrue(any(item.rule_id == "entity.request_id" for item in findings))
        source = read_sources([
            paste_input(raw_line + "\n", declared_kind=InputKind.REQUEST_JSONL)
        ])[0]
        report = scan_source(source)
        self.assertEqual(report.exit_code, 1)
        self.assertEqual(report.metrics.effective_entities, 1)

    def test_object_value_spans_rejects_unquoted_keys(self):
        for text in ('{1": 2}', "{a: 1}"):
            with self.subTest(text=text):
                with self.assertRaises(ValueError):
                    _object_value_spans(text, 0, 0)

    def test_nested_paths_spans_and_ambiguity_are_unchanged(self):
        raw = '{"request":{"id":"\\u5408\\u6210-17"},"status":504,"event":"TimeoutError","line":42}\r\n'
        source = _sources(raw.encode("utf-8"), b'{"request_id":"other","status":200,"event":"OK","line":88}\n')[0]
        result = adapt_jsonl_source(
            source,
            config=RequestJSONLConfig(
                request_fields=("request.id",),
                status_field="status",
                event_field="event",
                line_field="line",
            ),
        )
        self.assertEqual(result.records[0].raw_fields["request"]["id"], "合成-17")
        span = next(item.span for item in result.field_spans if item.field_name == "request.id")
        self.assertEqual(source.raw_text[span.raw_start:span.raw_end], '"\\u5408\\u6210-17"')
        ambiguous_source = _sources(
            b'{"request":{"id":"nested"},"request.id":"literal","status":504}\n',
            b'{"req":"nested","event":"TimeoutError","line":42}\n',
        )[0]
        ambiguous = adapt_jsonl_source(
            ambiguous_source,
            config=RequestJSONLConfig(request_fields=("request.id",)),
        )
        self.assertIn("ambiguous_field_path", ambiguous.issue_codes)

    def test_duplicate_keys_nonfinite_and_ambiguous_field_path_still_fail(self):
        duplicate = _sources(b'{"request_id":"a","request_id":"b","status":504}\n', b'{"req":"a","event":"TimeoutError","line":42}\n')[0]
        self.assertIn("duplicate_json_key", adapt_jsonl_source(duplicate).issue_codes)
        nonfinite = _sources(b'{"request_id":"a","status":NaN}\n', b'{"req":"a","event":"TimeoutError","line":42}\n')[0]
        self.assertIn("nonfinite_json_number", adapt_jsonl_source(nonfinite).issue_codes)

    def test_manual_annotation_index_keeps_selected_record_behavior(self):
        raw = '{"request_id":"a","status":504}\n{"request_id":"b","status":200}\n'
        sources = read_sources([paste_input(raw, declared_kind=InputKind.REQUEST_JSONL)])
        annotations = (
            ManualAnnotation(
                location=Location(source=1, record=1, line=1, span=TextSpan(start=0, end=1)),
                action=PolicyAction.KEEP,
                category=FindingCategory.USER_IDENTITY,
            ),
            ManualAnnotation(
                location=Location(source=1, record=2, line=2, span=TextSpan(start=0, end=1)),
                action=PolicyAction.KEEP,
                category=FindingCategory.USER_IDENTITY,
            ),
        )
        with patch.object(project_module, "resolve_policy", wraps=resolve_policy) as resolver:
            projection = project_sources(sources, manual_annotations=annotations)
        per_record = [call.kwargs["manual_annotations"] for call in resolver.call_args_list]
        self.assertEqual(len(projection.records), 2)
        self.assertEqual([len(items) for items in per_record], [1, 1])
        self.assertEqual([items[0].location.record for items in per_record], [1, 2])

    def test_empty_and_nonempty_question_paths_preserve_sanitization(self):
        sources = _sources(*_make_http_bytes(2048))
        empty = prepare_candidate(sources, envelope_format=EnvelopeFormat.JSONL, rng=_rng(7))
        question = prepare_candidate(
            sources,
            envelope_format=EnvelopeFormat.JSONL,
            question="Why did req-000001 fail?",
            rng=_rng(7),
        )
        self.assertEqual(empty.exit_code, 0)
        self.assertEqual(question.exit_code, 0)
        assert empty.snapshot is not None and question.snapshot is not None
        self.assertEqual(empty.snapshot.payload_bytes.splitlines()[0].decode().find('"question":""') > 0, True)
        self.assertNotIn("req-000001", question.snapshot.to_text())
        self.assertNotIn("示例用户", question.snapshot.to_text())

    def test_traceback_and_terminal_paths_keep_alias_relations_and_diagnostic_fields(self):
        traceback = (
            "Traceback (most recent call last):\n"
            '  File "/home/demo_user/app/client.py", line 42, in call\n'
            "    import requests\n"
            "ModuleNotFoundError: No module named 'requests'\n"
        )
        for label, text, kind in (
            ("traceback", traceback, InputKind.PYTHON_TRACEBACK),
            ("terminal", "status=504 error=TimeoutError line=42 Bearer SYNTHETIC_TOKEN_12345\n", InputKind.TERMINAL_TEXT),
        ):
            with self.subTest(kind=label):
                sources = read_sources([paste_input(text, declared_kind=kind)])
                first_projection = project_sources(sources, allowed_basenames={"client.py"}, rng=_rng(11))
                first = render_projection(first_projection, envelope_format=EnvelopeFormat.JSONL, allowed_basenames={"client.py"})
                second_projection = project_sources(sources, allowed_basenames={"client.py"}, rng=_rng(22))
                second = render_projection(second_projection, envelope_format=EnvelopeFormat.JSONL, allowed_basenames={"client.py"})
                result = compare_outputs_modulo_aliases(_same_report(), first.payload_bytes, _same_report(), second.payload_bytes)
                self.assertTrue(result["equivalent"], result)
                self.assertEqual(first.render_count, 1)
                self.assertEqual(len(first.records), len(second.records))

    def test_random_aliases_are_fresh_across_prepare_calls_but_semantically_equal(self):
        sources = _sources(*_make_http_bytes(2048))
        first = prepare_candidate(sources, envelope_format=EnvelopeFormat.JSONL)
        second = prepare_candidate(sources, envelope_format=EnvelopeFormat.JSONL)
        self.assertEqual(first.exit_code, 0)
        self.assertEqual(second.exit_code, 0)
        assert first.snapshot is not None and second.snapshot is not None
        self.assertNotEqual(first.snapshot.payload_bytes, second.snapshot.payload_bytes)
        result = compare_outputs_modulo_aliases(first.report, first.snapshot.payload_bytes, second.report, second.snapshot.payload_bytes)
        self.assertTrue(result["equivalent"], result)

    def test_per_call_sensitive_values_are_not_retained_in_module_containers(self):
        marker = "SYNTH_V21_CACHE_SENTINEL_7A9C"
        gateway = json.dumps({"request_id": marker, "status": 504, "user": marker}) + "\n"
        app = json.dumps({"req": marker, "event": "TimeoutError", "line": 42}) + "\n"
        outcome = prepare_candidate(
            read_sources(
                [
                    paste_input(gateway, declared_kind=InputKind.REQUEST_JSONL),
                    paste_input(app, declared_kind=InputKind.REQUEST_JSONL),
                ]
            ),
            envelope_format=EnvelopeFormat.JSONL,
        )
        self.assertEqual(outcome.exit_code, 0)

        def contains_marker(value):
            if isinstance(value, str):
                return marker in value
            if isinstance(value, dict):
                return any(contains_marker(key) or contains_marker(item) for key, item in value.items())
            if isinstance(value, (list, tuple, set, frozenset)):
                return any(contains_marker(item) for item in value)
            return False

        for module_name in (
            "traceveil.v2.adapter_jsonl",
            "traceveil.v2.detect_entities",
            "traceveil.v2.detect_secrets",
            "traceveil.v2.project",
            "traceveil.v2.render",
            "traceveil.v2.scan_service",
        ):
            module = sys.modules[module_name]
            for name, value in vars(module).items():
                if isinstance(value, (dict, list, tuple, set, frozenset)):
                    with self.subTest(module=module_name, global_name=name):
                        self.assertFalse(contains_marker(value))

    def test_prepare_session_invalidates_snapshots_after_input_or_policy_changes(self):
        session = PrepareSession()
        session.set_sources(_sources(*_make_http_bytes(2048)))
        first = session.prepare_now()
        self.assertEqual(first.exit_code, 0)
        self.assertTrue(session.is_snapshot_valid(first.snapshot))
        session.set_question("status 504")
        self.assertIsNone(session.active_snapshot)
        second = session.prepare_now()
        self.assertEqual(second.exit_code, 0)
        session.set_policy(allowed_basenames={"client.py"})
        self.assertIsNone(session.active_snapshot)

    def test_large_source_limit_and_line_limit_remain_enforced(self):
        line = b'{"request_id":"a","status":504,"event":"' + (b"x" * (1024 * 1024)) + b'"}\n'
        with self.assertRaises(ContractError) as line_error:
            read_sources([paste_input(line.decode("utf-8"), declared_kind=InputKind.REQUEST_JSONL)])
        self.assertEqual(line_error.exception.code, "line_limit_exceeded")
        with tempfile.TemporaryDirectory() as temp_dir:
            path = Path(temp_dir) / "large.jsonl"
            path.write_bytes(b"{}\n" * ((2 * 1024 * 1024) // 3 + 1))
            with self.assertRaises(ContractError) as input_error:
                read_sources([file_input(path, declared_kind=InputKind.REQUEST_JSONL)])
            self.assertEqual(input_error.exception.code, "input_limit_exceeded")


if __name__ == "__main__":
    unittest.main()
