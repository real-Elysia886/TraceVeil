"""Strict JSONL request adapter tests use synthetic-only sources."""

import json
from pathlib import Path
import unittest

from traceveil.v2.contracts import (
    ContractError, InputKind, Location, RecordKind, SectionStatus, Source, SourceOrigin,
    strict_json_loads,
)
from traceveil.v2.adapter_jsonl import (
    FieldSpan, RequestJSONLConfig, adapt_jsonl_source,
)


PROJECT = Path(__file__).resolve().parents[1]
CASE = PROJECT / "src/traceveil/v2/data/case504"


def source_from_text(text, source_id=1, *, declared=InputKind.REQUEST_JSONL):
    raw = text.encode("utf-8")
    return Source(source_id, SourceOrigin.PASTE, declared, f"source-{source_id}",
                  text, raw, len(text.splitlines()))


def read_case(path, source_id):
    text = path.read_text(encoding="utf-8")
    return source_from_text(text, source_id)


class JSONLRequestAdapterTests(unittest.TestCase):
    def test_strict_json_decoder_rejects_literal_and_escaped_surrogate_scalars(self):
        for text in ('{"x":"\ud800"}', '{"x":"\\ud800"}'):
            with self.subTest(text=repr(text)), self.assertRaises(ContractError) as caught:
                strict_json_loads(text)
            self.assertEqual(caught.exception.code, "invalid_unicode")

    def test_coordinate_free_reads_retain_validation_bindings_and_line_positions(self):
        for raw, fields in (
            (' {"request": {"id":"\\u5408"}, "status":504}\r\n', ("request.id",)),
            ('{"request.id":"a","request":{"id":"b"}}\n', ("request.id",)),
            ('{"request_id":null,"status":null}\n{"req":12,"line":42}\n', ("request_id", "req")),
            ('{"req":true,"request_id":"x"}\n', ("request_id", "req")),
            ('{"req":"x","req":"y"}\n', ("req",)),
            ('{"req":"x","v":NaN}\n', ("req",)),
            ('{"req":"x","unknown":{"nested":[1,2]}}\n', ("req",)),
        ):
            with self.subTest(raw=raw):
                src = source_from_text(raw)
                config = RequestJSONLConfig(request_fields=fields)
                full = adapt_jsonl_source(src, config=config)
                basic = adapt_jsonl_source(src, config=config, include_field_spans=False)
                self.assertEqual(basic.records, full.records)
                self.assertEqual(basic.issues, full.issues)
                self.assertEqual(basic.result, full.result)
                self.assertEqual(basic.field_spans, ())
        self.assertEqual(adapt_jsonl_source(source_from_text('  {"r":{"id":2}}'),
                         config=RequestJSONLConfig(request_fields=("r.id",))).exit_code, 0)

    def test_case504_four_records_and_noid_variants_keep_ordinals_and_links(self):
        pairs = (
            (CASE / "gateway.jsonl", CASE / "app.jsonl"),
            (CASE / "gateway_noid.jsonl", CASE / "app_noid.jsonl"),
        )
        outputs = []
        for paths in pairs:
            results = [adapt_jsonl_source(read_case(path, source_id))
                       for source_id, path in enumerate(paths, 1)]
            self.assertEqual([result.exit_code for result in results], [0, 0])
            records = tuple(record for result in results for record in result.records)
            self.assertEqual([(r.location.source, r.location.record) for r in records],
                             [(1, 1), (1, 2), (2, 1), (2, 2)])
            self.assertEqual([r.kind for r in records], [RecordKind.REQUEST_RECORD] * 4)
            self.assertEqual([r.raw_fields.get("request_id", r.raw_fields.get("req")) for r in records],
                             ["r-17", "r-28", "r-17", "r-28"])
            self.assertEqual([r.public_fields for r in records], [
                {"status": 504}, {"status": 200}, {"event": "TimeoutError", "line": 42},
                {"event": "RetryOK", "line": 88},
            ])
            outputs.append(records)
        self.assertEqual([r.public_fields for r in outputs[0]], [r.public_fields for r in outputs[1]])
        self.assertEqual([r.raw_fields.get("request_id", r.raw_fields.get("req")) for r in outputs[0]],
                         [r.raw_fields.get("request_id", r.raw_fields.get("req")) for r in outputs[1]])

    def test_record_ids_are_untrusted_and_unknown_fields_stay_internal(self):
        raw = ('{"id":"DEMO_UNKNOWN_ID","request_id":"REQ_SYNTHETIC_1","trace_id":"NOT_REQUEST",'
               '"private_unknown":{"value":"PRIVATE_SYNTHETIC"},"status":504}\n')
        result = adapt_jsonl_source(source_from_text(raw, source_id=4))
        self.assertEqual(result.exit_code, 0)
        record, = result.records
        self.assertEqual(record.location, Location(source=4, record=1, line=1, span=record.location.span))
        self.assertEqual(record.raw_fields["id"], "DEMO_UNKNOWN_ID")
        self.assertEqual(record.raw_fields["trace_id"], "NOT_REQUEST")
        self.assertEqual(record.public_fields, {"status": 504})
        self.assertTrue({"id", "trace_id", "private_unknown", "request_id"}.isdisjoint(record.public_fields))
        self.assertNotIn("PRIVATE_SYNTHETIC", repr(record))
        self.assertNotIn("PRIVATE_SYNTHETIC", json.dumps(record.to_public_dict()))
        self.assertEqual(result.records[0].location.record, 1)

    def test_string_integer_and_boolean_identifiers_keep_strict_types(self):
        raw = ('{"request_id":17,"status":504}\n'
               '{"request_id":"17","status":504}\n'
               '{"request_id":true,"status":504}\n')
        result = adapt_jsonl_source(source_from_text(raw))
        self.assertEqual(result.status, SectionStatus.REVIEW)
        self.assertEqual(result.exit_code, 3)
        values = [row.raw_fields["request_id"] for row in result.records]
        self.assertEqual(values, [17, "17", True])
        self.assertEqual([type(value) for value in values], [int, str, bool])
        self.assertEqual(result.issue_codes, ("unsupported_request_id_type",))
        self.assertTrue(all("request_id" not in row.public_fields for row in result.records))

    def test_only_explicit_request_fields_are_considered(self):
        raw = ('{"trace_id":"ONLY_THIS_ID","status":504}\n'
               '{"request_id":"REQ_A","req":"REQ_B","status":504}\n')
        result = adapt_jsonl_source(source_from_text(raw))
        self.assertEqual(result.status, SectionStatus.REVIEW)
        self.assertEqual(set(result.issue_codes), {"missing_request_id", "ambiguous_request_id"})

    def test_nonempty_configured_fields_are_selected_without_merging_other_names(self):
        raw = ('{"req":"REQ_EXPECTED","trace_id":"REQ_OTHER","status":504}\n'
               '{"request_id":"REQ_EXPECTED_2","trace_id":"REQ_OTHER_2","status":200}\n')
        result = adapt_jsonl_source(source_from_text(raw))
        self.assertEqual(result.exit_code, 0)
        self.assertEqual([row.raw_fields.get("request_id", row.raw_fields.get("req")) for row in result.records],
                         ["REQ_EXPECTED", "REQ_EXPECTED_2"])

    def test_escaped_chinese_value_span_slices_original_json_token(self):
        raw = ('{"request_id":"FIRST","status":200}\r\n'
               '{"request_id":"\\u5408\\u6210","status":504,"note":"PRIVATE_SYNTHETIC"}\r\n')
        result = adapt_jsonl_source(source_from_text(raw))
        self.assertEqual(result.exit_code, 0)
        request_span, = [item for item in result.field_spans
                         if item.field_name == "request_id" and item.location.record == 2]
        self.assertIsInstance(request_span, FieldSpan)
        span = request_span.span
        self.assertGreater(span.raw_start, 0)
        self.assertEqual(raw[span.raw_start:span.raw_end], '"\\u5408\\u6210"')
        self.assertEqual(json.loads(raw[span.raw_start:span.raw_end]), "合成")
        self.assertEqual(span.start, span.raw_start)
        self.assertEqual(span.end, span.raw_end)
        self.assertEqual(request_span.location.record, 2)
        self.assertEqual(request_span.location.line, 2)

    def test_literal_dotted_and_nested_path_are_ambiguous(self):
        raw = '{"a.b":"LITERAL_SYNTHETIC","a":{"b":"NESTED_SYNTHETIC"},"status":504}\n'
        config = RequestJSONLConfig(request_fields=("a.b",))
        result = adapt_jsonl_source(source_from_text(raw), config=config)
        self.assertEqual(result.status, SectionStatus.REVIEW)
        self.assertEqual(result.exit_code, 3)
        self.assertEqual(result.issue_codes, ("ambiguous_field_path",))
        self.assertNotIn("LITERAL_SYNTHETIC", json.dumps(result.to_public_dict()))
        self.assertNotIn("NESTED_SYNTHETIC", json.dumps(result.to_public_dict()))

    def test_missing_null_empty_and_zero_record_sources_are_review(self):
        cases = (
            ("", "no_records"),
            ('{"status":504}\n', "missing_request_id"),
            ('{"request_id":null,"status":504}\n', "empty_request_id"),
            ('{"request_id":"","status":504}\n', "empty_request_id"),
            ('{"request_id":" ","status":504}\n', None),
        )
        for text, code in cases:
            with self.subTest(text=text):
                result = adapt_jsonl_source(source_from_text(text))
                if code is None:
                    self.assertEqual(result.exit_code, 0)
                else:
                    self.assertEqual(result.exit_code, 3)
                    self.assertIn(code, result.issue_codes)

    def test_configured_values_of_wrong_json_types_and_bad_diagnostics_are_review(self):
        raw = ('{"request_id":[],"status":504}\n'
               '{"request_id":{},"status":504}\n'
               '{"request_id":1.5,"status":504}\n'
               '{"request_id":"REQ","status":"504"}\n'
               '{"req":"REQ2","status":504,"event":false}\n'
               '{"request_id":"REQ3","status":200,"line":"42"}\n')
        result = adapt_jsonl_source(source_from_text(raw))
        self.assertEqual(result.exit_code, 3)
        self.assertEqual(result.issue_codes, (
            "unsupported_request_id_type", "unsupported_request_id_type",
            "unsupported_request_id_type", "invalid_status_type",
            "invalid_event_type", "invalid_line_type",
        ))
        self.assertTrue(all(isinstance(record.location, Location) for record in result.records))
        self.assertTrue(all("status" not in record.public_fields or type(record.public_fields["status"]) is int
                            for record in result.records))

    def test_duplicate_json_keys_nonfinite_numbers_and_malformed_rows_are_error_two(self):
        cases = (
            ('{"request_id":"DUPLICATE_SYNTHETIC","request_id":"other","status":504}\n', "duplicate_json_key"),
            ('{"request_id":"REQ","status":NaN}\n', "nonfinite_json_number"),
            ('{"request_id":"REQ","status":Infinity}\n', "nonfinite_json_number"),
            ('{"request_id":"REQ","vendor":[1e999]}\n', "nonfinite_json_number"),
            ('{"request_id":"REQ",BROKEN}\n', "invalid_json"),
            ('["REQ",504]\n', "record_not_object"),
        )
        for text, code in cases:
            with self.subTest(code=code):
                result = adapt_jsonl_source(source_from_text(text))
                self.assertEqual(result.status, SectionStatus.ERROR)
                self.assertEqual(result.exit_code, 2)
                self.assertEqual(result.records, ())
                self.assertIn(code, result.issue_codes)
                self.assertNotIn("DUPLICATE_SYNTHETIC", json.dumps(result.to_public_dict()))

    def test_bad_declared_jsonl_row_is_error_and_never_downgrades(self):
        source = source_from_text("ordinary text")
        result = adapt_jsonl_source(source)
        self.assertEqual(result.exit_code, 2)
        self.assertEqual(result.issue_codes, ("invalid_json",))
        other_kind = source_from_text("ordinary text", declared=InputKind.TERMINAL_TEXT)
        self.assertEqual(adapt_jsonl_source(other_kind).issue_codes, ("declared_jsonl_invalid",))

    def test_non_jsonl_input_kind_and_invalid_configuration_fail_closed(self):
        source = source_from_text('{"request_id":"REQ","status":504}\n', declared=InputKind.TERMINAL_TEXT)
        self.assertEqual(adapt_jsonl_source(source).exit_code, 2)
        for config in (RequestJSONLConfig(request_fields=()), RequestJSONLConfig(request_fields=("request_id", "request_id")),
                       RequestJSONLConfig(request_fields=("",))):
            with self.subTest(config=config):
                self.assertEqual(adapt_jsonl_source(source_from_text('{"request_id":"REQ"}\n'), config=config).exit_code, 2)

    def test_source_and_adapter_repr_never_emit_raw_values_or_field_names(self):
        raw = '{"request_id":"REQUEST_SECRET_SYNTHETIC","unknown_custom_key":"VALUE_SECRET_SYNTHETIC","status":504}\n'
        result = adapt_jsonl_source(source_from_text(raw))
        rendered = repr(result) + json.dumps(result.to_public_dict())
        for marker in ("REQUEST_SECRET_SYNTHETIC", "VALUE_SECRET_SYNTHETIC", "unknown_custom_key"):
            self.assertNotIn(marker, rendered)


if __name__ == "__main__":
    unittest.main()
