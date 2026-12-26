"""Storage, parsing, privacy scanning and citations use the same physical rows."""

from itertools import product
import json
import unittest

from traceveil.v2.adapter_jsonl import adapt_jsonl_source
from traceveil.v2.brief import audit_brief, prepare_brief
from traceveil.v2.candidate_parser import parse_external_candidate
from traceveil.v2.contracts import InputKind, LocalDiagnosticQuery, QueryKind, SectionStatus, physical_lines
from traceveil.v2.ingest import paste_input, read_sources
from traceveil.v2.service import audit_candidate

QUERY = LocalDiagnosticQuery(QueryKind.HTTP_STATUS, status_filter=503)


def _source(text):
    return read_sources([paste_input(text, declared_kind=InputKind.REQUEST_JSONL)])


def _text(separator, end, **fields):
    return end.join(json.dumps(row, ensure_ascii=False) for row in (
        {'req': 'original-a', 'status': 503, 'note': '中文' + separator + 'after', **fields},
        {'req': 'original-a', 'event': 'OSError', 'line': 37},
    )) + end


class PhysicalLinesTests(unittest.TestCase):
    def test_all_control_separators_match_ingest_byte_semantics(self):
        characters = ('', 'a', '\n', '\r', '\r\n', '\v', '\f', '\x1c', '\x1d', '\x1e', '\x85', '\u2028', '\u2029', '中')
        for pieces in product(characters, repeat=3):
            raw = ''.join(pieces)
            for keep in (True, False):
                self.assertEqual([p.encode() for p in physical_lines(raw, keepends=keep)],
                                 raw.encode().splitlines(keepends=keep), repr(raw))

    def test_embedded_json_separators_do_not_shift_application_or_privacy_coordinates(self):
        for separator, end in product(('\x85', '\u2028', '\u2029'), ('\r\n', '\n', '\r')):
            with self.subTest(separator=repr(separator), end=repr(end)):
                logs = _source(_text(separator, end))
                adapted = adapt_jsonl_source(logs[0])
                self.assertEqual(adapted.status, SectionStatus.PASS)
                self.assertEqual(len(adapted.records), logs[0].line_count)
                self.assertEqual(adapted.records[1].location.record, 2)
                self.assertEqual(adapted.records[1].location.span.start, logs[0].raw_text.index(end) + len(end))
                result = prepare_brief(logs, QUERY)
                self.assertEqual(result.exit_code, 0, result)
                self.assertIn(b'| S1#1 | S1#2 | `OSError` | 37 |', result.payload_bytes)
                self.assertEqual(audit_brief(logs, result.payload_bytes, QUERY).exit_code, 0)
                collision = _source(_text(separator, end, password='OSError'))
                self.assertEqual(prepare_brief(collision, QUERY).exit_code, 1)

    def test_external_candidate_and_source_use_consistent_physical_locations(self):
        for separator in ('\x85', '\u2028', '\u2029'):
            protected = _source(_text(separator, '\n', password='not-for-output'))
            candidate = _text(separator, '\n').replace('original-a', 'X').encode()
            parsed = parse_external_candidate(candidate, expected_positions=((1, 1), (1, 2)))
            self.assertEqual(parsed.status, SectionStatus.PASS)
            self.assertEqual([r.line_number for r in parsed.records], [1, 2])
            checked = audit_candidate(protected, candidate, query=QUERY, profile='request')
            # An unknown input note still requires review in the full-record workflow.
            self.assertEqual(checked.exit_code, 3)
            self.assertEqual(checked.report.query_summary['matched_count'], 1)
            self.assertIn('uncovered_free_text', checked.report.to_public_json())
            leaked = candidate.replace(b'after', b'not-for-output')
            self.assertEqual(audit_candidate(protected, leaked, query=QUERY, profile='request').exit_code, 1)

    def test_nonphysical_characters_do_not_join_two_json_records(self):
        for separator in ('\v', '\f', '\x1c', '\x1d', '\x1e', '\x85', '\u2028', '\u2029'):
            raw = _text(' ', '\n').strip().replace('\n', separator)
            logs = _source(raw)
            self.assertEqual(logs[0].line_count, 1)
            self.assertEqual(prepare_brief(logs, QUERY).exit_code, 2)
            self.assertNotEqual(parse_external_candidate(raw.encode()).status, SectionStatus.PASS)
