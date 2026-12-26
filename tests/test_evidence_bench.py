"""Frozen CLI controls plus old-file compatibility at the source/candidate boundary."""
import json
from pathlib import Path
import unittest
from unittest.mock import patch

from tools import evidence_bench
from traceveil.v2.adapter_jsonl import adapt_jsonl_source
from traceveil.v2.case504_query import query_504_matches
from traceveil.v2.contracts import InputKind, LocalDiagnosticQuery, QueryKind
from traceveil.v2.desktop_app import DesktopAppController
from traceveil.v2.diagnosis import diagnose
from traceveil.v2.ingest import paste_input, read_sources
from traceveil.v2.scan_service import scan_source
from traceveil.v2.service import audit_candidate, prepare_candidate


ROOT = Path(__file__).resolve().parents[1]
QUERY = LocalDiagnosticQuery(QueryKind.HTTP_STATUS, status_filter=504)


def inputs(marker):
    gw = [{'request_id': 'private-id', 'status': 504}, {'request_id': marker, 'status': 504}]
    app = [{'req': 'private-id', 'event': 'HTTPError', 'line': 42},
           {'req': marker, 'event': 'ReadTimeout', 'line': 66}]
    return read_sources([paste_input(''.join(json.dumps(row) + '\n' for row in group),
                                     declared_kind=InputKind.REQUEST_JSONL) for group in (gw, app)])


class EvidenceTests(unittest.TestCase):
    def test_cli_probes_match_frozen_expectations_and_published_results(self):
        saved = json.loads((ROOT / 'docs/v2/evidence-bench.json').read_bytes())
        with patch('socket.socket', side_effect=AssertionError):
            self.assertEqual(evidence_bench.run(), saved)
        self.assertEqual(saved['cases_sha256'], 'fda1ed5ad1b01f35878bf44818a27d88a2734c405005d1bb32f988a86f905768')
        self.assertEqual(len({t['case'] for t in saved['trials']}), 71)
        for trial in saved['trials']:
            self.assertTrue(trial['consistent'], trial)
            self.assertEqual(trial['expected'], trial['actual'], trial)

    def test_scan_and_parse_preserve_nonempty_placeholders_without_allowing_joins(self):
        for marker in (' ', '-', ' [ReDaCted] ', 'urn:uuid:{00000000-0000-0000-0000-000000000000}'):
            with self.subTest(marker=marker):
                sources = inputs(marker)
                parsed = adapt_jsonl_source(sources[0])
                self.assertEqual(parsed.exit_code, 0)
                self.assertEqual(parsed.records[1].resolved_fields['request'], marker)
                self.assertEqual(scan_source(sources[0]).exit_code, 1)
                self.assertFalse(query_504_matches([{'request_id': marker, 'status': 504}],
                                                   [{'req': marker, 'event': 'HTTPError', 'line': 66}]))
                outcome = prepare_candidate(sources, query=QUERY)
                self.assertEqual(outcome.exit_code, 3)
                self.assertIsNone(outcome.snapshot)
                self.assertIn('query_placeholder_request_id', [i.code for i in outcome.report.issues])

    def test_existing_aliases_cannot_fill_a_source_gap_or_imply_an_extra_answer(self):
        clean = inputs('other-private-id')
        old = prepare_candidate(clean, query=QUERY).snapshot.payload_bytes
        masked = inputs('-')
        for sources, location in ((masked, 'S1#2'), ((clean[0], masked[1]), 'S2#2'),
                                  ((masked[0], clean[1]), 'S1#2')):
            with self.subTest(location=location):
                audit = audit_candidate(sources, old, query=QUERY, max_issues=0)
                self.assertEqual(audit.exit_code, 3)
                self.assertEqual(audit.report.query_summary['extra_match_count'], 0)
                self.assertEqual(audit.source_gap.code, 'query_placeholder_request_id')
                result = diagnose(sources, old, 504)
                self.assertEqual(result.reason, 'query_placeholder_request_id')
                self.assertIn(location, result.describe())
                self.assertIsNone(result.delta)
                self.assertIsNone(result.replay_bytes)
                self.assertNotIn('private', str(result.to_public_dict()))
                ui = DesktopAppController(None)
                for source in sources:
                    ui.add_pasted_source(source.raw_text, declared_kind=InputKind.REQUEST_JSONL)
                ui.set_http_status(504)
                for action in (ui.run_prepare_sync, lambda: ui.audit_external_candidate(old)):
                    self.assertEqual(action().exit_code, 3)
                    self.assertIn(location, ui.state.next_step_guidance)
                    self.assertFalse(ui.state.can_save or ui.state.can_copy)
                for before, after in ((b'ReadTimeout', b'HTTPError'), (b'HTTPError', b'TimeoutError')):
                    changed = diagnose(sources, old.replace(before, after), 504)
                    self.assertEqual((changed.exit_code, changed.reason), (1, 'diagnostic_changed'))
                    self.assertIn(location, changed.describe())
                    self.assertIn('不符', changed.describe())
                    self.assertIsNone(changed.replay_bytes)
        self.assertEqual(audit_candidate(clean, old, query=QUERY).exit_code, 0)
