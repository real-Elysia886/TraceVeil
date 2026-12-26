"""Fixed round-trip decisions, independent contradictions and strict reply syntax."""
from contextlib import redirect_stdout
from dataclasses import replace
from io import StringIO
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from tools import roundtrip_bench as bench
from tools.roundtrip_cases import fingerprint, scenarios
from traceveil.v2.brief import audit_brief, prepare_brief
from traceveil.v2.contracts import InputKind, LocalDiagnosticQuery, QueryKind
from traceveil.v2.http_layout import DEFAULT_HTTP_LAYOUT, parse_http_layout
from traceveil.v2.ingest import paste_input, read_sources
from traceveil.v2.reply import check_reply, check_reply_from_reader


DOCS = Path(__file__).resolve().parents[1] / 'docs/v2'
QUERY = LocalDiagnosticQuery(QueryKind.HTTP_STATUS, status_filter=409)
CASES = {c.case: c for c in scenarios()}


def _sources(logs):
    return read_sources(paste_input(log, declared_kind=InputKind.REQUEST_JSONL) for log in logs)


def _brief(case, lang='zh'):
    layout = parse_http_layout(case.layout.encode()) if case.layout else DEFAULT_HTTP_LAYOUT
    sources = _sources(case.sources)
    payload = prepare_brief(sources, QUERY, layout=layout, ask_table=True, lang=lang).payload_bytes
    if case.edit:
        payload = payload.replace(*(s.encode() for s in case.edit))
    return _sources(case.reload) if case.reload else sources, payload, layout


class RoundTripTests(unittest.TestCase):
    def test_prospective_answers_and_old_wheel_comparison(self):
        self.assertEqual(len(CASES), 56)
        self.assertEqual(fingerprint(CASES.values()), '649d071950b8f1558a76ec64206a54ea9b721a4988ff69d4bf50ee9ac4055d92')
        old = json.loads((DOCS / 'roundtrip-bench-before.json').read_bytes())
        current = json.loads((DOCS / 'roundtrip-bench.json').read_bytes())
        self.assertEqual(old['cases_sha256'], current['cases_sha256'])
        self.assertEqual(old['summary']['false_pass'], 3)
        self.assertEqual(old['summary']['wrong_decisions'], 14)
        for record in (old, current):
            self.assertEqual([(r['case'], r['expected']) for r in record['trials']],
                             [(c.case, c.expected) for c in CASES.values()])
        with patch('socket.socket', side_effect=AssertionError):
            result = bench.run()
        self.assertEqual(result, current)
        for trial in result['trials']:
            self.assertEqual(trial['actual'], trial['expected'], trial)
            self.assertFalse(trial['unmet'], trial)
        self.assertEqual(result['summary'], dict(cases=56, mismatches=0, not_reached=0, wrong_decisions=0,
                         false_pass=0, false_block=0, fail=26, error=2, review=16, **{'pass': 12}))

    def test_cli_status_and_no_overwrite(self):
        with TemporaryDirectory() as directory, redirect_stdout(StringIO()):
            target = Path(directory) / 'results.json'
            target.write_bytes(b'prior')
            with patch.object(bench, 'run', return_value={'summary': {'mismatches': 1}}):
                self.assertEqual(bench.main(['--out', str(target)]), 2)
                self.assertEqual(bench.main([]), 1)
            self.assertEqual(target.read_bytes(), b'prior')

    def test_diagnostics_do_not_rely_on_a_reply_or_echo_unconfirmed_coordinates(self):
        for case_name, issue, position in (
            ('gap-wrong-scope-audit', 'brief_link_conflict', (4, 1)),
            ('gap-self-link-reply', 'brief_link_conflict', (1, 1)),
            ('gap-repeat-link-audit', 'brief_invalid_rows', (None, None)),
            ('gap-bad-row-audit', 'brief_invalid_rows', (None, None)),
            ('typed-gap-mixed-types', 'brief_link_conflict', (1, 1)),
            ('known-scope-gap', 'brief_link_conflict', (4, 1)),
            ('typed-gap-bad-citation', 'brief_invalid_rows', (None, None)),
        ):
            for lang in ('zh', 'en'):
                with self.subTest(case=case_name, lang=lang):
                    case = CASES[case_name]
                    sources, data, layout = _brief(case, lang)
                    args = dict(layout=layout, ask_table=True, lang=lang)
                    result = audit_brief(sources, data, QUERY, **args)
                    self.assertEqual((result.exit_code, result.issue.code), (1, issue))
                    self.assertEqual((result.issue.source, result.issue.record), position)
                    self.assertIsNone(result.payload_bytes)
                    blocked = check_reply_from_reader(sources, data, lambda: self.fail('read reply'), QUERY, **args)
                    self.assertEqual(blocked.brief_conflict, result.issue)
                    self.assertEqual(blocked.source_issue, result.source_gap)
                    self.assertEqual(blocked.checked, 0)
                    for item in (result, blocked):
                        report = item.to_public_dict(lang=lang)
                        self.assertIn(case.gap, report['next_step'])
                        self.assertEqual(report['next_step'].isascii(), lang == 'en')
                        for marker in ('quarry-3912', 'S2#0', 'spare-829', 'flow.key'):
                            self.assertNotIn(marker, repr(report))

    def test_insufficient_bindings_do_not_turn_into_contradictions(self):
        case = CASES['typed-unknown-id']
        for row in ({}, {'req': ''}, {'req': '[removed]'}, {'req': None}, {'req': False},
                    {'req': 'wrong', 'request_id': '874'}, {'req': []}):
            data = json.dumps({'status': 409, **row}) + '\n' + case.sources[0].splitlines()[1]
            with self.subTest(row=row):
                sources, brief, layout = _brief(replace(case, reload=(data, case.sources[1])))
                outcome = audit_brief(sources, brief, QUERY, layout=layout, ask_table=True)
                self.assertEqual(outcome.exit_code, 3)
                self.assertIsNone(outcome.source_gap)
        # Here the application record itself is absent in the new, shorter log.
        shortened = replace(case, reload=(case.sources[0], case.sources[1].splitlines()[0]), edit=())
        sources, data, layout = _brief(shortened)
        self.assertEqual(audit_brief(sources, data, QUERY, layout=layout, ask_table=True).exit_code, 3)

    def test_local_literal_and_nested_fields_stay_ambiguous(self):
        case = CASES['five-sources']
        for key in ('flow.key', 'flow'):
            first = json.loads(case.sources[0].splitlines()[0])
            first['flow'] = {'key': 'other'}
            if key == 'flow':
                first['flow.key'], first['flow']['key'] = first['flow']['key'], first['flow.key']
            data = json.dumps(first) + '\n' + '\n'.join(case.sources[0].splitlines()[1:])
            sources, brief, layout = _brief(replace(case, reload=(data, *case.sources[1:])))
            self.assertEqual(audit_brief(sources, brief, QUERY, layout=layout, ask_table=True).exit_code, 3)

    def test_bad_source_after_gap_has_priority_over_bad_row(self):
        case = CASES['gap-bad-row-audit']
        sources, data, layout = _brief(replace(case, reload=(*case.reload[:-1], '{broken}\n')))
        outcome = audit_brief(sources, data, QUERY, layout=layout, ask_table=True)
        self.assertEqual(outcome.exit_code, 2)
        self.assertEqual(outcome.issue.source, 5)

    def test_physical_row_limits_and_per_value_code_spans(self):
        case = CASES['typed-valid']
        sources, brief, layout = _brief(case)
        def check(text):
            return check_reply(sources, brief, text.encode(), QUERY, layout=layout, ask_table=True)
        parts = case.reply.splitlines()
        for index in range(3):
            for left in (True, False):
                for size, expected in ((8192, 0), (8193, 3)):
                    rows = parts.copy()
                    rows[index] = (rows[index].rjust if left else rows[index].ljust)(size, '\t')
                    self.assertEqual(check('\r\n'.join(rows)).exit_code, expected)
        for scalar, label in (('409', 'HTTP'), ('69', 'Line'), ('2', 'Requests')):
            literal = '| ' + scalar + ' |'
            quoted = case.reply.replace(literal, '| `' + scalar + '` |')
            self.assertEqual(check(quoted).exit_code, 0)
            result = check(case.reply.replace(literal, '| `999` |'))
            self.assertEqual((result.exit_code, result.reply_line, result.reply_columns), (1, 3, (label,)))
            self.assertEqual(check(case.reply.replace(literal, '| ``' + scalar + '`` |')).exit_code, 3)
        self.assertEqual(check(case.reply.replace('KeyError', '`KeyError`')).exit_code, 0)
        self.assertEqual(check(CASES['typed-inline-each'].reply).exit_code, 0)
        result = check(CASES['typed-whole-list-code'].reply)
        self.assertEqual((result.reply_line, result.reply_columns), (3, ('Evidence',)))
