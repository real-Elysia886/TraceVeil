"""Nested bindings, service isolation, independent byte readback and CLI round trips."""

from contextlib import redirect_stderr, redirect_stdout
from io import StringIO
import json
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from traceveil.cli import main
from traceveil.v2.adapter_jsonl import RequestJSONLConfig
from traceveil.v2.brief import audit_brief, prepare_brief
from traceveil.v2.contracts import ContractError, InputKind, LocalDiagnosticQuery, QueryKind, SectionStatus
from traceveil.v2.http_layout import HTTPLayout, LAYOUT_FORMAT, MAX_LAYOUT_BYTES, parse_http_layout, read_http_layout
from traceveil.v2.ingest import paste_input, read_sources

CASE = Path(__file__).resolve().parents[1] / 'examples/grouped_http'
SAMPLES = [CASE / f'{app}-{part}.jsonl' for app in ('alpha', 'beta') for part in ('gateway', 'app')]
QUERY = LocalDiagnosticQuery(QueryKind.HTTP_STATUS, status_filter=502)


def _sources(*texts):
    return read_sources([paste_input(t, declared_kind=InputKind.REQUEST_JSONL) for t in texts])


def _run(*args):
    with redirect_stdout(StringIO()) as out, redirect_stderr(StringIO()) as err:
        rc = main(list(map(str, args)))
    return rc, out.getvalue() + err.getvalue()


class LayoutTests(unittest.TestCase):
    def setUp(self):
        self.logs = _sources(*(p.read_text(encoding='utf-8') for p in SAMPLES))
        self.layout = read_http_layout(CASE / 'layout.json')

    def test_identical_local_ids_are_separate_and_retries_are_all_present(self):
        result = prepare_brief(self.logs, QUERY, layout=self.layout)
        self.assertEqual(result.exit_code, 0, result)
        self.assertEqual(result.answer_count, 3)
        self.assertEqual(result.payload_bytes.splitlines()[-3:], [
            b'| S1#1 | S2#1 | `TimeoutError` | 42 |',
            b'| S1#1 | S2#2 | `ReadTimeout` | 43 |',
            b'| S3#1 | S4#1 | `ValueError` | 88 |',
        ])
        joined = HTTPLayout(self.layout.config)
        self.assertEqual(prepare_brief(self.logs, QUERY, layout=joined).answer_count, 6)
        wrong = HTTPLayout(self.layout.config, (1, 2, 2, 1))
        other = prepare_brief(self.logs, QUERY, layout=wrong)
        self.assertEqual(other.answer_count, 3)
        self.assertNotEqual(other.payload_bytes, result.payload_bytes)
        self.assertEqual(audit_brief(self.logs, other.payload_bytes, QUERY, layout=self.layout).exit_code, 1)
        self.assertEqual(audit_brief(self.logs, result.payload_bytes, QUERY, layout=joined).exit_code, 1)
        self.assertNotEqual(audit_brief(self.logs, result.payload_bytes, QUERY).exit_code, 0)
        self.assertNotIn('trace.id', repr(self.layout))
        self.assertNotIn('demo-local-001', repr(result))

    def test_reader_does_not_depend_on_generator_or_the_request_adapter(self):
        result = prepare_brief(self.logs, QUERY, layout=self.layout)
        with patch('traceveil.v2.disclosure.adapt_jsonl_source', side_effect=AssertionError), \
                patch('traceveil.v2.adapter_jsonl.adapt_jsonl_source', side_effect=AssertionError), \
                patch('traceveil.v2.brief.plan_request_disclosure', side_effect=AssertionError):
            checked = audit_brief(self.logs, result.payload_bytes, QUERY, layout=self.layout)
            self.assertEqual(checked.exit_code, 0)
        bad = SimpleNamespace(status=SectionStatus.PASS, answers=[
            ((1, 1), (4, 1), 'ValueError', 88),
            ((3, 1), (2, 1), 'TimeoutError', 42),
            ((3, 1), (2, 2), 'ReadTimeout', 43),
        ])
        with patch('traceveil.v2.brief.plan_request_disclosure', return_value=bad):
            rejected = prepare_brief(self.logs, QUERY, layout=self.layout)
        self.assertEqual(rejected.exit_code, 1)
        self.assertIsNone(rejected.payload_bytes)

    def test_nested_private_ids_in_unselected_records_are_checked_too(self):
        rows = [s.raw_text for s in self.logs]
        rows[2] += '{"trace":{"id":"TimeoutError"},"http.status_code":201}\n'
        rejected = prepare_brief(_sources(*rows), QUERY, layout=self.layout)
        self.assertEqual(rejected.exit_code, 1)
        self.assertEqual(rejected.issue.source, 3)
        self.assertIsNone(rejected.payload_bytes)

    def test_ambiguous_bindings_and_invalid_scalars_never_pass_either_path(self):
        good = prepare_brief(self.logs, QUERY, layout=self.layout).payload_bytes
        original = [s.raw_text for s in self.logs]
        for bad in ('{}', '', '{"trace.id":"x","trace":{"id":"x"}}',
                    '{"request.id":42,"trace.id":42}', '{"trace.id":true}',
                    '{"trace.id":1,"code.lineno":false}', '{"trace.id":1,"error.type":null}',
                    '{"trace.id":1,"http.status_code":502.0}', '{"trace.id":1,"trace.id":1}',
                    '{"trace.id":1,"error.type":"OK","error":{"type":"OK"}}',
                    '{"trace.id":"demo-local-001","http.status_code":502,"code.lineno":3}'):
            with self.subTest(row=bad):
                sources = _sources(bad, *original[1:])
                self.assertNotEqual(audit_brief(sources, good, QUERY, layout=self.layout).exit_code, 0)
                self.assertIsNone(prepare_brief(sources, QUERY, layout=self.layout).payload_bytes)

    def test_strict_layout_grammar_does_not_echo_local_names(self):
        forms = [{'request_fields': []}, {'request_fields': 'id'}, {'unrecognized': 'private'},
                 {'groups': [1, True]}, {'groups': [0]}, {'groups': []}, {'groups': [6]},
                 {'groups': None}, {'request_fields': ['row.id', 'row.id']},
                 {'event_field': 'headers.authorization'}, {'status_field': 'req'},
                 {'event_field': 'code', 'line_field': 'code.lineno'}, {'event_field': 'error..name'},
                 {'line_field': '@meta[1]'}, {'line_field': 'A' * 65}, {'line_field': 'private\nfield'},
                 {'event_field': ['unused']}, {'format': 'different', 'groups': [1]}]
        raw = [json.dumps({'format': LAYOUT_FORMAT, **f}).encode() for f in forms]
        raw += [b'', b'\xff', b'{}', b'[]', b'{' * (MAX_LAYOUT_BYTES + 1),
                b'{"format":"traceveil-http-layout-v1","groups":[1],"groups":[1]}']
        for data in raw:
            with self.subTest(data=data[:40]), self.assertRaises(ContractError) as exc:
                parse_http_layout(data)
            self.assertNotIn('private', str(exc.exception))
        with self.assertRaises(ContractError):
            HTTPLayout(RequestJSONLConfig(request_fields=('k', 'k')))
        with self.assertRaisesRegex(ContractError, 'http_group_count_mismatch'):
            self.layout.scopes(3)
        for args in ({'allowed_events': {'CustomTimeout': False}}, {'lang': []}, {'layout': None}):
            with self.assertRaises(ContractError):
                prepare_brief(self.logs, QUERY, **args)

    def test_local_layout_in_full_disclosure_brief_audit_and_explain(self):
        inputs = [part for path in SAMPLES for part in ('--source', path)]
        common = [*inputs, '--status', '502', '--layout', CASE / 'layout.json']
        with TemporaryDirectory() as folder:
            for command, flag in [('prepare', []), ('disclose', ['--disclosure']), ('brief', ['--brief'])]:
                output = Path(folder) / f'{command}.md'
                rc, log = _run(command, *common, '--out', output)
                self.assertEqual(rc, 0, log)
                rc, checked = _run('audit', *flag, *common, '--candidate', output)
                self.assertEqual(rc, 0, checked)
                for private in ('demo-local-001', 'trace.id', 'code.lineno', 'http.status_code', str(folder)):
                    self.assertNotIn(private, log + checked + output.read_text(encoding='utf-8'))
            full = Path(folder) / 'prepare.md'
            rc, log = _run('explain', *common, '--candidate', full, '--json')
            self.assertEqual(rc, 0, log)
            self.assertEqual(json.loads(log)['pair_delta']['unchanged'], 3)
            wrong = Path(folder) / 'incorrect.json'
            wrong.write_text((CASE / 'layout.json').read_text().replace('1, 1, 2, 2', '1, 2, 2, 1'))
            for name, flags in [('brief', ['--brief']), ('prepare', []), ('disclose', ['--disclosure'])]:
                rc, checked = _run('audit', *flags, *common[:-1], wrong, '--candidate', Path(folder) / (name + '.md'))
                self.assertNotEqual(rc, 0, checked)

    def test_wrong_layout_invocations_never_fall_back_to_implicit_defaults(self):
        with TemporaryDirectory() as folder:
            config = CASE / 'layout.json'
            output = Path(folder) / 'brief.md'
            for args in (['--demo'], ['--demo', '--status', '504'], ['--allow-module', 'requests'],
                         ['--source', SAMPLES[0], '--status', '502'],
                         ['--source', SAMPLES[0], '--status', '502', '--layout', config],
                         ['--source', SAMPLES[0], '--status', '502', '--kind', 'terminal-text']):
                with self.subTest(args=args):
                    rc, log = _run('brief', *args, '--layout', config, '--out', output)
                    self.assertEqual(rc, 2, log)
                    self.assertNotIn(str(config), log)
                    self.assertFalse(output.exists())
            rc, log = _run('brief', '--status', '502', '--layout', Path(folder) / 'missing-private-layout')
            self.assertEqual(rc, 2, log)
            self.assertNotIn('missing-private-layout', log)
