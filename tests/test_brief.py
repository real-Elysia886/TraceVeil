"""End-to-end contract for the offline, question-scoped handoff."""

from contextlib import redirect_stderr, redirect_stdout
from io import StringIO
import json
from pathlib import Path
import socket
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from traceveil.cli import main
from traceveil.v2 import brief
from traceveil.v2.contracts import InputKind, LocalDiagnosticQuery, QueryKind, SectionStatus
from traceveil.v2.ingest import paste_input, read_sources
from traceveil.v2.service import audit_candidate, prepare_candidate


def sources(*texts, kind=InputKind.REQUEST_JSONL):
    return read_sources([paste_input(text, declared_kind=kind) for text in texts])


def log(*rows):
    return ''.join(json.dumps(row) + '\n' for row in rows)


def traceback_text(name='requests'):
    return ('Traceback (most recent call last):\n'
            '  File "/home/private_person/confidential.py", line 19, in private_function\n'
            '    import confidential_snippet\n'
            f"ModuleNotFoundError: No module named '{name}'\n")


GATEWAY = log({'request_id': 'hidden-alpha', 'status': 504, 'user': 'sensitive-name'},
              {'request_id': 'hidden-beta', 'status': 504},
              {'request_id': 'hidden-alpha', 'status': 504},
              {'request_id': 'hidden-other', 'status': 200, 'message': 'private irrelevant note'})
APPLICATION = log({'req': 'hidden-beta', 'event': 'ConnectionError', 'line': 88},
                  {'req': 'hidden-alpha', 'event': 'TimeoutError', 'line': 42},
                  {'req': 'hidden-other', 'event': 'private-event', 'line': 33})
HTTP = LocalDiagnosticQuery(QueryKind.HTTP_STATUS, status_filter=504)
MODULE = LocalDiagnosticQuery(QueryKind.MISSING_MODULE, allowed_modules=frozenset({'requests'}))


class BriefTests(unittest.TestCase):
    def test_credential_also_used_as_long_numeric_id_still_blocks_the_code_line(self):
        for key in ('req', 'username'):
            for credential in ('99383', 99383, 99383.0):
                with self.subTest(key=key, credential=credential):
                    rows = [dict(req='primary', status=504), dict(req='primary', event='TimeoutError', line=99383),
                            {'req': 'unrelated', key: '99383'}, dict(req='other', password=credential)]
                    for order in (rows, rows[::-1]):
                        result = brief.prepare_brief(sources(log(*order)), HTTP)
                        self.assertEqual(result.exit_code, 1, result)
                        self.assertEqual(result.issue.code, 'brief_credential_collision')
                        self.assertIsNone(result.payload_bytes)

    def test_module_authorization_is_scoped_to_the_exception(self):
        for name, snippet in (('requests', 'password = "requests"'), ('requests', 'password = "quest"'),
                              ('pkg.sub', 'endpoint = "https://PKG.SUB/"'), ('pkg.sub', 'password = "pkg.sub"')):
            with self.subTest(name=name, snippet=snippet):
                query = LocalDiagnosticQuery(QueryKind.MISSING_MODULE, allowed_modules=frozenset({name}))
                plain = traceback_text(name)
                safe = sources(plain, kind=InputKind.PYTHON_TRACEBACK)
                unsafe = sources(plain.replace('import confidential_snippet', snippet), kind=InputKind.PYTHON_TRACEBACK)
                shared = prepare_candidate(safe, query=query)
                summary = brief.prepare_brief(safe, query)
                self.assertEqual(shared.exit_code, 0, shared.report)
                self.assertEqual(summary.exit_code, 0, summary)
                for checked in (prepare_candidate(unsafe, query=query),
                                audit_candidate(unsafe, shared.snapshot.payload_bytes, query=query)):
                    self.assertEqual(checked.report.privacy.status, SectionStatus.FAIL, checked.report)
                    self.assertNotIn(name, checked.report.to_public_json())
                for checked in (brief.prepare_brief(unsafe, query),
                                brief.audit_brief(unsafe, summary.payload_bytes, query)):
                    self.assertEqual(checked.exit_code, 1, checked)
                    self.assertIsNone(checked.payload_bytes)
                    self.assertNotIn(name, repr(checked))

    def test_failed_chain_points_to_the_first_unapproved_exception_in_both_directions(self):
        connector = 'During handling of the above exception, another exception occurred:\n'
        data = sources(traceback_text() + connector + traceback_text('private_import'),
                       kind=InputKind.PYTHON_TRACEBACK)
        both = LocalDiagnosticQuery(QueryKind.MISSING_MODULE, allowed_modules=frozenset({'requests', 'private_import'}))
        valid = brief.prepare_brief(data, both)
        self.assertEqual(valid.answer_count, 2)
        for result in (brief.prepare_brief(data, MODULE), brief.audit_brief(data, valid.payload_bytes, MODULE)):
            self.assertEqual(result.exit_code, 3)
            self.assertEqual((result.issue.code, result.issue.source, result.issue.record),
                             ('brief_module_not_approved', 1, 9))
            self.assertIsNone(result.payload_bytes)
            self.assertNotIn('private_import', repr(result.to_public_dict()))

    def setUp(self):
        self.logs = sources(GATEWAY, APPLICATION)

    def test_only_answer_cells_and_retained_retries(self):
        for lang in ('zh', 'en'):
            with self.subTest(lang=lang), patch.object(socket, 'socket', side_effect=AssertionError):
                result = brief.prepare_brief(self.logs, HTTP, lang=lang)
                self.assertEqual(result.exit_code, 0, result)
                self.assertEqual(result.answer_count, 3)
                text = result.payload_bytes.decode('utf-8')
                self.assertIn('HTTP 504', text)
                self.assertIn('| S1#1 | S2#2 | `TimeoutError` | 42 |', text)
                self.assertIn('| S1#2 | S2#1 | `ConnectionError` | 88 |', text)
                self.assertIn('| S1#3 | S2#2 | `TimeoutError` | 42 |', text)
                for private in ('hidden-', 'private', 'sensitive-name', 'S1#4', 'S2#3'):
                    self.assertNotIn(private, text)
                self.assertNotIn('TimeoutError', repr(result) + json.dumps(result.to_public_dict()))
                with patch.object(brief, 'prepare_brief', side_effect=AssertionError), \
                     patch.object(brief, 'plan_request_disclosure', side_effect=AssertionError):
                    checked = brief.audit_brief(self.logs, result.payload_bytes, HTTP, lang=lang)
                self.assertEqual(checked.exit_code, 0, checked)
                self.assertIsNone(checked.payload_bytes)

    def test_tampering_never_releases_a_partial_result(self):
        good = brief.prepare_brief(self.logs, HTTP).payload_bytes
        for mutation in (good.replace(b'S2#1', b'S2#2'), good.replace(b'42', b'88'),
                         good.replace(b'504', b'502'), good.replace(b'TimeoutError', b'OtherError'),
                         good.replace(b'S1#3', b'S1#1'), good.split(b'| S1#3')[0],
                         good + b'private note\n', good + b'\n', good.replace(b'\n', b'\r\n'),
                         b'\xef\xbb\xbf' + good, good.replace(b'42', b'042')):
            with self.subTest(mutation=mutation[-64:]):
                checked = brief.audit_brief(self.logs, mutation, HTTP)
                self.assertEqual(checked.status, SectionStatus.FAIL, checked)
                self.assertIsNone(checked.payload_bytes)
                self.assertNotIn('private note', repr(checked))
        self.assertEqual(brief.audit_brief(self.logs, good, HTTP, lang='en').exit_code, 1)

    def test_unknown_names_need_explicit_approval_and_free_text_is_never_accepted(self):
        for event in ('PrivateDomainError', 'note with spaces', 'Alert\n| fake |', 'x```', 'A\u202eB'):
            with self.subTest(event=event):
                data = sources(GATEWAY, APPLICATION.replace('TimeoutError', json.dumps(event)[1:-1]))
                result = brief.prepare_brief(data, HTTP)
                self.assertEqual(result.exit_code, 3, result)
                self.assertIsNone(result.payload_bytes)
                self.assertNotIn(event, repr(result))
        custom = sources(GATEWAY, APPLICATION.replace('TimeoutError', 'CustomTimeout'))
        result = brief.prepare_brief(custom, HTTP, allowed_events={'CustomTimeout'})
        self.assertEqual(result.exit_code, 0, result)
        self.assertNotEqual(brief.audit_brief(custom, result.payload_bytes, HTTP).exit_code, 0)

    def test_omitted_secret_can_never_be_reintroduced_as_an_event(self):
        data = sources(GATEWAY + log({'req': 'elsewhere', 'status': 200, 'password': 'TimeoutError'}), APPLICATION)
        result = brief.prepare_brief(data, HTTP)
        self.assertEqual(result.exit_code, 1, result)
        self.assertIsNone(result.payload_bytes)

    def test_incomplete_and_oversized_evidence_is_not_silently_truncated(self):
        for data in (sources(GATEWAY), sources(GATEWAY + log({'req': 'lost', 'status': 504}), APPLICATION),
                     sources(GATEWAY * 40, APPLICATION), sources(GATEWAY, APPLICATION + log({'req': 'hidden-alpha', 'event': 'OK'})),
                     sources(log({'req': 'x', 'status': 504, 'event': 'TimeoutError', 'line': 9})),
                     sources(GATEWAY, APPLICATION.replace('hidden-beta', 'other'))):
            result = brief.prepare_brief(data, HTTP)
            self.assertEqual(result.exit_code, 3, result)
            self.assertIsNone(result.payload_bytes)

    def test_nested_private_fields_and_credential_number_collisions_block(self):
        for extra in ({'metadata': {'username': 'TimeoutError'}}, {'nested': [{'user': 'TimeoutError'}]},
                      {'metadata': {'authorization': 'Bearer TimeoutError'}}, {'password': 42},
                      {'password': '504'}, {'metadata': [{'req': 'TimeoutError'}]}):
            with self.subTest(extra=extra):
                data = sources(GATEWAY + log(dict(req='ignored', status=200, **extra)), APPLICATION)
                result = brief.prepare_brief(data, HTTP)
                self.assertEqual(result.status, SectionStatus.FAIL)
                self.assertIsNone(result.payload_bytes)

    def test_integer_id_is_distinct_from_text_id_and_can_coincide_with_code_line(self):
        data = sources(log({'req': 42, 'status': 504}, {'req': '42', 'status': 200},
                           {'req': '42', 'event': 'ValueError', 'line': 17},
                           {'req': 42, 'event': 'TimeoutError', 'line': 42}))
        result = brief.prepare_brief(data, HTTP)
        self.assertEqual(result.exit_code, 0, result)
        self.assertEqual(result.answer_count, 1)
        self.assertIn(b'S1#4', result.payload_bytes)
        self.assertNotIn(b'ValueError', result.payload_bytes)

    def test_module_approval_is_exact_and_all_or_nothing(self):
        data = sources(traceback_text(), kind=InputKind.PYTHON_TRACEBACK)
        result = brief.prepare_brief(data, MODULE)
        self.assertEqual(result.exit_code, 0, result)
        self.assertIn(b'| S1#4 | `requests` |', result.payload_bytes)
        self.assertNotIn(b'private', result.payload_bytes)
        self.assertNotIn(b'confidential', result.payload_bytes)
        self.assertEqual(brief.audit_brief(data, result.payload_bytes.replace(b'requests', b'numpy'), MODULE).exit_code, 1)
        joined = traceback_text() + 'During handling of the above exception, another exception occurred:\n' + traceback_text('private_mod')
        data = sources(joined, kind=InputKind.PYTHON_TRACEBACK)
        result = brief.prepare_brief(data, MODULE)
        self.assertEqual(result.exit_code, 3)
        self.assertIsNone(result.payload_bytes)
        self.assertNotIn('private_mod', repr(result))


class BriefCLITests(unittest.TestCase):
    def command(self, *args):
        output, errors = StringIO(), StringIO()
        with redirect_stdout(output), redirect_stderr(errors):
            code = main(list(map(str, args)))
        return code, json.loads(output.getvalue() or errors.getvalue())

    def test_generate_verify_refuse_overwrite_and_duplicate_stdin(self):
        with TemporaryDirectory() as directory:
            g, a, output = [Path(directory) / name for name in ('gateway.jsonl', 'app.jsonl', 'issue.md')]
            g.write_text(GATEWAY, encoding='utf-8')
            a.write_text(APPLICATION, encoding='utf-8')
            args = ['--source', g, '--source', a, '--status', '504']
            code, report = self.command('brief', *args, '--out', output)
            self.assertEqual(code, 0, report)
            self.assertNotIn(str(g), str(report))
            before = output.read_bytes()
            self.assertEqual(self.command('audit', '--brief', *args, '--candidate', output)[0], 0)
            self.assertEqual(self.command('brief', *args, '--out', output)[0], 2)
            self.assertEqual(output.read_bytes(), before)
            output.write_bytes(before + b'\n')
            self.assertEqual(self.command('audit', '--brief', *args, '--candidate', output)[0], 1)
            self.assertEqual(self.command('brief', *args, '--out', g)[0], 2)
            self.assertEqual(g.read_bytes().decode().replace('\r\n', '\n'), GATEWAY)
            for opt in ('--brief', '--disclosure'):
                self.assertEqual(self.command('audit', opt, '--source', '-', '--kind', 'request-jsonl',
                                              '--status', 504, '--candidate', '-')[0], 2)

    def test_blocked_flow_has_no_artifact(self):
        with TemporaryDirectory() as directory:
            src, out = Path(directory) / 'custom.txt', Path(directory) / 'brief.md'
            src.write_text(traceback_text('private_mod'), encoding='utf-8')
            code, report = self.command('brief', '--source', src, '--allow-module', 'requests', '--out', out)
            self.assertEqual(code, 3, report)
            self.assertNotIn('private_mod', str(report))
            self.assertFalse(out.exists())
