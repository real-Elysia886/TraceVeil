"""Evidence, retry multiplicity, local-only reports and command boundary tests."""

from contextlib import redirect_stderr, redirect_stdout
from io import StringIO
import json
from pathlib import Path
import socket
import tempfile
import unittest
from unittest.mock import patch

from traceveil.cli import main
from traceveil.v2.brief import audit_brief, prepare_brief
from traceveil.v2.contracts import InputKind, LocalDiagnosticQuery, QueryKind
from traceveil.v2.ingest import paste_input, read_sources
from traceveil.v2.reply import MAX_REPLY_BYTES, check_reply


HEADER = '| HTTP | Event | Line | Requests | Evidence |\n| --- | --- | --- | --- | --- |\n'
DEMO = HEADER + '| 504 | TimeoutError | 42 | 1 | S1#1->S2#1 |\n'
FIRST = '| 504 | `TimeoutError` | 42 | 1 | S1#1->S2#2, S1#1->S2#1 |\n'
SECOND = '| 504 | ConnectionError | 88 | 1 | S1#2->S2#3 |\n'
CORRECT = HEADER + SECOND + FIRST
QUERY = LocalDiagnosticQuery(QueryKind.HTTP_STATUS, status_filter=504)
GATEWAY = '{"req":"alpha_hidden","status":504}\n{"req":"beta_hidden","status":504}\n'
APP = ('{"req":"alpha_hidden","event":"TimeoutError","line":42}\n' * 2 +
       '{"req":"beta_hidden","event":"ConnectionError","line":88}\n')


def _originals(*texts, kind=InputKind.REQUEST_JSONL):
    return read_sources([paste_input(t, declared_kind=kind) for t in texts])


class ReplyTests(unittest.TestCase):
    def setUp(self):
        self.sources = _originals(GATEWAY, APP)
        self.data = prepare_brief(self.sources, QUERY, ask_table=True).payload_bytes

    def check(self, reply=CORRECT):
        return check_reply(self.sources, self.data, reply.encode() if isinstance(reply, str) else reply,
                           QUERY, ask_table=True)

    def test_brief_first_and_no_generation_or_network(self):
        for lang in ('zh', 'en'):
            for ask in (True, False):
                data = prepare_brief(self.sources, QUERY, lang=lang, ask_table=ask).payload_bytes
                self.assertEqual(HEADER.encode() in data, ask)
                self.assertEqual(audit_brief(self.sources, data, QUERY, lang=lang, ask_table=not ask).exit_code, 1)
                with patch.object(socket, 'socket', side_effect=AssertionError), \
                     patch('traceveil.v2.brief.plan_request_disclosure', side_effect=AssertionError):
                    r = check_reply(self.sources, data, CORRECT.encode(), QUERY, ask_table=ask, lang=lang)
                self.assertEqual((r.exit_code, r.expected, r.checked, r.groups), (0, 3, 3, 2))
                public = r.to_public_dict()
                self.assertTrue(public['table_verified'])
                self.assertFalse(public['recommendations_verified'] or public['root_cause_verified'])
                for private in ('TimeoutError', 'alpha_hidden', 'ConnectionError'):
                    self.assertNotIn(private, str(public) + repr(r))
        for damaged in (self.data.replace(b'42', b'88'), self.data + b'\n'):
            result = check_reply(self.sources, damaged, b'\xff', QUERY, ask_table=True)
            self.assertEqual((result.exit_code, result.reason, result.checked), (1, 'brief_not_verified', 0))
            self.assertFalse(result.to_public_dict()['brief_verified'])
        other = _originals(GATEWAY, APP.replace('42', '88'))
        self.assertEqual(check_reply(other, self.data, CORRECT.encode(), QUERY, ask_table=True).exit_code, 1)

    def test_semantically_correct_reordered_rows_and_retries(self):
        for reply in (CORRECT, HEADER + FIRST + SECOND, '\ufeff' + CORRECT.replace('\n', '\r\n'),
                      CORRECT.replace('->', ' → '), CORRECT.replace('S1#2->S2#3', '`S1#2 -> S2#3`'),
                      CORRECT.replace('---', ':----:').strip()):
            self.assertEqual(self.check(reply).exit_code, 0, reply)

    def test_wrong_counts_and_unchanged_cardinality_cannot_pass(self):
        failures = (
            (CORRECT.replace('42', '88'), 'reply_fact_mismatch', 4),
            (CORRECT.replace('TimeoutError', 'ValueError'), 'reply_fact_mismatch', 4),
            (CORRECT.replace('504', '502'), 'reply_status_mismatch', 3),
            (CORRECT.replace('42 | 1', '42 | 2'), 'reply_count_mismatch', 4),
            (CORRECT.replace('S2#1', 'S2#2'), 'reply_duplicate_reference', 4),
            (CORRECT.replace('S1#1->S2#2', 'S1#2->S2#3'), 'reply_duplicate_reference', 4),
            (CORRECT.replace('S2#1', 'S2#3'), 'reply_unknown_reference', 4),
            (CORRECT.replace(', S1#1->S2#1', ''), 'reply_missing_reference', None),
            (CORRECT + FIRST, 'reply_duplicate_group', 5),
            (HEADER + SECOND, 'reply_missing_reference', None),
            (HEADER, 'reply_missing_reference', None),
        )
        for mutated, reason, line in failures:
            with self.subTest(reason=reason):
                r = self.check(mutated)
                self.assertEqual((r.exit_code, r.reason, r.reply_line), (1, reason, line))
                self.assertFalse(r.to_public_dict()['table_verified'])
        swapped = CORRECT.replace('S2#3', 'S2#2').replace('S1#1->S2#2', 'S1#1->S2#3')
        self.assertEqual(self.check(swapped).reason, 'reply_unknown_reference')
        self.assertEqual(self.check(CORRECT.replace('42', '88')).brief_reference, 'S1#1->S2#2')
        self.assertIsNone(self.check(CORRECT.replace('S1#1', 'S5#9999')).brief_reference)

    def test_no_free_text_endorsement_and_no_raw_content_in_reports(self):
        secret = 'SENSITIVE_private_reason'
        for text in (secret + '\n' + CORRECT, CORRECT + secret, CORRECT + '\n' + secret + '\n'):
            r = self.check(text)
            self.assertEqual((r.exit_code, r.reason), (3, 'reply_unverified_text'))
            self.assertTrue(r.to_public_dict()['table_verified'])
            self.assertNotIn(secret, str(r.to_public_dict()) + repr(r))
        for text in ('', secret, CORRECT + CORRECT, CORRECT.replace('42', '０４２'),
                     CORRECT.replace('42', '042'), CORRECT.replace('->', '\u202e'),
                     CORRECT.replace('42', '42 | extra'), CORRECT.replace('S1#1', '[S1#1](file:local)'),
                     CORRECT.replace('TimeoutError', '<img src=x>'), CORRECT.replace('---', '--'),
                     CORRECT.replace('S2#3', 'S2#3 ' + secret)):
            r = self.check(text)
            self.assertEqual(r.exit_code, 3, text)
            self.assertFalse(r.to_public_dict()['table_verified'])
            self.assertNotIn(secret, str(r.to_public_dict()) + repr(r))
        r = self.check(CORRECT.replace('TimeoutError', secret))
        self.assertEqual(r.exit_code, 1)
        self.assertNotIn(secret, str(r.to_public_dict()) + repr(r))

    def test_reports_locate_the_disagreement_without_disclosing_values(self):
        for edit, column_names in (
            (CORRECT, ()),
            (CORRECT.replace('504', '511'), ('HTTP',)),
            (CORRECT.replace('42', '94720'), ('Line',)),
            (CORRECT.replace('TimeoutError', 'OtherPrivateEvent'), ('Event',)),
            (CORRECT.replace('TimeoutError', 'OtherPrivateEvent').replace('42', '94720'), ('Event', 'Line')),
            (CORRECT.replace('42 | 1', '42 | 123'), ('Requests',)),
            (CORRECT.replace('S2#1', 'S2#2'), ('Evidence',)),
            (CORRECT.replace('S2#1', 'S2#12345'), ('Evidence',)),
            (CORRECT.replace('S2#1', 'no_position'), ('Evidence',)),
            (CORRECT.replace('42', 'not_a_number'), ('Line',)),
            (HEADER + FIRST, ()),
            (CORRECT + 'private_notes', ()),
            (CORRECT + FIRST, ('Event', 'Line')),
        ):
            with self.subTest(expected=column_names):
                r = self.check(edit)
                report = r.to_public_dict()
                self.assertEqual(tuple(report.get('reply_columns', ())), column_names)
                for label in column_names:
                    self.assertIn(label, report['next_step'])
                for private in ('OtherPrivateEvent', '94720', 'S2#12345', 'TimeoutError', 'no_position', 'private_notes'):
                    self.assertNotIn(private, str(report) + repr(r))
                if column_names:
                    self.assertIsNotNone(report['reply_line'])
                    self.assertNotEqual(report['exit_code'], 0)

    def test_module_errors_pinpoint_the_right_column(self):
        trace = ('Traceback (most recent call last):\n  File "/home/private.py", line 7, in go\n'
                 "ModuleNotFoundError: No module named 'modtest'\n")
        sources = _originals(trace, kind=InputKind.PYTHON_TRACEBACK)
        query = LocalDiagnosticQuery(QueryKind.MISSING_MODULE, allowed_modules=frozenset({'modtest'}))
        body = prepare_brief(sources, query, ask_table=True).payload_bytes
        header = '| Module | Occurrences | Evidence |\n| --- | --- | --- |\n'
        for row, label in (('modtest | 2 | S1#3', 'Occurrences'), ('modtest | 1 | S1#8', 'Evidence'),
                           ('unverifiedname | 1 | S1#3', 'Module'), ('modtest | 1 | S1#3, S1#3', 'Evidence')):
            with self.subTest(label=label):
                result = check_reply(sources, body, (header + '| ' + row + ' |').encode(), query, ask_table=True)
                report = result.to_public_dict()
                self.assertEqual((result.exit_code, report.get('reply_columns')), (1, [label]))
                self.assertIn(label, report['next_step'])
                self.assertNotIn('modtest', str(report))
                self.assertNotIn('unverifiedname', str(report))

    def test_terminal_guidance_and_english_reports(self):
        class Console(StringIO):
            def isatty(self):
                return True

        def run(lang, codec, data):
            class Output(Console):
                encoding = codec
            out = Output() if codec else StringIO()
            with redirect_stdout(out):
                self.assertEqual(main(['audit', '--brief', '--demo', '--lang', lang, '--ask-table',
                                       '--candidate', str(data), '--reply', str(reply)]), 1)
            return out.getvalue(), json.loads(out.getvalue())

        with tempfile.TemporaryDirectory() as tmp:
            data = Path(tmp) / 'sample.md'
            reply = Path(tmp) / 'reply.md'
            reply.write_bytes(DEMO.replace('42', '88').encode())
            for lang in ('zh', 'en'):
                with redirect_stdout(StringIO()):
                    self.assertEqual(main(['brief', '--demo', '--lang', lang, '--ask-table', '--out', str(data)]), 0)
                interactive, report = run(lang, 'utf-8', data)
                self.assertIn('Line', report['next_step'])
                self.assertEqual(report['next_step'].isascii(), lang == 'en')
                self.assertEqual(interactive.isascii(), lang == 'en')
                for encoding in ('ascii', None):
                    raw, parsed = run(lang, encoding, data)
                    self.assertTrue(raw.isascii())
                    self.assertEqual(parsed, report)
                data.write_bytes(data.read_bytes().replace(b'42', b'88'))
                _, blocked = run(lang, 'utf-8', data)
                self.assertEqual(blocked['reason'], 'brief_not_verified')
                self.assertNotIn('reply_columns', blocked)
                self.assertEqual(blocked['next_step'].isascii(), lang == 'en')
                self.assertNotIn('TimeoutError', str(blocked))
                with redirect_stdout(StringIO()) as out:
                    self.assertEqual(main(['audit', '--brief', '--demo', '--lang', lang, '--ask-table',
                                           '--candidate', str(data)]), 1)
                heading = json.loads(out.getvalue())['next_step']
                self.assertEqual(heading.isascii(), lang == 'en')
                data.unlink()

    def test_input_limits(self):
        for data in (b'\xff', b'\0', b'\n'*513, b'\r', b'a'*(MAX_REPLY_BYTES+1), bytearray(CORRECT.encode())):
            self.assertEqual(self.check(data).exit_code, 2)
        self.assertEqual(self.check(CORRECT.replace('42', '9'*5000)).exit_code, 3)
        self.assertEqual(self.check(CORRECT.replace('S2#3', 'S2#3,' * 101)).reason, 'reply_limit')

    def test_python_import_occurrences_are_not_package_guesses(self):
        trace = ('Traceback (most recent call last):\n'
                 '  File "/home/person/worker.py", line 19, in main\n'
                 '    import requests\n'
                 "ModuleNotFoundError: No module named 'requests'\n")
        sources = _originals(trace, trace, kind=InputKind.PYTHON_TRACEBACK)
        query = LocalDiagnosticQuery(QueryKind.MISSING_MODULE, allowed_modules=frozenset({'requests'}))
        good = '| Module | Occurrences | Evidence |\n| --- | --- | --- |\n| requests | 2 | S2#4, S1#4 |\n'
        for lang in ('zh', 'en'):
            handoff = prepare_brief(sources, query, lang=lang, ask_table=True).payload_bytes
            for text, code in ((good, 0), (good.replace('requests', 'other'), 1),
                               (good.replace(' 2 ', ' 1 '), 1), (good.replace('S2#4', 'S1#4'), 1),
                               (good + 'pip install requests', 3), (CORRECT, 3)):
                r = check_reply(sources, handoff, text.encode(), query, lang=lang, ask_table=True)
                self.assertEqual(r.exit_code, code, r)

    def test_cli_and_incompatible_options(self):
        def invoke(*args):
            out, err = StringIO(), StringIO()
            with redirect_stdout(out), redirect_stderr(err):
                rc = main(args)
            self.assertNotIn('SENSITIVE', out.getvalue() + err.getvalue())
            return rc, json.loads(out.getvalue() or err.getvalue())

        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / 'SENSITIVE.md'
            reply = Path(tmp) / 'reply.md'
            self.assertEqual(invoke('brief', '--demo', '--ask-table', '--out', str(path))[0], 0)
            args = ['audit', '--brief', '--demo', '--ask-table', '--candidate', str(path)]
            self.assertEqual(invoke(*args)[0], 0)
            for text, code in ((DEMO, 0), (DEMO.replace('42', '88'), 1), (DEMO + 'SENSITIVE', 3)):
                reply.write_bytes(text.encode())
                rc, report = invoke(*args, '--reply', str(reply))
                self.assertEqual(rc, code, report)
                self.assertTrue(report['synthetic_demo'])
                self.assertEqual(report['format'], 'traceveil-reply-report-v1')
                self.assertEqual(reply.read_bytes(), text.encode())
            self.assertEqual(invoke(*args, '--reply', str(reply), '--reply', str(reply))[0], 2)
            self.assertEqual(invoke('audit', '--brief', '--demo', '--candidate', '-', '--reply', '-')[0], 2)
            self.assertEqual(invoke('audit', '--brief', '--source', '-', '--candidate', 'a', '--reply', '-')[0], 2)
            for flag in (['--reply', 'x'], ['--ask-table']):
                self.assertEqual(invoke('audit', '--source', 'a', '--candidate', 'b', *flag)[0], 2)
