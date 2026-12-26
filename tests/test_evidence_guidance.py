"""Follow the same missing original through desktop, explain and reply, then repair it."""

from contextlib import redirect_stdout
from io import StringIO
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from traceveil.cli import main
from traceveil.v2.brief import prepare_brief
from traceveil.v2.contracts import InputKind, LocalDiagnosticQuery, QueryKind
from traceveil.v2.desktop_app import DesktopAppController
from traceveil.v2.diagnosis import diagnose
from traceveil.v2.ingest import paste_input, read_sources
from traceveil.v2.reply import check_reply
from traceveil.v2.service import audit_candidate


QUERY = LocalDiagnosticQuery(QueryKind.HTTP_STATUS, status_filter=504)
GATEWAY = '{"req":"private-alpha","status":504}\n{"req":"private-beta","status":504}\n'
FIRST = '{"req":"private-alpha","event":"TimeoutError","line":42}\n'
SECOND = '{"req":"private-beta","event":"ConnectionError","line":88}\n'
REPLY = (b'| HTTP | Event | Line | Requests | Evidence |\n| --- | --- | --- | --- | --- |\n'
         b'| 504 | TimeoutError | 42 | 1 | S1#1->S2#1 |\n'
         b'| 504 | ConnectionError | 88 | 1 | S1#2->S2#2 |\n')


def _sources(*texts, kind=InputKind.REQUEST_JSONL):
    return read_sources([paste_input(text, declared_kind=kind) for text in texts])


def _candidate(*texts):
    rows = []
    for source, text in enumerate(texts, 1):
        for record, line in enumerate(text.splitlines(), 1):
            row = json.loads(line)
            row['req'] = {'private-alpha': 'AliasA', 'private-beta': 'AliasB'}[row['req']]
            rows.append(json.dumps(dict(row, source=source, record=record)))
    return '\n'.join(rows).encode()


class EvidenceGuidanceTests(unittest.TestCase):
    def setUp(self):
        self.good = _sources(GATEWAY, FIRST + SECOND)
        self.brief = prepare_brief(self.good, QUERY, ask_table=True).payload_bytes
        self.assertTrue(self.brief)

    def test_gap_coordinate_and_recovery_across_interfaces(self):
        for last, reason, source, hint in (
            ('', 'unmatched_request', 1, '应用记录'),
            (SECOND.replace(',"line":88', ''), 'incomplete_event', 2, '代码行'),
            (SECOND.replace(',"event":"ConnectionError"', ''), 'incomplete_event', 2, '事件名'),
        ):
            with self.subTest(reason=reason, hint=hint):
                texts = (GATEWAY, FIRST + last)
                sources, candidate = _sources(*texts), _candidate(*texts)
                location = f'S{source}#2'
                diagnosis = diagnose(sources, candidate, 504)
                self.assertEqual((diagnosis.exit_code, diagnosis.reason), (3, 'query_' + reason))
                self.assertNotIn('未发现', diagnosis.describe())
                self.assertIsNone(diagnosis.replay_bytes)
                self.assertIsNone(diagnosis.delta)
                self.assertIsNone(diagnosis.expected_count)
                reply = check_reply(sources, self.brief, REPLY, QUERY, ask_table=True)
                self.assertEqual((reply.exit_code, reply.reason, reply.checked), (3, 'brief_not_verified', 0))
                self.assertEqual(reply.brief_issue, 'brief_' + reason)
                self.assertIsNone(reply.reply_line)
                self.assertIsNone(reply.brief_reference)
                for report in (diagnosis.to_public_dict(), reply.to_public_dict()):
                    issue = report['source_issue']
                    self.assertEqual((issue['source'], issue['record']), (source, 2))
                    self.assertIn(hint, report['next_step'])
                    self.assertNotIn('private-', str(report))
                controller = DesktopAppController(None)
                for text in texts:
                    controller.add_pasted_source(text, declared_kind=InputKind.REQUEST_JSONL)
                controller.set_http_status(504)
                self.assertEqual(controller.run_prepare_sync().exit_code, 3)
                preparing = controller.state
                self.assertEqual(controller.audit_external_candidate(candidate).exit_code, 3)
                checking = controller.state
                for state in (preparing, checking):
                    self.assertFalse(state.can_copy or state.can_save or state.preview_text)
                    self.assertIn(hint, state.actionable_issues[0].guidance)
                for message in (diagnosis.describe(), reply.guidance, preparing.next_step_guidance,
                                checking.next_step_guidance, checking.first_difference):
                    self.assertIn(location, message)
                    self.assertIn(hint, message)
                    self.assertNotIn('private-', message)
                    self.assertNotIn('检查状态码', message)
                controller.edit_source(1, FIRST + SECOND)
                self.assertEqual(controller.run_prepare_sync().exit_code, 0)
                self.assertTrue(controller.state.can_save)
                self.assertFalse(controller.state.next_step_guidance)
        fixed = diagnose(self.good, _candidate(GATEWAY, FIRST + SECOND), 504)
        self.assertEqual((fixed.exit_code, fixed.delta.unchanged), (0, 2))
        self.assertEqual(check_reply(self.good, self.brief, REPLY, QUERY, ask_table=True).checked, 2)

    def test_external_edits_remain_failures_when_original_is_incomplete(self):
        sources = _sources(GATEWAY, FIRST)
        result = diagnose(sources, _candidate(GATEWAY, FIRST).replace(b'42', b'99'), 504)
        self.assertEqual((result.exit_code, result.reason), (1, 'diagnostic_changed'))
        self.assertIn('S1#2', result.describe())
        self.assertIn('改变', result.describe())
        self.assertIsNone(result.replay_bytes)

    def test_truncating_issue_details_cannot_hide_a_gap_or_enable_replay(self):
        # More than 100 unrelated coverage issues, or more than 100 alias errors.
        gateway = GATEWAY + '{"req":"private-other","status":504}\n'
        app = (FIRST + SECOND) * 55
        rows = _candidate(GATEWAY, app).splitlines()
        rows.insert(2, b'{"source":1,"record":3,"req":"AliasC","status":504}')
        swapped = [line.replace(b'AliasA', b'AliasB') if b'AliasA' in line
                   else line.replace(b'AliasB', b'AliasA') for line in rows[3:]]
        for original, candidate_rows, code, reason in (
            (app.replace('"event":', '"note":"local","event":'), rows, 3, 'query_unmatched_request'),
            (app, rows[:3] + swapped, 1, 'wrong_pair'),
        ):
            with self.subTest(reason=reason):
                sources = _sources(gateway, original)
                candidate = b'\n'.join(candidate_rows)
                audit = audit_candidate(sources, candidate, query=QUERY)
                self.assertTrue(audit.report.limited)
                self.assertLessEqual(len(audit.report.issues), 100)
                self.assertIn(audit.source_gap, audit.report.issues)
                hidden = audit_candidate(sources, candidate, query=QUERY, max_issues=0)
                self.assertEqual(hidden.report.issues, ())
                self.assertEqual(hidden.source_gap, audit.source_gap)
                self.assertEqual(hidden.source_gap.code, 'query_unmatched_request')
                self.assertEqual(hidden.source_gap.line, 3)
                result = diagnose(sources, candidate, 504)
                self.assertEqual((result.exit_code, result.reason), (code, reason))
                self.assertIn('S1#3', result.describe())
                self.assertIsNone(result.replay_bytes)

    def test_cli_does_not_write_replay_or_claim_reply_checked(self):
        with TemporaryDirectory() as folder:
            gateway, app, alias, brief, reply, packet = (Path(folder) / f for f in
                                                       ('g.jsonl', 'a.jsonl', 'c.jsonl', 'b.md', 'r.md', 'p.json'))
            for path, data in ((gateway, GATEWAY.encode()), (app, FIRST.encode()), (brief, self.brief),
                               (alias, _candidate(GATEWAY, FIRST)), (reply, REPLY)):
                path.write_bytes(data)
            inputs = ['--status', '504', '--source', str(gateway), '--source', str(app)]
            for args in (['explain', '--candidate', str(alias), '--replay-out', str(packet), '--json'],
                         ['audit', '--brief', '--ask-table', '--candidate', str(brief), '--reply', str(reply)]):
                with redirect_stdout(StringIO()) as out:
                    self.assertEqual(main(args + inputs), 3)
                report = json.loads(out.getvalue())
                self.assertEqual(report['source_issue']['record'], 2)
                self.assertNotIn('private-', out.getvalue())
                self.assertFalse(report.get('table_verified') or report.get('replay_written') or packet.exists())

    def test_chain_issue_uses_physical_source_line_not_reply_row(self):
        trace = ('Traceback (most recent call last):\n  File "/private/code.py", line 12, in run\n'
                 "    import requests\nModuleNotFoundError: No module named 'requests'\n")
        sources = _sources(trace + 'During handling of the above exception, another exception occurred:\n'
                           + trace.replace('requests', 'private_hidden'), kind=InputKind.PYTHON_TRACEBACK)
        both = LocalDiagnosticQuery(QueryKind.MISSING_MODULE, allowed_modules=frozenset({'requests', 'private_hidden'}))
        first = LocalDiagnosticQuery(QueryKind.MISSING_MODULE, allowed_modules=frozenset({'requests'}))
        brief = prepare_brief(sources, both).payload_bytes
        result = check_reply(sources, brief, b'private-reply', first)
        self.assertEqual((result.exit_code, result.brief_issue), (3, 'brief_module_not_approved'))
        self.assertEqual(result.to_public_dict()['source_issue']['record'], 9)
        self.assertIn('S1#9', result.guidance)
        self.assertIn('授权', result.guidance)
        self.assertNotIn('private', str(result.to_public_dict()) + repr(result))
        self.assertIsNone(result.reply_line)
        controller = DesktopAppController(None)
        controller.add_pasted_source(sources[0].raw_text, declared_kind=InputKind.PYTHON_TRACEBACK)
        controller.set_local_query(first)
        self.assertEqual(controller.run_prepare_sync().exit_code, 3)
        for message in (controller.state.next_step_guidance, controller.state.actionable_issues[0].guidance):
            self.assertIn('S1#9', message)
            self.assertIn('授权', message)
            self.assertNotIn('private', message)
        self.assertFalse(controller.state.can_save or controller.state.can_copy)
        controller.edit_source(0, trace)
        self.assertEqual(controller.run_prepare_sync().exit_code, 0)
        self.assertTrue(controller.state.can_save)
        self.assertFalse(controller.state.next_step_guidance)
