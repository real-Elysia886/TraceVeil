"""Previously verified artifacts, independent field conflicts and import-token privacy."""
from contextlib import redirect_stderr, redirect_stdout
from io import StringIO
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from tools import recheck_bench
from tools.recheck_cases import rechecks
from traceveil.cli import main
from traceveil.v2.brief import audit_brief, prepare_brief
from traceveil.v2.contracts import InputKind, LocalDiagnosticQuery, QueryKind
from traceveil.v2.desktop_app import DesktopAppController
from traceveil.v2.diagnosis import diagnose
from traceveil.v2.disclosure import audit_request_disclosure, plan_request_disclosure, render_request_disclosure
from traceveil.v2.ingest import paste_input, read_sources
from traceveil.v2.project import project_sources
from traceveil.v2.reply import check_reply
from traceveil.v2.service import audit_candidate, prepare_candidate


DATA = Path(__file__).resolve().parents[1] / 'docs/v2'
HTTP = LocalDiagnosticQuery(QueryKind.HTTP_STATUS, status_filter=429)
MOD = LocalDiagnosticQuery(QueryKind.MISSING_MODULE, allowed_modules=frozenset({'toolshed.sub'}))
BASE = next(rechecks()).original


def _sources(logs, kind=InputKind.REQUEST_JSONL):
    return read_sources(paste_input(log, declared_kind=kind) for log in logs)


def _trace(snippet, *, newline='\n'):
    text = ('Traceback (most recent call last):\n  File "/private/任务.py", line 47, in make\n'
            f'    {snippet}\nModuleNotFoundError: No module named \'toolshed.sub\'\n')
    return _sources([text.replace('\n', newline)], InputKind.PYTHON_TRACEBACK)


class RecheckTests(unittest.TestCase):
    def test_frozen_cli_decisions_and_secondary_checks(self):
        before = json.loads((DATA / 'recheck-bench-before.json').read_bytes())
        saved = json.loads((DATA / 'recheck-bench.json').read_bytes())
        self.assertEqual(before['cases_sha256'], '5c7aa2cc35e025fb32b6af27f4fff94627ff40183baf924e574b50d5fbc890af')
        self.assertEqual(saved['cases_sha256'], before['cases_sha256'])
        self.assertEqual(before['summary']['not_reached'], 7)
        self.assertEqual(before['summary']['wrong_decisions'], 28)
        self.assertEqual(len({t['case'] for t in saved['trials']}), 92)
        self.assertEqual(saved['summary']['mismatches'], 0)
        with patch('socket.socket', side_effect=AssertionError):
            result = recheck_bench.run()
        for trial in result['trials']:
            self.assertEqual(trial['expected'], trial['actual'], trial)
            self.assertFalse(trial['unmet'], trial)
        self.assertEqual(saved, result)

    def test_only_import_syntax_is_exempt_and_only_for_the_named_module(self):
        for snippet in ('import toolshed.sub', 'import toolshed.sub as lib', 'from toolshed.sub import run',
                        'from toolshed.sub import run as f  # local'):
            for newline in ('\n', '\r\n', '\r'):
                with self.subTest(snippet=snippet, newline=newline):
                    src = _trace(snippet, newline=newline)
                    shared = prepare_candidate(src, query=MOD)
                    brief = prepare_brief(src, MOD)
                    self.assertEqual((shared.exit_code, brief.exit_code), (0, 0))
                    self.assertNotIn(b'import toolshed', brief.payload_bytes)
                    self.assertNotIn(b'import toolshed', shared.snapshot.payload_bytes)
                    self.assertEqual(audit_brief(src, brief.payload_bytes, MOD).exit_code, 0)
                    self.assertEqual(audit_candidate(src, shared.snapshot.payload_bytes, query=MOD).exit_code, 0)
                    parent = LocalDiagnosticQuery(QueryKind.MISSING_MODULE, allowed_modules=frozenset({'toolshed'}))
                    self.assertEqual(prepare_brief(src, parent).exit_code, 3)
        for snippet in ('import toolshed.sub # see https://toolshed.sub', 'import TOOLSHED.SUB',
                        'import toolshed.sub # password=toolshed.sub', 'print("toolshed.sub")',
                        'host = "https://TOOLShed.SUB/"', 'from toolshed.sub import f # see toolshed.sub'):
            with self.subTest(snippet=snippet):
                src = _trace(snippet)
                for result in (prepare_candidate(src, query=MOD), prepare_brief(src, MOD),
                               audit_brief(src, brief.payload_bytes, MOD),
                               audit_candidate(src, shared.snapshot.payload_bytes, query=MOD)):
                    self.assertEqual(result.exit_code, 1)
                    self.assertNotIn('toolshed.sub', str(getattr(result, 'report', result).to_public_dict()))

    def test_id_holes_do_not_hide_an_independent_discrepancy(self):
        inputs = _sources(BASE)
        brief = prepare_brief(inputs, HTTP).payload_bytes
        full = prepare_candidate(inputs, query=HTTP).snapshot.payload_bytes
        witness = render_request_disclosure(project_sources(inputs, profile='request'),
                                            plan_request_disclosure(inputs, target_status=429)).payload_bytes
        for item in rechecks():
            if item.op != 'full' or item.edit or not item.gap:
                continue
            with self.subTest(name=item.name):
                broken = _sources(item.reloaded)
                expected = 'S%d#%d' % item.gap
                audit = audit_candidate(broken, full, query=HTTP, max_issues=0)
                self.assertEqual(audit.exit_code, 3)
                self.assertEqual(audit.report.query_summary['extra_match_count'], 0)
                self.assertEqual(audit.report.query_summary['missing_match_count'], 0)
                self.assertEqual((audit.source_gap.source, audit.source_gap.record), item.gap)
                controller = DesktopAppController(None)
                for text in item.reloaded:
                    controller.add_pasted_source(text, declared_kind=InputKind.REQUEST_JSONL)
                controller.set_http_status(429)
                for action in (controller.run_prepare_sync, lambda: controller.audit_external_candidate(full)):
                    self.assertEqual(action().exit_code, 3)
                    self.assertIn(expected, controller.state.next_step_guidance)
                    self.assertFalse(controller.state.can_save or controller.state.can_copy)
                for old, new in ((b'TimeoutError', b'RetryOK'), (b'128', b'121')):
                    result = audit_brief(broken, brief.replace(old, new), HTTP)
                    self.assertEqual((result.exit_code, result.issue.source, result.issue.record), (1, 2, 1))
                    self.assertIsNone(result.payload_bytes)
                    blocked = check_reply(broken, brief.replace(old, new), b'bad table', HTTP)
                    self.assertEqual((blocked.exit_code, blocked.checked, blocked.reply_line), (1, 0, None))
                    for msg in (blocked.guidance, result.guidance, diagnose(broken, full.replace(old, new), 429).describe()):
                        self.assertIn('S2#1', msg)
                        self.assertIn(expected, msg)
                        self.assertNotIn('west-opaque', msg)
                    report = audit_request_disclosure(broken, witness.replace(old, new), target_status=429)
                    self.assertEqual(report.exit_code, 1)
                    self.assertEqual(report.expected_answer_count, 0)
                    self.assertEqual(report.issues[0].code, 'diagnostic_field_mismatch')

    def test_missing_diagnostic_field_is_unknown_not_a_changed_value(self):
        clean = _sources(BASE)
        full = prepare_candidate(clean, query=HTTP).snapshot.payload_bytes
        brief = prepare_brief(clean, HTTP).payload_bytes
        for field in ('line', 'event'):
            rows = [json.loads(raw) for raw in BASE[1].splitlines()]
            for missing in ('absent', None, False, ''):
                changed = dict(rows[1])
                if missing == 'absent':
                    del changed[field]
                else:
                    changed[field] = missing
                broken = _sources((BASE[0], json.dumps(rows[0]) + '\n' + json.dumps(changed)))
                with self.subTest(field=field, missing=missing):
                    self.assertEqual(audit_brief(broken, brief, HTTP).exit_code, 3)
                    check = audit_candidate(broken, full, query=HTTP)
                    self.assertEqual(check.exit_code, 3)
                    self.assertEqual(check.report.query_summary['extra_match_count'], 0)
                    self.assertIn('S2#2', diagnose(broken, full, 429).describe())
                    self.assertEqual(audit_candidate(broken, full.replace(b'128', b'127'), query=HTTP).exit_code, 1)
                    old, new = (b'317', b'310') if field == 'event' else (b'ReadTimeout', b'RetryOK')
                    self.assertEqual(audit_candidate(broken, full.replace(old, new), query=HTTP).exit_code, 1)
                    self.assertEqual(audit_brief(broken, brief.replace(old, new), HTTP).exit_code, 1)

    def test_cli_waits_to_open_reply_until_brief_has_passed(self):
        with tempfile.TemporaryDirectory() as folder:
            target = Path(folder) / 'brief.md'
            args = ['audit', '--brief', '--demo', '--candidate', str(target), '--reply', str(target.with_suffix('.gone'))]
            with redirect_stdout(StringIO()):
                self.assertEqual(main(['brief', '--demo', '--out', str(target)]), 0)
            with redirect_stderr(StringIO()):
                self.assertEqual(main(args), 2)
            target.write_bytes(target.read_bytes().replace(b'42', b'88'))
            with redirect_stdout(StringIO()) as output, redirect_stderr(StringIO()):
                self.assertEqual(main(args), 1)
            report = json.loads(output.getvalue())
            self.assertEqual(report['reason'], 'brief_not_verified')
            self.assertEqual(report['checked_references'], 0)
