"""Verify public replayable controls, generated reports and offline downloads."""

from collections import Counter
from contextlib import redirect_stdout
from io import StringIO
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from tools import handoff_lab, reply_bench
from traceveil.cli import main
from traceveil.v2.case504_query import load_case504
from traceveil.v2.contracts import InputKind, LocalDiagnosticQuery, QueryKind
from traceveil.v2.ingest import paste_input, read_sources
from traceveil.v2.reply import check_reply


ROOT = Path(__file__).resolve().parents[1]


class ReplyBenchTests(unittest.TestCase):
    def test_published_results_are_reproducible_and_include_nonpasses(self):
        with patch('socket.socket', side_effect=AssertionError):
            current = reply_bench.run()
        saved = json.loads((ROOT / 'docs/v2/reply-bench.json').read_bytes())
        self.assertEqual(current, saved)
        self.assertEqual(current['model_calls'], 0)
        self.assertEqual(len(current['cases']), 8)
        counts = Counter()
        for case in current['cases']:
            for t in case['trials']:
                self.assertEqual(t['expected'], t['actual'])
                counts[t['expected']] += 1
                if t['pairs_match']:
                    self.assertTrue(t['count_matches'])
                if t['variant'] == 'rebind_facts':
                    self.assertTrue(t['pairs_match'])
                    self.assertEqual(t['reason'], 'reply_fact_mismatch')
        self.assertEqual(dict(counts), {0: 16, 1: 61, 3: 16})
        self.assertEqual(current['summary']['conflict'], {
            'n': 61, 'count_matches': 42, 'pairs_match': 34, 'pass': 0, 'fail': 61, 'review': 0, 'error': 0})

    def test_correct_controls_are_built_without_the_brief(self):
        with patch('tools.reply_bench.prepare_brief', side_effect=AssertionError):
            case = next(case for case in reply_bench.cases() if case.name == 'many-to-many')
            claims = reply_bench.controls(case)
            self.assertEqual([claim.count for claim in claims], [2, 2, 1])
            self.assertEqual(claims[0].pairs, ((1, 1), (2, 1)))
        with TemporaryDirectory() as temp, redirect_stdout(StringIO()):
            report = Path(temp) / 'local.json'
            self.assertEqual(reply_bench.main(['--out', str(report)]), 0)
            before = report.read_bytes()
            self.assertEqual(reply_bench.main(['--out', str(report)]), 2)
            self.assertEqual(before, report.read_bytes())

    def test_labs_downloaded_answer_choices_match_both_languages(self):
        data = read_sources([paste_input(''.join(json.dumps(row) + '\n' for row in group),
                                         declared_kind=InputKind.REQUEST_JSONL) for group in load_case504()])
        for status in (504, 200):
            sample = handoff_lab._examples(status)
            query = LocalDiagnosticQuery(QueryKind.HTTP_STATUS, status_filter=status)
            for lang in ('zh', 'en'):
                brief = sample['briefs'][lang][0]['text'].encode()
                for key, code in (('wrong', 1), ('pair', 1), ('prose', 3), ('valid', 0)):
                    row = sample['replies'][key]
                    result = check_reply(data, brief, row['text'].encode(), query, lang=lang)
                    self.assertEqual((row['code'], result.exit_code), (code, code))
                    self.assertEqual((row['line'], row['reason']), (result.reply_line, result.reason))

    def test_documented_sample_files(self):
        with TemporaryDirectory() as temp, redirect_stdout(StringIO()):
            path = str(Path(temp) / 'brief.md')
            self.assertEqual(main(['brief', '--demo', '--ask-table', '--out', path]), 0)
            for name, code in (('verified', 0), ('wrong-line', 1), ('extra-text', 3)):
                reply = str(ROOT / 'examples/replies' / (name + '.md'))
                args = ['audit', '--brief', '--demo', '--ask-table', '--candidate', path, '--reply', reply]
                self.assertEqual(main(args), code)
