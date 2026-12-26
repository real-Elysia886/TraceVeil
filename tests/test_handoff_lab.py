"""A lab export contains only fixed examples, supported verdicts and checked totals."""

from contextlib import redirect_stdout
from copy import deepcopy
from io import StringIO
import json
from pathlib import Path
import re
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from tools import handoff_lab as lab
from traceveil.v2.brief import audit_brief
from traceveil.v2.case504_query import load_case504
from traceveil.v2.contracts import InputKind, LocalDiagnosticQuery, QueryKind
from traceveil.v2.diagnosis import demo_diagnosis, replay
from traceveil.v2.ingest import paste_input, read_sources


class HandoffLabTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.page = lab.build_page().decode('utf-8')
        cls.model = json.loads(re.search(r'^const model = (.*);$', cls.page, re.MULTILINE)[1])
        cls.report = json.loads(lab.REPORT.read_text(encoding='utf-8'))

    def test_standalone_page_is_deterministic_and_blocks_remote_resources(self):
        self.assertEqual(self.page.encode(), lab.build_page())
        for tag in ('style', 'script'):
            blocks = re.findall(f'<{tag}>(.*?)</{tag}>', self.page, re.DOTALL)
            self.assertEqual(len(blocks), 1)
            self.assertIn(f"{tag}-src '{lab._digest(blocks[0])}'", self.page)
        self.assertIn("default-src 'none'", self.page)
        self.assertIn("connect-src 'none'", self.page)
        self.assertNotRegex(self.page, r'<(?:script|img|link|iframe)[^>]+(?:src|href)=|\.innerHTML|fetch\(')
        for text in ('r-17', 'r-28', 'SYN-REQ-', 'DEMO_ONLY_NOT_A_CREDENTIAL',
                     'demo_user', 'example.invalid', '__LAB_MODEL__'):
            self.assertNotIn(text, self.page)

    def test_all_choices_are_supported_by_the_fixed_cases(self):
        self.assertEqual(set(self.model['examples']), {'504', '200'})
        for code, example in self.model['examples'].items():
            correct, wrong = (1, 2) if code == '504' else (2, 1)
            self.assertEqual((example['gateway'], example['app']), (correct, correct))
            self.assertEqual({k: (v['matched'], v['code']) for k, v in example['modes'].items()}, {
                'swapped_app_alias': ([wrong], 1), 'uniform_mask': ([1, 2], 1),
                'per_file_alias': ([], 1), 'consistent_alias': ([correct], 0),
            })
            for mode, data in example['modes'].items():
                matched = [i for i, alias in enumerate(data['right'], 1)
                           if data['left'][correct-1] == alias]
                self.assertEqual(matched, data['matched'])
                if mode == 'swapped_app_alias':
                    self.assertTrue(replay(data['replay'].encode())['reproduced'])
                    self.assertEqual(data['replay'].encode(), demo_diagnosis(int(code)).replay_bytes)
                else:
                    self.assertIsNone(data['replay'])

    def test_original_and_edited_bytes_can_be_checked_outside_the_page(self):
        sources = read_sources([paste_input(''.join(json.dumps(row) + '\n' for row in group),
                                            declared_kind=InputKind.REQUEST_JSONL)
                                for group in load_case504()])
        for code, example in self.model['examples'].items():
            query = LocalDiagnosticQuery(QueryKind.HTTP_STATUS, status_filter=int(code))
            self.assertEqual(set(example['briefs']), {'zh', 'en'})
            for lang, pair in example['briefs'].items():
                self.assertEqual(len(pair), 2)
                for expected, result in enumerate(pair):
                    payload = result['text'].encode('utf-8')
                    self.assertEqual(len(payload), result['bytes'])
                    receipt = audit_brief(sources, payload, query, lang=lang)
                    self.assertEqual((receipt.exit_code, result['code']), (expected, expected))
                    self.assertEqual(receipt.to_public_dict()['reason_codes'], [result['reason']])

    def test_benchmark_evidence_checks_input_identity_counts_and_types(self):
        self.assertEqual(self.model['evidence']['summary'], self.report['summary'])
        self.assertEqual(len(self.model['evidence']['trials']), 8)
        for case in ('wrong input', 'stale', 'fake bool', 'partial', 'extra method', 'different tool', 'rc'):
            report = deepcopy(self.report)
            row = report['cases'][0]
            if case == 'wrong input':
                row['input_sha256'] = 'x'
            elif case == 'stale':
                report['summary']['brief']['exact'] += 1
            elif case == 'fake bool':
                row['results']['brief']['exact'] = 1
            elif case == 'partial':
                report['cases'].pop()
            elif case == 'extra method':
                row['results']['<script>'] = {}
            elif case == 'different tool':
                report['logveil']['matched_source_revision'] = 'invalid'
            else:
                row['results']['disclose']['audit_exits']['valid'] = False
            with self.subTest(case=case), self.assertRaises(ValueError):
                lab._benchmark(report)

    def test_ignore_unrelated_text_and_do_not_replace_existing_files(self):
        report = deepcopy(self.report)
        report['comment'] = 'SHOULD_NOT_APPEAR'
        report['cases'][0]['results']['brief']['extra'] = 'SHOULD_NOT_APPEAR'
        self.assertNotIn('SHOULD_NOT_APPEAR', str(lab._benchmark(report)))
        with TemporaryDirectory() as folder, redirect_stdout(StringIO()) as log:
            path = Path(folder) / 'walkthrough.html'
            self.assertEqual(lab.main(['--out', str(path)]), 0)
            self.assertEqual(path.read_bytes(), self.page.encode())
            path.write_bytes(b'keep')
            self.assertEqual(lab.main(['--out', str(path)]), 2)
            self.assertEqual(path.read_bytes(), b'keep')
            self.assertIn('output_exists', log.getvalue())
            self.assertNotIn(folder, log.getvalue())
            invalid = path.with_suffix('.txt')
            self.assertEqual(lab.main(['--out', str(invalid)]), 2)
            self.assertFalse(invalid.exists())

    def test_changed_core_verdict_prevents_build(self):
        with patch.object(lab, 'replay', return_value={'reproduced': False}):
            with self.assertRaisesRegex(ValueError, 'lab_evidence_mismatch'):
                lab.build_page()
