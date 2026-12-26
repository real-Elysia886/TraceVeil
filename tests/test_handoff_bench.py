"""Check the evaluator against hand-annotated truth, including a wrong equal-size join."""

import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from tools import handoff_bench as bench


class HandoffBenchTests(unittest.TestCase):
    def test_oracle_has_handwritten_answers_and_repeated_edges(self):
        self.assertEqual(
            [bench.sql_truth(case) for case in bench.cases()],
            [[(1, 1, 'TimeoutError', 42)], [(1, 2, 'TimeoutError', 42)],
             [(1, 3, 'TimeoutError', 42), (3, 1, 'ConnectionError', 71)],
             [(1, 1, 'TimeoutError', 42), (3, 1, 'TimeoutError', 42)],
             [(1, 1, 'TimeoutError', 42), (1, 3, 'ReadTimeout', 53), (2, 1, 'TimeoutError', 42),
              (2, 3, 'ReadTimeout', 53), (3, 2, 'ConnectionError', 71)],
             [(1, 2, 'TimeoutError', 42), (2, 1, 'TimeoutError', 42)],
             [(2, 3, 'RetryOK', 88)], [(16, 5, 'TimeoutError', 42)]],
        )

    def test_unconfigured_run_strong_baseline_and_control_denominators(self):
        with patch.object(bench, '_run_logveil', side_effect=AssertionError):
            report = bench.run()
        self.assertEqual(report['logveil']['status'], 'not_run')
        self.assertNotIn('logveil_default', report['summary'])
        self.assertNotIn('SYN-REQ-', json.dumps(report))
        for method in ('shared', 'brief', 'disclose'):
            row = report['summary'][method]
            self.assertEqual(row['exact_without_residual'], row['cases'])
            self.assertEqual(row['audit']['valid_pass'], row['cases'])
            self.assertEqual(row['audit']['false_accept'], 0)
            self.assertGreater(row['audit']['pair_total'], 0)
        self.assertEqual(report['summary']['per_file']['same_count_wrong_answer'], 4)
        self.assertEqual(report['summary']['brief']['audit']['detected'], 32)
        self.assertGreater(report['summary']['shared']['data_fields'], report['summary']['disclose']['data_fields'])
        self.assertTrue(bench.passed(report))
        report['summary']['brief']['audit']['detected'] -= 1
        self.assertFalse(bench.passed(report))

    def test_malformed_and_missing_are_outside_the_measured_denominator(self):
        case = bench.cases()[0]
        for value, expected in ((None, 'blocked'), (b'', 'unscorable'), (b'not json', 'unscorable')):
            result = bench.score(case, 'disclose', value, bench.sql_truth(case))
            self.assertEqual(result, {'status': expected})

    def test_change_to_vendor_sources_stops_before_execution(self):
        with TemporaryDirectory() as tmp, patch.object(bench.subprocess, 'run', side_effect=AssertionError):
            folder = Path(tmp) / 'logveil'
            folder.mkdir()
            for name in bench.FILES:
                (folder / name).write_bytes(b'changed')
            with self.assertRaisesRegex(ValueError, 'logveil_source_mismatch'):
                bench.run(Path(tmp))
