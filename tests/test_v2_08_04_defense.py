"""Tests for V2-08-04: 3-minute offline defense rehearsal and honest unverified bounds."""

from __future__ import annotations

import json
from pathlib import Path
import subprocess
import unittest
from unittest.mock import patch

from tools.defense_rehearsal import run_offline_defense_rehearsal

PROJECT = Path(__file__).resolve().parents[1]


class V20804DefenseRehearsalTests(unittest.TestCase):
    def test_v2_08_04_offline_rehearsal_passes_within_3min_without_external_cases(self):
        script_doc = (PROJECT / "docs/v2/defense-3min-script.zh-CN.md").read_text(encoding="utf-8")
        self.assertIn("0.1.0", script_doc)
        self.assertIn("暂未核验项", script_doc)
        self.assertIn("失败恢复", script_doc)

        res = run_offline_defense_rehearsal(PROJECT, external_cases=())
        self.assertTrue(res["offline_verified"])
        self.assertTrue(res["passed"], res)
        self.assertTrue(res["within_budget"])
        self.assertLess(res["total_elapsed_seconds"], 180.0)
        self.assertEqual(res["external_adoption_status"], "unverified")
        self.assertEqual(res["external_case_count"], 0)
        exits = [s["actual_exit"] for s in res["steps"]]
        self.assertEqual(exits, [0, 0, 0, 1, 1, 3])
        self.assertTrue(all(s['monitor_verified'] and s['report_verified'] for s in res['steps']))
        self.assertEqual([s['actual_exit'] for s in res['handoff_steps']], [0, 1, 0, 3, 3])
        self.assertTrue(all(s['passed'] and s['monitor_verified'] and s['report_verified']
                            for s in res['handoff_steps']))
        self.assertEqual(res['handoff_steps'][1]['expected_reason'], 'reply_fact_mismatch')
        self.assertNotIn('demo_user', repr(res))
        self.assertNotIn(str(PROJECT), repr(res))

    def test_without_monitor_does_not_claim_offline(self):
        with patch('tools.offline_audit._HARNESS_GUARD_CODE', ''):
            result = run_offline_defense_rehearsal(PROJECT)
        self.assertFalse(result['passed'])
        self.assertFalse(result['offline_verified'])
        for step in result['steps'] + result['handoff_steps']:
            self.assertFalse(step['monitor_verified'])
            failure = 'prerequisite_failed' if step['actual_exit'] is None else 'monitor_unverified'
            self.assertIn(failure, step['failure_reasons'])

    def test_expected_exit_with_wrong_facts_or_missing_file_cannot_pass(self):
        real_run = subprocess.run

        def mismatch(cmd, **kwargs):
            result = real_run(cmd, **kwargs)
            if 'demo' in cmd:
                result.stdout = result.stdout.replace(b'TimeoutError', b'SomeOtherErr')
            if any('share_line88.md' in token for token in cmd):
                result.stdout = result.stdout.replace(b'diagnostic_field_mismatch', b'not_the_expected_reason')
            if '--reply' in cmd and result.returncode == 1:
                doc = json.loads(result.stdout)
                doc['reply_columns'] = ['Event']
                result.stdout = json.dumps(doc).encode()
            return result

        with patch('tools.offline_audit.subprocess.run', mismatch):
            report = run_offline_defense_rehearsal(PROJECT)
        self.assertFalse(report['passed'])
        self.assertTrue(report['offline_verified'])
        for step in (report['steps'][0], report['steps'][3], report['handoff_steps'][1]):
            self.assertEqual(step['actual_exit'], step['expected_exit'])
            self.assertFalse(step['report_verified'])
            self.assertIn('report_mismatch', step['failure_reasons'])
        self.assertNotIn('SomeOtherErr', repr(report))

        def no_output(cmd, **kwargs):
            result = real_run(cmd, **kwargs)
            if 'prepare' in cmd:
                target = Path(kwargs['cwd']) / cmd[cmd.index('--out') + 1]
                self.assertEqual(target.parent, Path(kwargs['cwd']))
                self.assertEqual(target.name, 'share.md')
                target.unlink()
            return result

        with patch('tools.offline_audit.subprocess.run', no_output):
            report = run_offline_defense_rehearsal(PROJECT)
        self.assertFalse(report['passed'])
        self.assertIn('artifact_mismatch', report['steps'][1]['failure_reasons'])
        self.assertNotIn('Traceback', repr(report))
        self.assertTrue(all(s['passed'] for s in report['handoff_steps']))


if __name__ == "__main__":
    unittest.main()
