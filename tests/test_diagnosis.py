"""An explanation must never change the full verdict or export private rows."""

from contextlib import redirect_stderr, redirect_stdout
from io import StringIO
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from tools.handoff_bench import baseline, cases
from traceveil.cli import main
from traceveil.v2.contracts import ContractError, InputKind
from traceveil.v2.diagnosis import diagnose, replay
from traceveil.v2.ingest import paste_input, read_sources


def _read(text: str):
    return read_sources([paste_input(text, declared_kind=InputKind.REQUEST_JSONL)])


class DiagnosisTests(unittest.TestCase):
    def setUp(self):
        self.case = cases()[1]
        self.source = _read(self.case.input_bytes.decode())
        self.bad = baseline(self.case, 'per_file')
        self.good = baseline(self.case, 'shared')

    def test_real_pairs_and_identical_diagnostic_values(self):
        expected = {'reordered', 'two-targets', 'same-diagnostic', 'other-status'}
        for case in cases():
            sources = _read(case.input_bytes.decode())
            diag = diagnose(sources, baseline(case, 'per_file'), case.status)
            if case.name not in expected:
                self.assertEqual(diag.exit_code, 0)
                self.assertIsNone(diag.replay_bytes)
                continue
            self.assertEqual(diag.reason, 'wrong_pair')
            self.assertEqual(diag.exit_code, 1)
            self.assertEqual(diag.expected_count, diag.actual_count)
            self.assertNotEqual(diag.missing[1], diag.extra[1])
            self.assertEqual(diag.missing[0], diag.extra[0])
            self.assertTrue(replay(diag.replay_bytes)['reproduced'])
            if case.name == 'same-diagnostic':
                self.assertFalse(diag.line_changed)
                self.assertFalse(diag.event_changed)
            if case.name == 'reordered':
                self.assertEqual(diag.missing, ((1, 1), (1, 4)))
                self.assertEqual(diag.extra, ((1, 1), (1, 3)))
                self.assertIn('S1#4', diag.describe())

    def test_reduction_has_no_original_ids_names_lines_or_local_status(self):
        raw = self.case.input_bytes.decode().replace('504', '507').replace('TimeoutError', 'PartnerIssue').replace('42', '914')
        bad = self.bad.replace(b'504', b'507').replace(b'TimeoutError', b'PartnerIssue').replace(b'42', b'914')
        diag = diagnose(_read(raw), bad, 507)
        self.assertEqual(diag.exit_code, 1)
        for value in (*self.case.private, '507', 'PartnerIssue', '914'):
            self.assertNotIn(value, diag.replay_bytes.decode())
            self.assertNotIn(value, repr(diag) + diag.describe() + str(diag.to_public_dict()))
        packet = json.loads(diag.replay_bytes)
        self.assertTrue(packet['synthetic'])
        self.assertEqual(len(packet['original']), 3)
        self.assertEqual(replay(diag.replay_bytes)['corrected']['exit_code'], 0)

    def test_never_conflate_privacy_diagnostic_and_alias_failures(self):
        self.assertEqual(diagnose(self.source, self.good, 504).exit_code, 0)
        privacy = diagnose(self.source, self.case.input_bytes, 504)
        self.assertEqual(privacy.exit_code, 1)
        self.assertEqual(privacy.reason, 'no_pair_difference')
        changed = diagnose(self.source, self.good.replace(b'42', b'943'), 504)
        self.assertEqual(changed.reason, 'diagnostic_changed')
        self.assertFalse(changed.event_changed)
        self.assertTrue(changed.line_changed)
        self.assertEqual(changed.delta.first_modified, ((1, 1), (1, 4)))
        self.assertIsNone(changed.missing)
        self.assertIsNone(changed.extra)
        for item in (privacy, changed, diagnose(self.source, b'{', 504),
                     diagnose(self.source, self.good.splitlines()[0], 504),
                     diagnose(self.source, baseline(self.case, 'blanket'), 504)):
            self.assertIsNone(item.replay_bytes)
            self.assertNotEqual(item.exit_code, 0)

    def test_line_change_on_retained_endpoint_is_not_a_lost_link(self):
        original = [{'req': 'original-a', 'status': 504},
                    {'req': 'original-b', 'event': 'OSError', 'line': 55},
                    {'req': 'original-a', 'event': 'RetryOK', 'line': 43},
                    {'req': 'original-a', 'event': 'TimeoutError', 'line': 42}]
        edited = [dict(r, req=k) for r, k in zip(original, 'XXXY', strict=True)]
        edited[2]['line'] = 90
        sources = _read('\n'.join(map(json.dumps, original)))
        diag = diagnose(sources, '\n'.join(map(json.dumps, edited)).encode(), 504)
        self.assertEqual(diag.reason, 'mixed_changes')
        self.assertEqual(diag.delta.to_public_dict(), {
            'unchanged': 0, 'modified': 1, 'removed': 1, 'added': 1,
            'first_modified': ((1, 1), (1, 3))})
        self.assertEqual(diag.missing, ((1, 1), (1, 4)))
        self.assertEqual(diag.extra, ((1, 1), (1, 2)))
        self.assertIn('S1#3 仍有关联', diag.describe())
        self.assertIsNone(diag.replay_bytes)
        self.assertEqual((diag.expected_count, diag.actual_count), (2, 2))
        self.assertTrue(diag.line_changed)
        self.assertFalse(diag.event_changed)

    def test_moved_gateway_and_unrelated_edits_do_not_claim_alias_only_replay(self):
        moved = self.good.replace(b'504', b'500').replace(b'200', b'504')
        diag = diagnose(self.source, moved, 504)
        self.assertEqual(diag.reason, 'different_gateways')
        self.assertNotEqual(diag.missing[0], diag.extra[0])
        self.assertIsNone(diag.replay_bytes)
        self.assertIn('另一个请求', diag.describe())
        edited = self.bad.replace(b'200', b'203')
        diag = diagnose(self.source, edited, 504)
        self.assertEqual(diag.reason, 'wrong_pair')
        self.assertIsNone(diag.replay_bytes)

    def test_disagreement_with_authoritative_totals_never_yields_an_explanation(self):
        with patch('traceveil.v2.diagnosis._compute_504_multiset', return_value={}):
            diag = diagnose(self.source, self.bad, 504)
        self.assertEqual(diag.reason, 'query_evidence_conflict')
        self.assertEqual(diag.exit_code, 1)
        self.assertIsNone(diag.delta)
        self.assertIsNone(diag.replay_bytes)

    def test_replay_rejects_noncanonical_values_and_reserved_columns(self):
        valid = diagnose(self.source, self.bad, 504).replay_bytes
        for forged in (b'{}', b'\xff', b'[' * 9999, valid.replace(b'true', b'1'),
                       valid.replace(b'42', b'42.0'), valid.replace(b'alias_A', b'custom'),
                       valid.replace(b'504', b'505'), valid.replace(b'{', b'{"extra":1,', 1),
                       valid.replace(b'{', b'{"synthetic":true,', 1)):
            with self.assertRaises(ContractError):
                replay(forged)

    def test_failed_self_check_never_offers_replay(self):
        with patch('traceveil.v2.diagnosis.replay', return_value={'reproduced': False}):
            diag = diagnose(self.source, self.bad, 504)
            self.assertIsNone(diag.replay_bytes)
            self.assertEqual(diag.exit_code, 1)

    def test_cli_preserves_originals_and_blocks_accidental_overwrite(self):
        with TemporaryDirectory() as folder:
            original, candidate, output = (Path(folder) / f for f in ['s.jsonl', 'c.jsonl', 'proof.json'])
            original.write_bytes(self.case.input_bytes)
            candidate.write_bytes(self.bad)
            args = ['explain', '--status', '504', '--source', str(original), '--candidate', str(candidate),
                    '--replay-out', str(output), '--json']
            with redirect_stdout(StringIO()) as stdout:
                self.assertEqual(main(args), 1)
                self.assertTrue(json.loads(stdout.getvalue())['replay_written'])
            saved = output.read_bytes()
            with redirect_stdout(StringIO()) as stdout:
                self.assertEqual(main(['replay', str(output)]), 0)
                self.assertTrue(json.loads(stdout.getvalue())['reproduced'])
            with redirect_stderr(StringIO()):
                self.assertEqual(main(args), 2)
            self.assertEqual(output.read_bytes(), saved)
            self.assertEqual(original.read_bytes(), self.case.input_bytes)
            self.assertEqual(candidate.read_bytes(), self.bad)
