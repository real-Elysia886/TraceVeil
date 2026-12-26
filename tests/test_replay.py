"""A reduced counterexample preserves relative positions, grouping, key types and a real switch."""

from contextlib import redirect_stderr, redirect_stdout
from io import StringIO
from itertools import permutations, product
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from tools.handoff_bench import baseline, cases
from traceveil.cli import main
from traceveil.v2.contracts import ContractError, InputKind
from traceveil.v2.diagnosis import diagnose
from traceveil.v2.ingest import paste_input, read_sources
from traceveil.v2.replay import replay, same_reduction


def _data(rows):
    return ''.join(json.dumps(r) + '\n' for r in rows)


def _example(order=(0, 1, 2), grouping=(1, 1, 1), same_event=False, same_line=False, *, typed=True):
    rid = 789645 if typed else 'original-placeholder'
    before = [{'req': rid, 'status': 507},
              {'req': rid, 'event': 'PrivateTimeout', 'line': 3739},
              {'req': '789645', 'event': 'PrivateTimeout' if same_event else 'PrivateRetry',
               'line': 3739 if same_line else 4197}]
    alias = 476817 if typed else 'changed-placeholder'
    after = [dict(r, req=k) for r, k in zip(before, (alias, '476817', alias), strict=True)]
    files = [[] for _ in range(max(grouping))]
    candidate, coords = [], {}
    for i, group in zip(order, grouping, strict=True):
        files[group-1].append(before[i])
        coords[i] = (group, len(files[group-1]))
        candidate.append(dict(after[i], source=group, record=coords[i][1]))
    sources = read_sources([paste_input(_data(rows), declared_kind=InputKind.REQUEST_JSONL) for rows in files])
    return diagnose(sources, _data(candidate).encode(), 507), coords


def _answers(rows, subset):
    return [(g, a) for g in subset for a in subset if g != a and rows[g].get('status') == 504
            and rows[a].get('event') and rows[a]['req'] == rows[g]['req']]


class ReplayTests(unittest.TestCase):
    def test_all_orders_partitions_and_diagnostic_equalities_with_typed_ids(self):
        groups = ((1, 1, 1), (1, 1, 2), (1, 2, 2), (1, 2, 3))
        for order, grouping, event, line in product(permutations(range(3)), groups, (True, False), (True, False)):
            with self.subTest(order=order, groups=grouping, same_event=event, same_line=line):
                diag, coords = _example(order, grouping, event, line)
                self.assertEqual(diag.missing, (coords[0], coords[1]))
                self.assertEqual(diag.extra, (coords[0], coords[2]))
                self.assertEqual(diag.event_changed, not event)
                self.assertEqual(diag.line_changed, not line)
                data = diag.replay_bytes
                self.assertIsNotNone(data)
                for token in (b'789645', b'476817', b'507', b'Private', b'3739', b'4197'):
                    self.assertNotIn(token, data)
                packet = json.loads(data)
                self.assertEqual(tuple(packet['source_groups']), grouping)
                self.assertEqual(packet['format'], 'traceveil-replay-v2')
                for label, exceptional in (('original', 2), ('swapped', 1)):
                    self.assertEqual([type(r['req']) for r in packet[label]],
                                     [str if i == exceptional else int for i in order])
                self.assertEqual(_answers(packet['original'], range(3)), [(order.index(0), order.index(1))])
                self.assertEqual(_answers(packet['swapped'], range(3)), [(order.index(0), order.index(2))])
                for omit in range(3):
                    subset = sorted(set(range(3)) - {omit})
                    self.assertFalse(_answers(packet['original'], subset) and _answers(packet['swapped'], subset))
                verified = replay(data)
                self.assertTrue(verified['reproduced'])
                self.assertEqual(verified['witness'], {
                    'source_count': max(grouping), 'records': 3, 'minimal_by_deletion': True,
                    'original_pair': [coords[0], coords[1]], 'swapped_pair': [coords[0], coords[2]],
                })

    def test_source_ordinals_and_absolute_record_numbers_do_not_survive(self):
        filler = {'req': 'not-a-target', 'status': 200}
        target = {'req': 'private-request', 'status': 507}
        old = {'req': 'private-request', 'event': 'PrivateOld', 'line': 173}
        new = {'req': 'new-id', 'event': 'PrivateNew', 'line': 379}
        files = [[filler], [filler, target], [filler], [old, filler, new], [filler]]
        sources = read_sources([paste_input(_data(rows), declared_kind=InputKind.REQUEST_JSONL) for rows in files])
        updated = [dict(r, source=s, record=n, req='X' if r is target or r is new else 'Y' if r is old else 'Z')
                   for s, rows in enumerate(files, 1) for n, r in enumerate(rows, 1)]
        diagnosis = diagnose(sources, _data(updated).encode(), 507)
        self.assertEqual(diagnosis.extra, ((2, 2), (4, 3)))
        reduced = diagnosis.replay_bytes
        self.assertEqual(json.loads(reduced)['source_groups'], [1, 2, 2])
        self.assertEqual(replay(reduced)['witness']['swapped_pair'], [(1, 1), (2, 2)])
        self.assertTrue(same_reduction(reduced, _example(grouping=(1, 2, 2), typed=False)[0].replay_bytes))

    def test_dual_role_gateway_is_not_silently_projected(self):
        rows = [{'req': 'first', 'status': 507, 'event': 'SelfEvent', 'line': 21},
                {'req': 'first', 'event': 'Private', 'line': 11},
                {'req': 'second', 'event': 'Other', 'line': 12}]
        changed = [dict(row, req=alias) for row, alias in zip(rows, 'XYX', strict=True)]
        sources = read_sources([paste_input(_data(rows), declared_kind=InputKind.REQUEST_JSONL)])
        diag = diagnose(sources, _data(changed).encode(), 507)
        self.assertEqual(diag.reason, 'wrong_pair')
        self.assertIsNone(diag.replay_bytes)

    def test_replay_legacy_schema_and_invalid_shapes(self):
        for order, event, line in product(((0, 1, 2), (0, 2, 1)), (False, True), (False, True)):
            old = json.loads(_example(order, same_event=event, same_line=line, typed=False)[0].replay_bytes)
            del old['source_groups']
            old['format'] = 'traceveil-replay-v1'
            self.assertTrue(replay(json.dumps(old).encode())['reproduced'])
        raw = _example()[0].replay_bytes
        packet = json.loads(raw)
        changed = [dict(packet, source_groups=bad) for bad in (
            [1, True, 1], [2, 2, 2], None, [1, 1, 3], [1, 2, 1], [1, 1], [[1], 1, 1], [1.0, 1, 1])]
        changed.extend([dict(packet, original=None), dict(packet, swapped=[1, 2, 3]),
                        dict(packet, corrected=packet['swapped']), dict(packet, swapped=packet['original']),
                        dict(packet, original=[{}, {}, {}]), dict(packet, format='traceveil-replay-v1')])
        for forged in changed:
            with self.assertRaisesRegex(ContractError, 'invalid_replay'):
                replay(json.dumps(forged).encode())

    def test_optional_local_match_distinguishes_a_valid_but_different_witness(self):
        case = cases()[1]
        with TemporaryDirectory() as folder:
            src, dst, proof = (Path(folder) / p for p in ('source', 'candidate', 'replay.json'))
            src.write_bytes(case.input_bytes)
            dst.write_bytes(baseline(case, 'per_file'))
            arguments = ['--source', str(src), '--candidate', str(dst), '--status', '504']
            with redirect_stdout(StringIO()):
                self.assertEqual(main(['explain', *arguments, '--replay-out', str(proof)]), 1)
            with redirect_stdout(StringIO()) as log:
                self.assertEqual(main(['replay', str(proof), *arguments]), 0)
            verified = json.loads(log.getvalue())
            self.assertTrue(verified['local_check']['matches_reduction'])
            self.assertEqual(verified['local_check']['audit_exit_code'], 1)
            proof.write_bytes(_example()[0].replay_bytes)
            with redirect_stdout(StringIO()) as log:
                self.assertEqual(main(['replay', str(proof), *arguments]), 1)
            report = json.loads(log.getvalue())
            self.assertTrue(report['reproduced'])
            self.assertFalse(report['local_check']['matches_reduction'])
            self.assertNotIn('SYN-REQ-', log.getvalue())
            self.assertNotIn(folder, log.getvalue())
            for bad in (arguments[2:], arguments[:-2], ['--source', '-', '--candidate', '-', '--status', '504']):
                with redirect_stderr(StringIO()):
                    self.assertEqual(main(['replay', str(proof), *bad]), 2)
