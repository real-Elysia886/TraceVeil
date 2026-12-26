"""Build-helper invariants, also runnable without Windows, a compiler or PyInstaller."""
from contextlib import redirect_stdout
from hashlib import sha256
from io import StringIO
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch
from zipfile import ZipFile

from scripts import build_trial as trial
from tools.manifest import allowed_public_path


class TrialTests(unittest.TestCase):
    def setUp(self):
        self.tmp = TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.archive = self.root / 'trial.zip'
        self.files = {'先读我.md': '单机测试\n'.encode(), 'desktop/data/a': b'', 'cli/whl': b'abcd'}

    def test_manifest_carries_every_trial_input_and_docs_match_smoke(self):
        for name in ('scripts/build_trial.py', 'docs/v2/trial.zh-CN.md', 'docs/v2/windows-notices.md',
                     *('examples/' + f for f in trial.EXAMPLES), *('docs/v2/' + b + '-bench.json' for b in trial.BENCHMARKS)):
            with self.subTest(name=name):
                self.assertTrue(allowed_public_path(name))
                self.assertTrue(trial._local_file(trial.ROOT, name))
        guide = (trial.ROOT / 'docs/v2/trial.zh-CN.md').read_text(encoding='utf-8')
        for name, _, _ in trial.CLI_CASES:
            self.assertIn(f'--reply examples/replies/{name}.md', guide)
        self.assertIn('brief --demo --ask-table --out sample.md', guide)
        self.assertIn('audit --brief @inputs --candidate grouped.md', guide)

    def test_byte_roundtrip_and_visible_member_checksums(self):
        inventory = trial._archive(self.archive, self.files)
        reversed_path = self.root / 'again.zip'
        trial._archive(reversed_path, dict(reversed(self.files.items())))
        self.assertEqual(self.archive.read_bytes(), reversed_path.read_bytes())
        dst = self.root / '以 空格 分隔'
        trial._read_back(self.archive, inventory, dst)
        expected = ''.join(f'{sha256(raw).hexdigest()}  {key}\n' for key, raw in sorted(self.files.items()))
        self.assertEqual((dst / 'checksums.sha256').read_bytes(), expected.encode())
        self.assertEqual(len(inventory), len(self.files) + 1)
        for key, data in self.files.items():
            self.assertEqual((dst / key).read_bytes(), data)
        with self.assertRaises(FileExistsError):
            trial._archive(self.archive, {'new': b'1'})
        self.assertEqual(self.archive.read_bytes(), reversed_path.read_bytes())

    def test_modified_and_extra_members_rejected_before_running_programs(self):
        inventory = trial._archive(self.archive, self.files)
        altered = self.root / 'changed.zip'
        trial._archive(altered, {**self.files, 'cli/whl': b'different'})
        with self.assertRaisesRegex(trial.TrialError, 'archive_changed'):
            trial._read_back(altered, inventory, self.root / 'a')
        with ZipFile(self.archive, 'a') as archive:
            archive.writestr('TraceVeil/extra', b'?')
        with self.assertRaisesRegex(trial.TrialError, 'archive_members_changed'):
            trial._read_back(self.archive, inventory, self.root / 'b')
        self.assertFalse(list((self.root / 'b').iterdir()))

    def test_zip_names_are_portable_and_not_ambiguous(self):
        for name in ('../other', 'b/../file', 'a/./b', 'x//z', 'con.txt', 'aux', 'C:/dev', 'a:b', 'a\\z',
                     'a\nx', '/root', 'dir/sub./x', 'cli/WHL', 'Checksums.sha256'):
            with self.subTest(name=name), self.assertRaisesRegex(trial.TrialError, 'invalid_archive_name'):
                trial._archive(self.archive, {**self.files, name: b'data'})
        self.assertFalse(self.archive.exists())

    def test_new_external_destination_required_and_failures_leave_no_bundle(self):
        original = self.root / 'local.md'
        original.write_bytes(b'kept')
        with self.assertRaisesRegex(trial.TrialError, 'output_exists'):
            trial.build(self.root)
        with self.assertRaisesRegex(trial.TrialError, 'output_inside_checkout'):
            trial.build(trial.ROOT / 'trial-should-not-exist')
        dst = self.root / 'all-or-nothing'
        def abort(_work, release):
            (release / 'interrupted.zip').write_bytes(b'incomplete')
            raise OSError('private detail')
        with patch.object(trial.sys, 'platform', 'win32'), patch.object(trial.platform, 'machine', return_value='AMD64'), \
             patch.object(trial.importlib.util, 'find_spec', return_value=True), patch.object(trial, '_assemble', abort), \
             redirect_stdout(StringIO()) as output:
            self.assertEqual(trial.main(['--out-dir', str(dst)]), 2)
        self.assertEqual(json.loads(output.getvalue()), {'ok': False, 'error': 'trial_build_failed'})
        self.assertEqual(list(self.root.iterdir()), [original])
        self.assertEqual(original.read_bytes(), b'kept')

    def test_linked_example_cannot_enter_bundle(self):
        with self.assertRaisesRegex(trial.TrialError, 'invalid_input'):
            trial._local_file(self.root, '../other.md')
        sample = self.root / 'example.md'
        sample.write_bytes(b'public')
        with patch.object(trial, 'link_rejection_reason', return_value='link_excluded'), \
             patch.object(Path, 'read_bytes', side_effect=AssertionError):
            with self.assertRaisesRegex(trial.TrialError, 'linked_input'):
                trial._local_file(self.root, sample.name)
