"""Byte boundaries, real Python error output and explicit legacy source encodings."""

import codecs
from contextlib import redirect_stderr, redirect_stdout
from io import BytesIO, StringIO
import json
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import Mock, patch

from traceveil.cli import main
from traceveil.v2 import ingest
from traceveil.v2.brief import prepare_brief
from traceveil.v2.contracts import ContractError, InputKind, LocalDiagnosticQuery, QueryKind
from traceveil.v2.desktop_app import create_tk_desktop_app
from traceveil.v2.ingest import file_input, paste_input, read_sources, stdin_input


MODULE = 'traceveil_unavailable_dep'
QUERY = LocalDiagnosticQuery(QueryKind.MISSING_MODULE, allowed_modules=frozenset({MODULE}))
PRIVATE = '内部客户_私有字段'
HTTP = ('{"request_id":"id-a","status":504,"note":"' + PRIVATE + '"}\r\n'
        '{"req":"id-a","line":42,"event":"TimeoutError"}\r\n')


def cli(*args):
    out, err = StringIO(), StringIO()
    with redirect_stdout(out), redirect_stderr(err):
        code = main([str(arg) for arg in args])
    return code, out.getvalue(), err.getvalue()


def convert(raw, encoding='utf-8'):
    return read_sources([stdin_input()], stdin=BytesIO(raw), encoding=encoding)[0]


class EncodingTests(unittest.TestCase):
    def test_strict_legacy_decoding_keeps_physical_records_and_does_not_normalize_unicode(self):
        for encoding in ingest.SOURCE_ENCODINGS:
            text = '客户\r\n\r测试\n' + ('ǹ\u2028\U0001f4a1\u0301' if encoding != 'gbk' else '私人')
            with self.subTest(encoding=encoding):
                source = convert(text.encode(encoding), encoding)
                self.assertEqual(source.raw_text, text)
                self.assertEqual(source.raw_bytes, text.encode())
                self.assertEqual(source.line_count, 4)
                self.assertEqual(source.byte_length, len(text.encode()))
                self.assertNotIn('客户', str(source.to_public_dict()))
        self.assertEqual(convert(codecs.BOM_UTF16_BE + HTTP.encode('utf-16-be'), 'utf-16').raw_text, HTTP)

    def test_no_guessing_or_replacement_even_for_partial_multibyte_and_duplicate_boms(self):
        for raw, encoding, error in (
            (HTTP.encode('gbk'), 'utf-8', 'invalid_utf8'),
            (b'broken\xd1', 'gbk', 'source_encoding_mismatch'),
            (HTTP.encode('utf-8-sig'), 'gb18030', 'source_encoding_mismatch'),
            (b'\xff\xfe\x00', 'utf-16', 'source_encoding_mismatch'),
            (codecs.BOM_UTF8 * 2 + b'client', 'utf-8-sig', 'source_encoding_mismatch'),
            (HTTP.encode(), 'utf-8-sig', 'source_bom_required'),
            (HTTP.encode('utf-16-le'), 'utf-16', 'source_bom_required'),
            (HTTP.encode('utf-32-le'), 'utf-16', 'source_bom_required'),
            (b'hello', 'private_encoding', 'invalid_source_encoding'),
        ):
            with self.subTest(encoding=encoding, error=error), self.assertRaises(ContractError) as caught:
                convert(raw, encoding)
            self.assertEqual(caught.exception.code, error)
            self.assertIsNone(caught.exception.__context__)
            self.assertIsNone(caught.exception.__cause__)
            self.assertNotIn(PRIVATE, repr(caught.exception))
        with self.assertRaisesRegex(ContractError, 'invalid_source_encoding'):
            read_sources([paste_input('ok')], encoding='gbk')

    def test_independent_input_and_working_limits_include_bom_crlf_and_title(self):
        with patch.object(ingest, 'MAX_LINE_BYTES', 10):
            self.assertEqual(convert('ab\r\ncd'.encode('utf-16'), 'utf-16').line_count, 2)
            for text, enc in [('abc\r\nx', 'utf-16'), ('好好好好', 'gbk'), ('1234567\n', 'utf-8-sig')]:
                with self.subTest(text=text), self.assertRaisesRegex(ContractError, 'line_limit_exceeded'):
                    convert(text.encode(enc), enc)
        with TemporaryDirectory() as tmp, patch.object(ingest, 'MAX_TOTAL_INPUT_BYTES', 13):
            path = Path(tmp) / 'logs'
            for text, enc in [('ab', 'utf-16'), ('好好', 'gbk')]:
                path.write_bytes(text.encode(enc))
                tasks = [file_input(path)] * 2
                self.assertEqual(len(read_sources(tasks, encoding=enc, question='a')), 2)
                with self.assertRaisesRegex(ContractError, 'input_limit_exceeded') as caught:
                    read_sources(tasks, encoding=enc, question='aa')
                self.assertEqual(caught.exception.source, 2)

    def test_encoded_input_same_brief_and_reply_strictly_utf8(self):
        with TemporaryDirectory() as tmp:
            source = Path(tmp, PRIVATE + '.jsonl')
            reply = Path(tmp, 'reply.md')
            reference = None
            for enc in ingest.SOURCE_ENCODINGS:
                source.write_bytes(HTTP.encode(enc))
                brief = Path(tmp, enc + '.md')
                options = ['--source', source, '--status', 504, '--source-encoding', enc]
                with self.subTest(enc=enc):
                    code, out, err = cli('brief', *options, '--out', brief)
                    self.assertEqual((code, err), (0, ''), out)
                    if enc != 'utf-8':
                        self.assertEqual(json.loads(out)['source_encoding'], enc)
                    reference = reference or brief.read_bytes()
                    self.assertEqual(brief.read_bytes(), reference)
                    self.assertNotIn(PRIVATE, reference.decode() + out)
                    self.assertIn(b'| S1#1 | S1#2 |', reference)
                    args = ['audit', '--brief', *options, '--candidate', brief]
                    self.assertEqual(cli(*args)[0], 0)
                    reply.write_bytes(PRIVATE.encode('gbk'))
                    self.assertNotEqual(cli(*args, '--reply', reply)[0], 0)
                    brief.write_bytes(reference.decode().encode('utf-16'))
                    self.assertNotEqual(cli(*args)[0], 0)
                    self.assertEqual(source.read_bytes(), HTTP.encode(enc))
            source.write_bytes(HTTP.encode('gbk'))
            for extra in ([], ['--source-encoding', PRIVATE], ['--source-encoding', 'utf-16'],
                          ['--source-encoding', 'gbk'] * 2):
                dest = Path(tmp, 'untouched.md')
                code, out, err = cli('brief', '--source', source, '--out', dest, '--status', 504, *extra)
                self.assertEqual(code, 2)
                self.assertNotIn(PRIVATE, err + out)
                self.assertFalse(dest.exists())
            self.assertEqual(cli('brief', '--demo', '--source-encoding', 'gbk')[0], 2)
            self.assertEqual(cli('replay', 'path', '--source-encoding', 'utf-8')[0], 2)

    def test_desktop_explicit_selection_and_wrong_encoding_revokes_export(self):
        try:
            import tkinter as tk
        except ImportError:
            self.skipTest('Tk unavailable')
        with TemporaryDirectory() as tmp:
            path = Path(tmp, PRIVATE + '.jsonl')
            recognized = HTTP.replace('"note":', '"user":')
            path.write_bytes(recognized.encode('gbk'))
            picker = Mock()
            picker.pick_files.return_value = [path]
            try:
                root, app = create_tk_desktop_app(file_picker=picker, withdraw=True)
            except tk.TclError:
                self.skipTest('Tk display unavailable')
            self.addCleanup(root.destroy)
            app._view.encoding_menu.invoke('GBK')
            self.assertEqual(app.session.sources[0].raw_text, recognized)
            self.assertIn('GBK', app.state.source_labels[0])
            self.assertNotIn(PRIVATE, str(app.state.source_labels))
            app.run_prepare_sync()
            self.assertTrue(app.state.can_save)
            app._view._pick_files()
            self.assertIn('按编码打开', app.state.status_banner)
            self.assertFalse(app.state.can_save or app.state.can_copy)
            self.assertFalse(app.session.sources)
            self.assertIsNone(app.active_snapshot)
            path.write_bytes(HTTP.encode('gbk'))
            app._view.encoding_menu.invoke('GBK')
            app.run_prepare_sync()
            self.assertFalse(app.state.can_save)
            self.assertIn('uncovered_free_text', [i.code for i in app.state.actionable_issues])

    def test_python_runtime_stderr_from_isolated_child_process(self):
        programs = (
            f'import {MODULE}', f'from {MODULE} import f',
            f'import importlib\nimportlib.import_module("{MODULE}")',
            f'import asyncio\nasync def run():\n    import {MODULE}\nasyncio.run(run())',
            f'try:\n    1/0\nexcept ZeroDivisionError:\n    import {MODULE}',
        )
        with TemporaryDirectory() as tmp:
            for prog in programs:
                script = Path(tmp, PRIVATE + '.py')
                script.write_text(prog + '\n', encoding='utf-8')
                run = subprocess.run([sys.executable, '-I', '-S', '-X', 'utf8', str(script)], cwd=tmp,
                                     capture_output=True, timeout=15, check=False)
                self.assertEqual(run.returncode, 1)
                output = run.stderr.decode()
                self.assertIn('ModuleNotFoundError', output)
                self.assertIn(PRIVATE, output)
                n = len(output.splitlines())
                for enc in ('utf-8', 'gb18030', 'utf-16'):
                    data = output.encode(enc)
                    sources = read_sources([stdin_input(declared_kind=InputKind.PYTHON_TRACEBACK)],
                                           stdin=BytesIO(data), encoding=enc)
                    result = prepare_brief(sources, QUERY, ask_table=True)
                    self.assertEqual(result.exit_code, 0, result.issue)
                    self.assertIn(f'| S1#{n} | `{MODULE}` |', result.payload_bytes.decode())
                    self.assertNotIn(PRIVATE, result.payload_bytes.decode())
