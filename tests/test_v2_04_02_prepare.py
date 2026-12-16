"""Prepare subprocess and exclusive output safety tests."""

import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

from traceveil.v2.contracts import ContractError
from traceveil.v2.safe_io import ensure_output_not_input, write_exclusive_bytes


PROJECT = Path(__file__).resolve().parents[1]
CASE = PROJECT / "src/traceveil/v2/data/case504"
SENTINELS = ("DEMO_ONLY_NOT_A_CREDENTIAL", "demo_user", "/home/demo_user/shop/client.py", "r-17", "r-28")


class PrepareCommandTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.cwd = Path(temporary.name)
        self.environment = dict(
            os.environ, PYTHONPATH=str(PROJECT / "src"), PYTHONDONTWRITEBYTECODE="1",
            PYTHONIOENCODING="utf-8",
        )

    def run_cli(self, *args):
        return subprocess.run(
            [sys.executable, "-m", "traceveil", *map(str, args)], cwd=self.cwd,
            env=self.environment, capture_output=True, text=True, encoding="utf-8", timeout=30,
        )

    def source_args(self):
        return ["--source", CASE / "gateway.jsonl", "--source", CASE / "app.jsonl",
                "--kind", "request-jsonl"]

    def report(self, result, code):
        self.assertEqual(result.returncode, code, result.stdout + result.stderr)
        if result.stdout:
            value = json.loads(result.stdout)
            self.assertEqual(value["format"], "traceveil-v2-report-v1")
            self.assertEqual(value["mode"], "prepare")
            self.assertEqual(value["exit_code"], code)
            for sentinel in SENTINELS:
                self.assertNotIn(sentinel, result.stdout + result.stderr)
            return value
        self.assertEqual(result.stderr, "")
        return None

    def test_prepare_without_out_prints_only_safe_summary_for_verified_candidate(self):
        before = {p.name for p in self.cwd.iterdir()}
        result = self.run_cli("prepare", *self.source_args())
        report = self.report(result, 0)
        self.assertEqual(report["metrics"]["parsed_records"], 4)
        self.assertEqual({p.name for p in self.cwd.iterdir()}, before)

    def test_markdown_and_jsonl_out_are_exclusive_valid_and_secret_free(self):
        for envelope in ("markdown", "jsonl"):
            with self.subTest(envelope=envelope):
                output = self.cwd / f"candidate-{envelope}.share"
                result = self.run_cli("prepare", *self.source_args(), "--format", envelope, "--out", output)
                self.report(result, 0)
                raw = output.read_bytes()
                self.assertTrue(raw)
                self.assertEqual(raw.decode("utf-8").encode("utf-8"), raw)
                self.assertNotIn(b"\r", raw)
                for sentinel in SENTINELS:
                    self.assertNotIn(sentinel.encode(), raw)
                if envelope == "markdown":
                    self.assertIn(b"# TraceVeil Share (traceveil-share-v1)", raw)
                else:
                    self.assertTrue(raw.startswith(b'{"format":"traceveil-share-v1"'))

    def test_review_and_failure_never_create_out_file(self):
        unknown = self.cwd / "unknown.txt"
        unknown.write_text("arbitrary unclassified content\n", encoding="utf-8")
        for args, expected in (
            (["--source", unknown, "--kind", "terminal-text"], 3),
            (["--source", CASE / "gateway.jsonl", "--kind", "request-jsonl"], 3),
        ):
            output = self.cwd / f"no-output-{expected}-{len(args)}"
            with self.subTest(args=args):
                self.report(self.run_cli("prepare", *args, "--out", output), expected)
                self.assertFalse(output.exists())

    def test_existing_out_file_is_preserved_and_rejected(self):
        output = self.cwd / "already-exists.share"
        original = b"DO_NOT_OVERWRITE\r\n\x00\xff"
        output.write_bytes(original)
        result = self.run_cli("prepare", *self.source_args(), "--out", output)
        self.assertEqual(result.returncode, 2)
        self.assertEqual(json.loads(result.stderr)["error"]["code"], "output_exists")
        for sentinel in SENTINELS:
            self.assertNotIn(sentinel, result.stdout + result.stderr)
        self.assertEqual(output.read_bytes(), original)

    def test_input_file_cannot_be_used_as_output_even_for_verified_candidate(self):
        input_copy = self.cwd / "input.jsonl"
        original = (CASE / "gateway.jsonl").read_bytes()
        input_copy.write_bytes(original)
        result = self.run_cli(
            "prepare", "--source", input_copy, "--source", CASE / "app.jsonl",
            "--kind", "request-jsonl", "--out", input_copy,
        )
        self.assertEqual(result.returncode, 2)
        self.assertEqual(json.loads(result.stderr)["error"]["code"], "output_is_input")
        self.assertNotIn(str(input_copy), result.stdout + result.stderr)
        self.assertEqual(input_copy.read_bytes(), original)

    def test_missing_input_and_invalid_cli_options_fail_without_path_echo(self):
        missing = self.cwd / "PREPARE_PRIVATE_PATH_123.jsonl"
        result = self.run_cli("prepare", "--source", missing, "--kind", "request-jsonl")
        self.assertEqual(result.returncode, 2)
        self.assertEqual(json.loads(result.stderr)["error"]["code"], "source_read_error")
        self.assertNotIn(str(missing), result.stdout + result.stderr)
        result = self.run_cli("prepare", *self.source_args(), "--format", "xml")
        self.assertEqual(result.returncode, 2)
        self.assertEqual(json.loads(result.stderr)["error"]["code"], "invalid_arguments")

    def test_stdin_and_repeated_sources_preserve_prepare_flow(self):
        source = (CASE / "gateway.jsonl").read_text(encoding="utf-8")
        result = subprocess.run(
            [sys.executable, "-m", "traceveil", "prepare", "--source", "-", "--kind", "request-jsonl"],
            cwd=self.cwd, env=self.environment, input=source, capture_output=True, text=True,
            encoding="utf-8", timeout=30,
        )
        self.report(result, 3)


class SafeIOTests(unittest.TestCase):
    def test_exclusive_writer_writes_exact_bytes_and_refuses_existing_file(self):
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / "safe-output"
            payload = b"\xef\xbb\xbfexact\r\ncandidate\x00"
            write_exclusive_bytes(path, payload)
            self.assertEqual(path.read_bytes(), payload)
            with self.assertRaises(ContractError) as raised:
                write_exclusive_bytes(path, b"replacement")
            self.assertEqual(raised.exception.code, "output_exists")
            self.assertEqual(path.read_bytes(), payload)

    def test_partial_write_failure_removes_only_its_new_output(self):
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / "partial"
            real_open = Path.open
            class PartialFailure:
                def __init__(self, stream):
                    self.stream = stream
                    self.fileno = stream.fileno
                def __enter__(self):
                    return self
                def __exit__(self, *args):
                    self.stream.close()
                def close(self):
                    self.stream.close()
                def write(self, payload):
                    self.stream.write(payload[:5])
                    raise OSError("PREPARE_PRIVATE_WRITE_ERROR")
            def opener(target, mode):
                return PartialFailure(real_open(target, mode))
            with self.assertRaises(ContractError) as raised:
                write_exclusive_bytes(path, b"verified candidate bytes", opener=opener)
            self.assertEqual(raised.exception.code, "output_write_error")
            self.assertNotIn("PREPARE_PRIVATE_WRITE_ERROR", str(raised.exception))
            self.assertFalse(path.exists())
            sibling = Path(temporary) / "preexisting"
            sibling.write_bytes(b"keep")
            with self.assertRaises(ContractError):
                write_exclusive_bytes(sibling, b"other", opener=opener)
            self.assertEqual(sibling.read_bytes(), b"keep")

    def test_output_path_aliasing_any_input_is_rejected(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source = root / "source.jsonl"
            source.write_bytes(b"synthetic only")
            alias = root / "." / "source.jsonl"
            with self.assertRaises(ContractError) as raised:
                ensure_output_not_input(alias, [source])
            self.assertEqual(raised.exception.code, "output_is_input")


if __name__ == "__main__":
    unittest.main()
