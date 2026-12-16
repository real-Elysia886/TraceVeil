"""Exact byte boundaries and private error checks for shared ingestion."""

import io
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from traceveil.v2.contracts import (
    ContractError, InputKind, MAX_LINE_BYTES, MAX_TOTAL_INPUT_BYTES, SourceOrigin,
)
from traceveil.v2.ingest import InputRequest, file_input, paste_input, read_sources, stdin_input


class RecordingStream(io.BytesIO):
    def __init__(self, value):
        super().__init__(value)
        self.requests = []

    def read(self, size=-1):
        self.requests.append(size)
        if size < 0:
            raise AssertionError("unbounded read")
        return super().read(min(size, 8191))


class InputIngestionTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)

    def assert_error(self, code, callback):
        with self.assertRaises(ContractError) as raised:
            callback()
        error = raised.exception
        self.assertEqual(error.code, code)
        self.assertIsNone(error.__cause__)
        self.assertIsNone(error.__context__)
        for marker in ("INGEST_SYNTHETIC_PRIVATE", str(self.root)):
            self.assertNotIn(marker, str(error) + repr(error) + repr(error.__dict__))
        return error

    def test_file_stdin_and_paste_preserve_identical_bytes_text_and_lines(self):
        raw = '{"message":"合成🙂"}\r\nsecond\nthird\r\n'.encode("utf-8")
        path = self.root / "INGEST_SYNTHETIC_PRIVATE.jsonl"
        path.write_bytes(raw)
        kind = InputKind.REQUEST_JSONL
        requests = [file_input(path, declared_kind=kind), stdin_input(declared_kind=kind),
                    paste_input(raw.decode("utf-8"), declared_kind=kind)]
        sources = read_sources(requests, stdin=io.BytesIO(raw))
        self.assertEqual([s.source_id for s in sources], [1, 2, 3])
        self.assertEqual([s.origin for s in sources], [SourceOrigin.FILE, SourceOrigin.STDIN, SourceOrigin.PASTE])
        self.assertEqual([s.label for s in sources], ["source-1", "source-2", "source-3"])
        for source in sources:
            self.assertEqual(source.raw_bytes, raw)
            self.assertEqual(source.raw_text, raw.decode("utf-8"))
            self.assertEqual(source.line_count, 3)
            self.assertEqual(source.raw_text.splitlines(), ['{"message":"合成🙂"}', "second", "third"])
            self.assertEqual(source.declared_kind, kind)
            self.assertNotIn("INGEST_SYNTHETIC_PRIVATE", repr(source))
            self.assertNotIn("INGEST_SYNTHETIC_PRIVATE", json.dumps(source.to_public_dict()))
        self.assertEqual(path.read_bytes(), raw)

    def test_five_sources_allowed_and_six_empty_files_rejected_before_open(self):
        self.assertEqual(len(read_sources([paste_input("")] * 5)), 5)
        paths = [self.root / f"empty-{index}" for index in range(6)]
        for path in paths:
            path.write_bytes(b"")
        with patch.object(Path, "open", side_effect=AssertionError("preflight must run first")):
            self.assert_error("source_limit_exceeded", lambda: read_sources([file_input(path) for path in paths]))

    def test_exact_total_two_mib_allowed_for_all_three_origins(self):
        line = b"x" * (MAX_LINE_BYTES - 1) + b"\n"
        raw = line * 2
        self.assertEqual(len(raw), MAX_TOTAL_INPUT_BYTES)
        path = self.root / "limit.txt"
        path.write_bytes(raw)
        for request, stream in ((file_input(path), None), (stdin_input(), io.BytesIO(raw)),
                                (paste_input(raw.decode()), None)):
            with self.subTest(origin=request.origin):
                source, = read_sources([request], stdin=stream)
                self.assertEqual(source.byte_length, MAX_TOTAL_INPUT_BYTES)
                self.assertEqual(source.line_count, 2)

    def test_one_byte_above_total_is_rejected_and_reads_are_bounded(self):
        raw = (b"x" * (MAX_LINE_BYTES - 1) + b"\n") * 2 + b"z"
        stream = RecordingStream(raw + b"UNREAD_TRAILING_DATA")
        self.assert_error("input_limit_exceeded", lambda: read_sources([stdin_input()], stdin=stream))
        self.assertEqual(stream.tell(), MAX_TOTAL_INPUT_BYTES + 1)
        self.assertTrue(stream.requests)
        self.assertTrue(all(0 < size <= 65536 for size in stream.requests))
        self.assert_error("input_limit_exceeded", lambda: read_sources([paste_input(raw.decode())]))

    def test_total_is_shared_across_sources_title_and_question(self):
        line = "x" * (MAX_LINE_BYTES - 1) + "\n"
        sources = read_sources([paste_input(line), paste_input(line)])
        self.assertEqual(sum(s.byte_length for s in sources), MAX_TOTAL_INPUT_BYTES)
        self.assert_error("input_limit_exceeded", lambda: read_sources([paste_input(line), paste_input(line)], title="x"))
        self.assert_error("input_limit_exceeded", lambda: read_sources([paste_input(line), paste_input(line)], question="合"))
        exact = read_sources([paste_input(line), paste_input(line[:-1])], question="x")
        self.assertEqual(sum(s.byte_length for s in exact) + 1, MAX_TOTAL_INPUT_BYTES)

    def test_exact_line_limit_and_one_extra_byte_include_crlf(self):
        raw = b"x" * (MAX_LINE_BYTES - 2) + b"\r\n"
        source, = read_sources([stdin_input()], stdin=io.BytesIO(raw))
        self.assertEqual(source.byte_length, MAX_LINE_BYTES)
        self.assertEqual(source.line_count, 1)
        for raw in (b"x" * MAX_LINE_BYTES + b"\n", b"x" * (MAX_LINE_BYTES - 1) + b"\r\n"):
            with self.subTest(length=len(raw)):
                self.assert_error("line_limit_exceeded", lambda: read_sources([stdin_input()], stdin=io.BytesIO(raw)))

    def test_limits_count_utf8_bytes_not_characters(self):
        text = "合" * (MAX_LINE_BYTES // 3) + "a"
        source, = read_sources([paste_input(text)])
        self.assertEqual(source.byte_length, MAX_LINE_BYTES)
        self.assert_error("line_limit_exceeded", lambda: read_sources([paste_input(text + "b")]))

    def test_bad_utf8_and_truncated_multibyte_sequences_have_private_errors(self):
        for raw in (b"INGEST_SYNTHETIC_PRIVATE\xff", b"INGEST_SYNTHETIC_PRIVATE\xe5\x90"):
            with self.subTest(raw=raw[-2:]):
                self.assert_error("invalid_utf8", lambda: read_sources([stdin_input()], stdin=io.BytesIO(raw)))
        self.assert_error("invalid_utf8", lambda: read_sources([paste_input("INGEST_SYNTHETIC_PRIVATE\ud800")]))

    def test_duplicate_stdin_is_rejected_before_any_source_consumption(self):
        stream = RecordingStream(b"INGEST_SYNTHETIC_PRIVATE")
        with patch.object(Path, "open", side_effect=AssertionError("must not open file")):
            self.assert_error("duplicate_stdin_source", lambda: read_sources([
                file_input(self.root / "missing"), stdin_input(), stdin_input(),
            ], stdin=stream))
        self.assertEqual(stream.requests, [])

    def test_partial_stream_reads_are_consumed_once_and_stdin_is_left_open(self):
        raw = b"one\r\ntwo\n" * 10000
        stream = RecordingStream(raw)
        source, = read_sources([stdin_input()], stdin=stream)
        self.assertEqual(source.raw_bytes, raw)
        self.assertEqual(source.line_count, 20000)
        self.assertFalse(stream.closed)
        self.assertEqual(stream.tell(), len(raw))

    def test_error_after_a_valid_source_returns_no_partial_result(self):
        result = "unchanged"
        try:
            result = read_sources([paste_input("valid"), file_input(self.root / "INGEST_SYNTHETIC_PRIVATE")])
        except ContractError as error:
            self.assertEqual(error.code, "source_read_error")
            self.assertNotIn("INGEST_SYNTHETIC_PRIVATE", repr(error))
        else:
            self.fail("missing file must fail atomically")
        self.assertEqual(result, "unchanged")

    def test_empty_and_bare_cr_inputs_preserve_physical_line_count(self):
        for text, count in (("", 0), ("last", 1), ("a\r\nb\nc\rd", 4), ("\r\n", 1)):
            with self.subTest(text=text):
                source, = read_sources([paste_input(text)])
                self.assertEqual(source.raw_text, text)
                self.assertEqual(source.raw_bytes, text.encode())
                self.assertEqual(source.line_count, count)

    def test_text_stdin_and_invalid_kind_are_fixed_errors(self):
        self.assert_error("invalid_input_stream", lambda: read_sources([stdin_input()], stdin=io.StringIO("INGEST_SYNTHETIC_PRIVATE")))
        self.assert_error("invalid_input_kind", lambda: read_sources([paste_input("", declared_kind="INGEST_SYNTHETIC_PRIVATE")]))

    def test_invalid_origin_is_rejected_before_consuming_a_stream(self):
        stream = RecordingStream(b"INGEST_SYNTHETIC_PRIVATE")
        self.assert_error("invalid_input_request", lambda: read_sources([InputRequest("stdin")], stdin=stream))
        self.assertEqual(stream.requests, [])

    def test_sensitive_stream_failure_has_no_original_exception_attached(self):
        class BrokenStream:
            def read(self, size):
                raise OSError("INGEST_SYNTHETIC_PRIVATE")
        self.assert_error("source_read_error", lambda: read_sources([stdin_input()], stdin=BrokenStream()))


if __name__ == "__main__":
    unittest.main()
