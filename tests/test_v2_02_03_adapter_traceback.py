"""Tests for V2-02-03: Python traceback adapter (Windows/POSIX, Chinese/spaces, chains, recursion)."""

from __future__ import annotations

import builtins
import json
from pathlib import Path
import sys
import unittest
from unittest.mock import patch

from traceveil.v2.adapter_traceback import parse_python_traceback
from traceveil.v2.contracts import InputKind, SectionStatus
from traceveil.v2.ingest import paste_input, read_sources
from traceveil.v2.service import audit_candidate, prepare_candidate


def _tb_source(text: str):
    (src,) = read_sources([paste_input(text, declared_kind=InputKind.PYTHON_TRACEBACK)])
    return src


class V20203AdapterTracebackTests(unittest.TestCase):
    def test_numeric_errors_are_atomic_and_prevent_export(self):
        header = "Traceback (most recent call last):\n"
        frame = '  File "app.py", line 7, in run\n'
        terminal = "ValueError: details\n"
        clean = prepare_candidate([_tb_source(header + frame + terminal)])
        self.assertIsNotNone(clean.snapshot)

        self.addCleanup(sys.set_int_max_str_digits, sys.get_int_max_str_digits())
        sys.set_int_max_str_digits(sys.int_info.default_max_str_digits)
        digits = "9" * (sys.int_info.default_max_str_digits + 1)
        for invalid, error in (
            (frame.replace("line 7", f"line {digits}"), "invalid_traceback_number"),
            (f"  [Previous line repeated {digits} more times]\n", "invalid_traceback_number"),
            (frame.replace("line 7", "line 0"), "invalid_field_value"),
        ):
            with self.subTest(kind=invalid[:10], error=error):
                source = _tb_source(header + frame + invalid + terminal)
                parsed = parse_python_traceback(source)
                self.assertEqual(parsed.status, SectionStatus.ERROR)
                self.assertEqual(parsed.reason_codes, (error,))
                self.assertEqual((parsed.issues[0].source, parsed.issues[0].line), (1, 3))
                self.assertEqual(parsed.records, ())
                self.assertEqual(parsed.frames, ())
                prepared = prepare_candidate([source])
                self.assertIsNone(prepared.snapshot)
                audited = audit_candidate([source], clean.snapshot.payload_bytes)
                for outcome in (prepared, audited):
                    self.assertEqual(outcome.exit_code, 2)
                    self.assertIn(error, outcome.report.coverage.reason_codes)
                    self.assertNotIn(digits, outcome.report.to_public_json())

    def test_repeat_records_preserve_offsets_without_repeating_pending_code(self):
        text = (
            "Traceback (most recent call last):\r\n"
            '  File "C:\\work\\app.py", line 7, in run\r\n'
            "    run()\r\n"
            "    ^^^^^\r\n"
            "  [Previous line repeated 2 more times]\r\n"
            "  [Previous line repeated 1 more times]\r\n"
            "RecursionError:   details\r\n"
        )
        result = parse_python_traceback(_tb_source(text), allowed_basenames={"app.py"})
        self.assertEqual(result.status, SectionStatus.PASS)
        self.assertEqual([f.frame_index for f in result.frames], [1, 2, 3, 4])
        self.assertEqual([r.location.line for r in result.records], [2, 5, 5, 6, 7])
        self.assertEqual([s.location.line for s in result.pending_segments], [3, 7])
        self.assertEqual([s.raw_text for s in result.pending_segments], ["run()", "details"])
        self.assertEqual(result.records[0].public_fields["code"], "[REMOVED]")
        for record in result.records[1:4]:
            self.assertTrue(record.raw_fields["repeated"])
            self.assertNotIn("code", record.public_fields)
            self.assertEqual(record.public_fields["file"], "app.py")
        for record in result.records:
            span = record.location.span
            self.assertEqual(text[span.start:span.end], record.raw_text)
        for segment in result.pending_segments:
            span = segment.location.span
            self.assertEqual(text[span.start:span.end].strip(), segment.raw_text)

    def test_v2_02_03_chinese_dirs_spaced_filenames_nested_chains_and_zero_file_access(self):
        tb = (
            "Traceback (most recent call last):\n"
            '  File "C:\\Users\\张伟\\my repo\\billing service\\shop client.py", line 42, in fetch_order\n'
            '    return call_upstream("SYNTH_SECRET_ARG")\n'
            "    ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^\n"
            '  File "/home/李娜/my app/shipping service/shop client.py", line 88, in send_http\n'
            "    raise TimeoutError('upstream timed out for SYNTH_USER_MSG')\n"
            "TimeoutError: upstream timed out for SYNTH_USER_MSG\n"
            "\n"
            "The above exception was the direct cause of the following exception:\n"
            "\n"
            "Traceback (most recent call last):\n"
            '  File "/home/李娜/my app/api/handler.py", line 15, in handle\n'
            "    fetch_order()\n"
            "urllib.error.URLError: gateway failed\n"
        )
        src = _tb_source(tb)

        # Intercept ALL file opens to prove zero access to referenced files on disk.
        with (
            patch.object(builtins, "open", side_effect=AssertionError("disk read forbidden")),
            patch.object(Path, "open", side_effect=AssertionError("disk read forbidden")),
        ):
            res = parse_python_traceback(src, allowed_basenames={"shop client.py", "handler.py"})

        self.assertEqual(res.status, SectionStatus.PASS)
        self.assertFalse(res.requires_request_correlation)
        self.assertEqual(len(res.frames), 3)
        self.assertEqual(
            [(f.chain_index, f.frame_index, f.basename, f.line, f.function) for f in res.frames],
            [
                (0, 1, "shop client.py", 42, "fetch_order"),
                (0, 2, "shop client.py", 88, "send_http"),
                (1, 1, "handler.py", 15, "handle"),
            ],
        )
        # Same basename across two different OS directories MUST get distinct file_ids!
        self.assertNotEqual(res.frames[0].file_id, res.frames[1].file_id)

        # Chained exceptions preserve order, relation, and terminal exception type.
        self.assertEqual(len(res.exceptions), 2)
        self.assertEqual(
            [(e.chain_index, e.relation, e.exception_type) for e in res.exceptions],
            [(0, "primary", "TimeoutError"), (1, "cause", "urllib.error.URLError")],
        )
        assert res.terminal_exception is not None
        self.assertEqual(res.terminal_exception.exception_type, "urllib.error.URLError")

        # Source-code lines (3) and exception messages (2) are explicitly separated as pending segments.
        pending_kinds = [p.kind for p in res.pending_segments]
        self.assertEqual(pending_kinds.count("source_code_line"), 3)
        self.assertEqual(pending_kinds.count("exception_message"), 2)

        # Public dicts & Record.public_fields NEVER leak Chinese paths, code snippets, or free messages.
        public_blob = json.dumps(
            {
                "summary": res.to_public_dict(),
                "records": [r.to_public_dict() for r in res.records],
            },
            ensure_ascii=False,
        )
        for forbidden in ("张伟", "李娜", "SYNTH_SECRET_ARG", "SYNTH_USER_MSG", "billing service"):
            self.assertNotIn(forbidden, public_blob)

    def test_v2_02_03_recursive_repeated_frames_preserve_exact_multiplicity(self):
        tb = (
            "Traceback (most recent call last):\n"
            '  File "/home/demo/app/main.py", line 10, in run\n'
            "    walk(node)\n"
            '  File "/home/demo/app/walk.py", line 25, in walk\n'
            "    walk(child)\n"
            '  File "/home/demo/app/walk.py", line 25, in walk\n'
            "    walk(child)\n"
            "  [Previous line repeated 3 more times]\n"
            "RecursionError: maximum recursion depth exceeded\n"
        )
        res = parse_python_traceback(_tb_source(tb))
        self.assertEqual(res.status, SectionStatus.PASS)
        # 1 main frame + 2 explicit walk frames + 3 repeated walk frames = 6 ordered frames!
        self.assertEqual(len(res.frames), 6)
        self.assertEqual(
            [(f.basename, f.line, f.function) for f in res.frames],
            [("main.py", 10, "run")] + [("walk.py", 25, "walk")] * 5,
        )
        # All 5 walk.py frames share the same file_id because they come from the exact same path!
        self.assertEqual(len({f.file_id for f in res.frames[1:]}), 1)
        assert res.terminal_exception is not None
        self.assertEqual(res.terminal_exception.exception_type, "RecursionError")

    def test_v2_02_03_truncated_traceback_and_orphan_frame_require_review(self):
        truncated = (
            "Traceback (most recent call last):\n"
            '  File "/home/demo/app/client.py", line 42, in fetch\n'
            "    do_work()\n"
        )
        res_trunc = parse_python_traceback(_tb_source(truncated))
        self.assertEqual(res_trunc.status, SectionStatus.REVIEW)
        self.assertIn("missing_terminal_exception", res_trunc.reason_codes)
        self.assertIsNone(res_trunc.terminal_exception)

        orphan = '  File "/home/demo/app/client.py", line 42, in orphan_fn\nTimeoutError: boom\n'
        res_orphan = parse_python_traceback(_tb_source(orphan))
        self.assertEqual(res_orphan.status, SectionStatus.REVIEW)
        self.assertIn("ambiguous_frame_ownership", res_orphan.reason_codes)

        empty = parse_python_traceback(_tb_source("   \r\n  "))
        self.assertEqual(empty.status, SectionStatus.REVIEW)
        self.assertIn("empty_input", empty.reason_codes)


if __name__ == "__main__":
    unittest.main()
