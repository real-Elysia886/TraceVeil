"""Tests for V2-02-03: Python traceback adapter (Windows/POSIX, Chinese/spaces, chains, recursion)."""

from __future__ import annotations

import builtins
import json
from pathlib import Path
import unittest
from unittest.mock import patch

from traceveil.v2.adapter_traceback import parse_python_traceback
from traceveil.v2.contracts import InputKind, SectionStatus
from traceveil.v2.ingest import paste_input, read_sources


def _tb_source(text: str):
    (src,) = read_sources([paste_input(text, declared_kind=InputKind.PYTHON_TRACEBACK)])
    return src


class V20203AdapterTracebackTests(unittest.TestCase):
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
