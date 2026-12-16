"""Tests for V2-03-08: independent traceback order, multiplicity, path identity, and chain verifier."""

from __future__ import annotations

import json
import unittest

from traceveil.v2.adapter_traceback import parse_python_traceback
from traceveil.v2.candidate_parser import parse_external_candidate
from traceveil.v2.contracts import (
    EnvelopeFormat,
    InputKind,
    SectionStatus,
    ShareHeader,
    ShareRecord,
    serialize_candidate,
)
from traceveil.v2.ingest import paste_input, read_sources
from traceveil.v2.verify_traceback import verify_traceback_chain


def _build_clean_candidate_bytes(source, *, allowed_basenames=()):
    parsed = parse_python_traceback(source, allowed_basenames=allowed_basenames)
    share_records = tuple(
        ShareRecord(
            source=rec.location.source,
            record=rec.location.record,
            kind=rec.kind,
            fields=dict(rec.public_fields),
        )
        for rec in parsed.records
    )
    cand = serialize_candidate(
        ShareHeader(profile="traceback", question="Why did this traceback fail?", synthetic_demo=True),
        share_records,
        envelope_format=EnvelopeFormat.JSONL,
    )
    return cand.payload_bytes


def _src(text: str):
    (s,) = read_sources([paste_input(text, declared_kind=InputKind.PYTHON_TRACEBACK)])
    return s


class V20308VerifyTracebackTests(unittest.TestCase):
    def test_v2_03_08_nested_chain_passes_clean_and_catches_line_swap_and_terminal_change(self):
        tb = (
            "Traceback (most recent call last):\n"
            '  File "/home/demo_user/billing/client.py", line 42, in charge\n'
            "    call_gateway()\n"
            '  File "/home/demo_user/shipping/client.py", line 88, in send\n'
            "    raise TimeoutError('secret detail')\n"
            "TimeoutError: secret detail\n"
            "\n"
            "The above exception was the direct cause of the following exception:\n"
            "\n"
            "Traceback (most recent call last):\n"
            '  File "/home/demo_user/api/handler.py", line 15, in handle\n'
            "    charge()\n"
            "RuntimeError: checkout failed\n"
        )
        source = _src(tb)
        clean_bytes = _build_clean_candidate_bytes(source, allowed_basenames={"client.py", "handler.py"})

        # 1. Clean redacted candidate passes and marks request correlation as NA.
        res_ok = verify_traceback_chain(source, parse_external_candidate(clean_bytes))
        self.assertEqual(res_ok.status, SectionStatus.PASS)
        self.assertEqual(res_ok.request_correlation_status, SectionStatus.NA)
        self.assertEqual(res_ok.compared_frames, 3)
        self.assertEqual(res_ok.compared_exceptions, 2)

        # 2. Mutate ONLY ONE frame line number in final bytes (42 -> 99) -> FAIL!
        mut_line = clean_bytes.replace(b'"line":42', b'"line":99', 1)
        res_line = verify_traceback_chain(source, parse_external_candidate(mut_line))
        self.assertEqual(res_line.status, SectionStatus.FAIL)
        self.assertIn("traceback_line_changed", res_line.section.reason_codes)

        # 3. Swap two frames' order (swap function/line between record 1 and 2) -> FAIL!
        lines = clean_bytes.decode("utf-8").splitlines()
        r1 = json.loads(lines[1])
        r2 = json.loads(lines[2])
        r1["fields"], r2["fields"] = r2["fields"], r1["fields"]
        swapped = "\n".join([lines[0], json.dumps(r1), json.dumps(r2)] + lines[3:]) + "\n"
        res_swap = verify_traceback_chain(source, parse_external_candidate(swapped.encode("utf-8")))
        self.assertEqual(res_swap.status, SectionStatus.FAIL)
        self.assertIn("traceback_frame_order_changed", res_swap.section.reason_codes)

        # 4. Change terminal exception type (RuntimeError -> ValueError) -> FAIL!
        mut_term = clean_bytes.replace(b'"RuntimeError"', b'"ValueError"', 1)
        res_term = verify_traceback_chain(source, parse_external_candidate(mut_term))
        self.assertEqual(res_term.status, SectionStatus.FAIL)
        self.assertIn("traceback_terminal_exception_changed", res_term.section.reason_codes)

        # 5. Collapse two distinct same-basename files (FILE_01 & FILE_02 -> both FILE_01) -> FAIL!
        merged_files = clean_bytes.replace(b'"FILE_02"', b'"FILE_01"')
        res_merge = verify_traceback_chain(source, parse_external_candidate(merged_files))
        self.assertEqual(res_merge.status, SectionStatus.FAIL)
        self.assertIn("traceback_file_identity_merged", res_merge.section.reason_codes)

    def test_v2_03_08_recursion_multiplicity_and_missing_line_number_and_incomplete_source(self):
        rec_tb = (
            "Traceback (most recent call last):\n"
            '  File "/home/demo/app/walk.py", line 25, in walk\n'
            "    walk(child)\n"
            "  [Previous line repeated 3 more times]\n"
            "RecursionError: max depth\n"
        )
        rec_src = _src(rec_tb)
        rec_bytes = _build_clean_candidate_bytes(rec_src)
        self.assertEqual(
            verify_traceback_chain(rec_src, parse_external_candidate(rec_bytes)).status,
            SectionStatus.PASS,
        )

        # Drop ONE recursive repetition from candidate -> multiplicity error -> FAIL!
        rec_lines = rec_bytes.decode("utf-8").splitlines()
        dropped_one = "\n".join([rec_lines[0], rec_lines[1], rec_lines[2], rec_lines[3], rec_lines[5]]) + "\n"
        res_drop = verify_traceback_chain(rec_src, parse_external_candidate(dropped_one.encode("utf-8")))
        self.assertEqual(res_drop.status, SectionStatus.FAIL)
        self.assertIn("traceback_frame_count_mismatch", res_drop.section.reason_codes)

        # Traceback frame with NO line number (line=None) passes when preserved, fails if line invented!
        noline_tb = (
            "Traceback (most recent call last):\n"
            '  File "<string>", in <module>\n'
            "ValueError: bad\n"
        )
        nl_src = _src(noline_tb)
        nl_bytes = _build_clean_candidate_bytes(nl_src)
        self.assertEqual(
            verify_traceback_chain(nl_src, parse_external_candidate(nl_bytes)).status,
            SectionStatus.PASS,
        )
        invented_line = nl_bytes.replace(b'"line":null', b'"line":1', 1)
        self.assertEqual(
            verify_traceback_chain(nl_src, parse_external_candidate(invented_line)).status,
            SectionStatus.FAIL,
        )

        # Incomplete source traceback (missing terminal exception) -> REVIEW (never PASS)!
        trunc_src = _src(
            "Traceback (most recent call last):\n"
            '  File "/home/demo/app/client.py", line 42, in run\n'
            "    do_work()\n"
        )
        res_trunc = verify_traceback_chain(trunc_src, parse_external_candidate(nl_bytes))
        self.assertEqual(res_trunc.status, SectionStatus.REVIEW)
        self.assertIn("incomplete_source_traceback", res_trunc.section.reason_codes)


if __name__ == "__main__":
    unittest.main()
