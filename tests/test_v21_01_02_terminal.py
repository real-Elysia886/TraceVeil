"""Same-line terminal diagnostic ordering and multiplicity regressions."""

from __future__ import annotations

import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

from traceveil.v2.adapter_terminal import parse_terminal_source
from traceveil.v2.contracts import (
    EnvelopeFormat,
    FindingCategory,
    InputKind,
    Location,
    PolicyAction,
    SectionStatus,
    TextSpan,
)
from traceveil.v2.ingest import paste_input, read_sources
from traceveil.v2.policy import ManualAnnotation
from traceveil.v2.service import audit_candidate, prepare_candidate

PROJECT = Path(__file__).resolve().parents[1]


def _source(text: str):
    (source,) = read_sources([paste_input(text, declared_kind=InputKind.TERMINAL_TEXT)])
    return source


def _prepare(text: str):
    return prepare_candidate([_source(text)], envelope_format=EnvelopeFormat.JSONL)


def _rows(payload: bytes) -> list[dict]:
    return [json.loads(line) for line in payload.splitlines()]


class V210102TerminalMultiplicityTests(unittest.TestCase):
    def test_same_line_complete_and_reordered_groups_preserve_order_and_next_record_coordinates(self):
        first = "status=504 error=TimeoutError line=42"
        second = "status=200 error=RetryOK line=88"
        cases = (
            (first + " " + second + "\n", [(504, "TimeoutError", 42), (200, "RetryOK", 88)]),
            (
                "line=42 error=TimeoutError status=504 line=88 error=RetryOK status=200\n",
                [(504, "TimeoutError", 42), (200, "RetryOK", 88)],
            ),
            (first + " " + first + "\n", [(504, "TimeoutError", 42), (504, "TimeoutError", 42)]),
        )
        for text, expected in cases:
            with self.subTest(text=text):
                outcome = _prepare(text + "\nstatus=503 error=ServiceUnavailable line=99\n")
                self.assertEqual(outcome.exit_code, 0)
                self.assertIsNotNone(outcome.snapshot)
                assert outcome.snapshot is not None
                rows = _rows(outcome.snapshot.payload_bytes)[1:]
                observed = [
                    (r["fields"].get("status"), r["fields"].get("error"), r["fields"].get("line"))
                    for r in rows
                ]
                self.assertEqual(observed, [*expected, (503, "ServiceUnavailable", 99)])
                self.assertEqual([r["record"] for r in rows], [1, 2, 3])
                self.assertEqual([r["kind"] for r in rows], ["terminal_line"] * 3)

    def test_ambiguous_asymmetric_and_interleaved_rows_review_without_export(self):
        cases = (
            "status=504 error=TimeoutError line=42 status=200\n",
            "status=504 status=200 error=TimeoutError line=42\n",
            "status=504 error=TimeoutError status=200 line=42 error=RetryOK line=88\n",
        )
        for text in cases:
            with self.subTest(text=text):
                outcome = _prepare(text)
                self.assertEqual(outcome.exit_code, 3)
                self.assertIsNone(outcome.snapshot)
                self.assertIn(
                    "ambiguous_same_line_diagnostics",
                    outcome.report.coverage.reason_codes,
                )

    def test_ambiguous_line_followed_by_normal_line_remains_review_not_false_fail(self):
        text = (
            "status=504 error=TimeoutError line=42 status=200\n"
            "status=503 error=ServiceUnavailable line=99\n"
        )
        outcome = _prepare(text)
        self.assertEqual(outcome.exit_code, 3)
        self.assertIsNone(outcome.snapshot)
        self.assertIn("ambiguous_same_line_diagnostics", outcome.report.coverage.reason_codes)

    def test_ansi_control_only_line_and_token_separator_keep_record_alignment(self):
        cases = (
            "\x1b[0m\nstatus=504 error=TimeoutError line=42\n",
            "status=504\x1b[0merror=TimeoutError line=42\n",
        )
        for text in cases:
            with self.subTest(text=repr(text)):
                source = _source(text)
                outcome = prepare_candidate([source], envelope_format=EnvelopeFormat.JSONL)
                self.assertEqual(outcome.exit_code, 0)
                assert outcome.snapshot is not None
                self.assertEqual(audit_candidate([source], outcome.snapshot.payload_bytes).exit_code, 0)

    def test_independent_audit_fails_deleted_mutated_or_reversed_same_line_groups(self):
        text = (
            "status=504 error=TimeoutError line=42 "
            "status=200 error=RetryOK line=88\n"
        )
        sources = [_source(text)]
        prepared = prepare_candidate(sources, envelope_format=EnvelopeFormat.JSONL)
        self.assertEqual(prepared.exit_code, 0)
        assert prepared.snapshot is not None
        payload = prepared.snapshot.payload_bytes
        self.assertEqual(audit_candidate(sources, payload).exit_code, 0)
        rows = _rows(payload)
        records = rows[1:]
        self.assertEqual(len(records), 2)

        mutations: dict[str, list[dict]] = {}
        mutations["delete_without_renumber"] = [rows[0], records[1]]
        renumbered = json.loads(json.dumps(records[1]))
        renumbered["record"] = 1
        mutations["delete_and_renumber"] = [rows[0], renumbered]

        changed_line = json.loads(json.dumps(records[0]))
        changed_line["fields"]["line"] = 88
        mutations["wrong_line"] = [rows[0], changed_line, records[1]]

        reversed_groups = [rows[0], records[1], records[0]]
        reversed_groups[1] = json.loads(json.dumps(reversed_groups[1]))
        reversed_groups[2] = json.loads(json.dumps(reversed_groups[2]))
        reversed_groups[1]["record"] = 1
        reversed_groups[2]["record"] = 2
        mutations["reversed_groups"] = reversed_groups

        for label, mutated_rows in mutations.items():
            with self.subTest(mutation=label):
                candidate = "".join(json.dumps(row, separators=(",", ":")) + "\n" for row in mutated_rows).encode()
                result = audit_candidate(sources, candidate)
                self.assertEqual(result.exit_code, 1, result.report.to_public_dict())

        fabricated = json.loads(json.dumps(records[1]))
        fabricated["record"] = 3
        fabricated["fields"] = {"status": 500, "error": "FakeError", "line": 1}
        with_extra = [*rows, fabricated]
        extra_candidate = "".join(
            json.dumps(row, separators=(",", ":")) + "\n" for row in with_extra
        ).encode()
        extra_result = audit_candidate(sources, extra_candidate)
        self.assertEqual(extra_result.exit_code, 1, extra_result.report.to_public_dict())

    def test_manually_removed_diagnostic_is_excluded_from_independent_scan(self):
        text = "status=504 error=TimeoutError line=42\n"
        line_start = text.index("line=42")
        source = _source(text)
        annotation = ManualAnnotation(
            location=Location(
                source=1,
                record=1,
                line=1,
                span=TextSpan(start=line_start, end=line_start + len("line=42")),
            ),
            action=PolicyAction.REMOVE,
            category=FindingCategory.UNCOVERED_TEXT,
        )
        outcome = prepare_candidate(
            [source],
            envelope_format=EnvelopeFormat.JSONL,
            manual_annotations=(annotation,),
        )
        self.assertEqual(outcome.exit_code, 0, outcome.report.to_public_dict())
        assert outcome.snapshot is not None
        records = _rows(outcome.snapshot.payload_bytes)[1:]
        self.assertEqual(records[0]["fields"], {"status": 504, "error": "TimeoutError"})

    def test_ambiguous_source_cannot_be_audited_as_only_the_later_status(self):
        ambiguous = _source("status=504 error=TimeoutError line=42 status=200\n")
        supported = _prepare("status=200 error=RetryOK line=88\n")
        self.assertEqual(supported.exit_code, 0)
        assert supported.snapshot is not None
        result = audit_candidate([ambiguous], supported.snapshot.payload_bytes)
        self.assertEqual(result.exit_code, 1, result.report.to_public_dict())

        header = {
            "format": "traceveil-share-v1",
            "version": 1,
            "profile": "terminal",
            "question": "",
            "synthetic_demo": False,
        }

        def singleton(record: int, fields: dict) -> dict:
            return {
                "source": 1,
                "record": record,
                "kind": "terminal_line",
                "fields": fields,
            }

        preserved_rows = [
            header,
            singleton(1, {"status": 504}),
            singleton(2, {"error": "TimeoutError"}),
            singleton(3, {"line": 42}),
            singleton(4, {"status": 200}),
        ]
        preserved = "".join(
            json.dumps(row, separators=(",", ":")) + "\n" for row in preserved_rows
        ).encode()
        self.assertEqual(audit_candidate([ambiguous], preserved).exit_code, 3)

        reordered_rows = [
            header,
            singleton(1, {"status": 504}),
            singleton(2, {"line": 42}),
            singleton(3, {"error": "TimeoutError"}),
            singleton(4, {"status": 200}),
        ]
        reordered = "".join(
            json.dumps(row, separators=(",", ":")) + "\n" for row in reordered_rows
        ).encode()
        self.assertEqual(audit_candidate([ambiguous], reordered).exit_code, 1)

    def test_two_physical_lines_remain_a_valid_adjacent_control(self):
        outcome = _prepare(
            "status=504 error=TimeoutError line=42\n"
            "status=200 error=RetryOK line=88\n"
        )
        self.assertEqual(outcome.exit_code, 0)
        assert outcome.snapshot is not None
        sources = [_source(
            "status=504 error=TimeoutError line=42\n"
            "status=200 error=RetryOK line=88\n"
        )]
        self.assertEqual(audit_candidate(sources, outcome.snapshot.payload_bytes).exit_code, 0)

    def test_subprocess_prepare_and_audit_use_final_jsonl_bytes_for_same_line_mutations(self):
        with tempfile.TemporaryDirectory(prefix="traceveil-v21-terminal-") as directory:
            work = Path(directory)
            source = work / "terminal.txt"
            candidate = work / "share.jsonl"
            source.write_text(
                "status=504 error=TimeoutError line=42 "
                "status=200 error=RetryOK line=88\n",
                encoding="utf-8",
                newline="",
            )
            env = dict(
                os.environ,
                PYTHONPATH=str(PROJECT / "src"),
                PYTHONDONTWRITEBYTECODE="1",
                PYTHONIOENCODING="utf-8",
            )

            def run(*args: str) -> subprocess.CompletedProcess[str]:
                return subprocess.run(
                    [sys.executable, "-m", "traceveil", *args],
                    cwd=work,
                    env=env,
                    capture_output=True,
                    text=True,
                    encoding="utf-8",
                    timeout=30,
                )

            prepared = run(
                "prepare",
                "--source",
                str(source),
                "--kind",
                "terminal-text",
                "--format",
                "jsonl",
                "--out",
                str(candidate),
            )
            self.assertEqual(prepared.returncode, 0, prepared.stderr)
            clean_bytes = candidate.read_bytes()
            clean_rows = _rows(clean_bytes)
            self.assertEqual(len(clean_rows[1:]), 2)
            self.assertEqual(
                [row["fields"]["status"] for row in clean_rows[1:]],
                [504, 200],
            )
            self.assertEqual(
                run(
                    "audit",
                    "--source",
                    str(source),
                    "--kind",
                    "terminal-text",
                    "--candidate",
                    str(candidate),
                    "--profile",
                    "terminal",
                ).returncode,
                0,
            )

            mutations: dict[str, list[dict]] = {
                "delete_without_renumber": [clean_rows[0], clean_rows[2]],
                "delete_and_renumber": [clean_rows[0], {**clean_rows[2], "record": 1}],
                "wrong_line": [
                    clean_rows[0],
                    {**clean_rows[1], "fields": {**clean_rows[1]["fields"], "line": 88}},
                    clean_rows[2],
                ],
                "reverse": [
                    clean_rows[0],
                    {**clean_rows[2], "record": 1},
                    {**clean_rows[1], "record": 2},
                ],
            }
            for label, rows in mutations.items():
                with self.subTest(mutation=label):
                    changed = work / f"{label}.jsonl"
                    changed.write_bytes(
                        "".join(
                            json.dumps(row, ensure_ascii=False, separators=(",", ":")) + "\n"
                            for row in rows
                        ).encode("utf-8")
                    )
                    audited = run(
                        "audit",
                        "--source",
                        str(source),
                        "--kind",
                        "terminal-text",
                        "--candidate",
                        str(changed),
                        "--profile",
                        "terminal",
                    )
                    self.assertEqual(audited.returncode, 1, audited.stdout + audited.stderr)

            ambiguous_source = work / "ambiguous.txt"
            ambiguous_source.write_text(
                "status=504 error=TimeoutError line=42 status=200\n",
                encoding="utf-8",
                newline="",
            )
            ambiguous_candidate = work / "only-200.jsonl"
            ambiguous_candidate.write_bytes(clean_bytes.splitlines(keepends=True)[0] + json.dumps(
                clean_rows[2], ensure_ascii=False, separators=(",", ":")
            ).encode("utf-8") + b"\n")
            audited_ambiguous = run(
                "audit",
                "--source",
                str(ambiguous_source),
                "--kind",
                "terminal-text",
                "--candidate",
                str(ambiguous_candidate),
                "--profile",
                "terminal",
            )
            self.assertEqual(audited_ambiguous.returncode, 1, audited_ambiguous.stdout + audited_ambiguous.stderr)


if __name__ == "__main__":
    unittest.main()
