"""Subprocess tests for V2-04-03's independent candidate audit CLI."""

import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest


PROJECT = Path(__file__).resolve().parents[1]
CASE = PROJECT / "src/traceveil/v2/data/case504"
RAW_SENTINELS = (
    "DEMO_ONLY_NOT_A_CREDENTIAL",
    "demo_user",
    "/home/demo_user/shop/client.py",
    "r-17",
    "AUDIT_PRIVATE_CANDIDATE_PATH",
    "AUDIT_PRIVATE_SOURCE_PATH",
)


def manual_candidate_bytes():
    """A supported candidate written directly, without calling prepare/render."""
    rows = (
        {
            "format": "traceveil-share-v1",
            "version": 1,
            "profile": "request",
            "question": "",
            "synthetic_demo": False,
        },
        {
            "source": 1,
            "record": 1,
            "kind": "request_gateway",
            "fields": {"request": "REQ_01", "status": 504, "authorization": "[REMOVED]"},
        },
        {
            "source": 1,
            "record": 2,
            "kind": "request_gateway",
            "fields": {"request": "REQ_02", "status": 200},
        },
        {
            "source": 2,
            "record": 1,
            "kind": "request_app",
            "fields": {
                "request": "REQ_01",
                "event": "TimeoutError",
                "line": 42,
                "file": "FILE_01",
                "file_id": "FILE_01",
            },
        },
        {
            "source": 2,
            "record": 2,
            "kind": "request_app",
            "fields": {"request": "REQ_02", "event": "RetryOK", "line": 88},
        },
    )
    return "".join(json.dumps(row, separators=(",", ":")) + "\n" for row in rows).encode("utf-8")


class AuditCommandTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.cwd = Path(temporary.name)
        self.environment = dict(
            os.environ,
            PYTHONPATH=str(PROJECT / "src"),
            PYTHONDONTWRITEBYTECODE="1",
            PYTHONIOENCODING="utf-8",
        )

    def run_cli(self, *args, input_bytes=None):
        return subprocess.run(
            [sys.executable, "-m", "traceveil", *map(str, args)],
            cwd=self.cwd,
            env=self.environment,
            input=input_bytes,
            capture_output=True,
            timeout=30,
        )

    def source_args(self, *paths):
        selected = paths or (CASE / "gateway.jsonl", CASE / "app.jsonl")
        args = []
        for path in selected:
            args.extend(("--source", path))
        args.append("--kind")
        args.append("request-jsonl")
        return args

    def assert_safe_output(self, result):
        combined = result.stdout + result.stderr
        for marker in (*RAW_SENTINELS, str(self.cwd), str(CASE)):
            self.assertNotIn(marker.encode("utf-8"), combined)

    def assert_report(self, result, expected_exit):
        self.assertEqual(result.returncode, expected_exit, result.stdout + result.stderr)
        self.assertEqual(result.stderr, b"")
        report = json.loads(result.stdout.decode("utf-8"))
        self.assertEqual(report["format"], "traceveil-v2-report-v1")
        self.assertEqual(report["mode"], "audit")
        self.assertEqual(report["exit_code"], expected_exit)
        self.assert_safe_output(result)
        return report

    def assert_error(self, result, expected_code):
        self.assertEqual(result.returncode, 2, result.stdout + result.stderr)
        self.assertEqual(result.stdout, b"")
        payload = json.loads(result.stderr.decode("utf-8"))
        self.assertEqual(payload, {"error": {"code": expected_code}})
        self.assert_safe_output(result)

    def test_handwritten_candidate_matches_prepare_export_and_needs_no_mapping(self):
        manual = self.cwd / "manual-candidate.jsonl"
        manual.write_bytes(manual_candidate_bytes())
        before = {path.name for path in self.cwd.iterdir()}

        handwritten = self.assert_report(
            self.run_cli(
                "audit",
                *self.source_args(),
                "--candidate",
                manual,
                "--profile",
                "request",
            ),
            0,
        )

        prepared_path = self.cwd / "prepared-candidate.md"
        prepare = self.run_cli(
            "prepare",
            *self.source_args(),
            "--format",
            "markdown",
            "--out",
            prepared_path,
        )
        self.assertEqual(prepare.returncode, 0, prepare.stdout + prepare.stderr)
        self.assert_safe_output(prepare)
        prepared = self.assert_report(
            self.run_cli(
                "audit",
                *self.source_args(),
                "--candidate",
                prepared_path,
                "--profile",
                "request",
            ),
            0,
        )

        self.assertEqual(handwritten["sections"], prepared["sections"])
        self.assertEqual(handwritten["metrics"], prepared["metrics"])
        self.assertEqual({path.name for path in self.cwd.iterdir()}, before | {prepared_path.name})

    def test_final_byte_mutations_and_unknown_third_party_text_have_expected_codes(self):
        clean = manual_candidate_bytes()
        mutations = (
            ("residual.jsonl", clean.replace(b'"authorization":"[REMOVED]"', b'"authorization":"DEMO_ONLY_NOT_A_CREDENTIAL"'), 1),
            ("dropped.jsonl", b"\n".join(line for line in clean.splitlines() if b'"source":2,"record":2' not in line) + b"\n", 3),
            ("wrong-line.jsonl", clean.replace(b'"line":42', b'"line":88'), 1),
            ("wrong-alias.jsonl", clean.replace(b'"request":"REQ_01"', b'"request":"REQ_OTHER"', 1), 1),
            ("unknown-version.jsonl", clean.replace(b'"version":1', b'"version":9', 1), 3),
            ("third-party.txt", b"A valid third-party report with no TraceVeil envelope.\n", 3),
        )
        for name, payload, expected in mutations:
            with self.subTest(name=name):
                candidate = self.cwd / name
                candidate.write_bytes(payload)
                report = self.assert_report(
                    self.run_cli("audit", *self.source_args(), "--candidate", candidate, "--profile", "request"),
                    expected,
                )
                self.assertEqual(report["exit_code"], expected)

    def test_bad_encoding_and_oversized_candidate_are_service_reports(self):
        invalid = self.cwd / "invalid-encoding.jsonl"
        invalid.write_bytes(b"\xff")
        invalid_report = self.assert_report(
            self.run_cli("audit", *self.source_args(), "--candidate", invalid),
            2,
        )
        self.assertIn("invalid_utf8", invalid_report["sections"]["coverage"]["reason_codes"])

        from traceveil.v2.contracts import MAX_CANDIDATE_BYTES

        oversized = self.cwd / "oversized.jsonl"
        oversized.write_bytes(b"x" * (MAX_CANDIDATE_BYTES + 1))
        oversized_report = self.assert_report(
            self.run_cli("audit", *self.source_args(), "--candidate", oversized),
            2,
        )
        self.assertIn("candidate_too_large", oversized_report["sections"]["coverage"]["reason_codes"])

    def test_missing_candidate_and_source_paths_use_fixed_errors_without_echo(self):
        missing_candidate = self.cwd / "AUDIT_PRIVATE_CANDIDATE_PATH_missing.jsonl"
        self.assert_error(
            self.run_cli("audit", *self.source_args(), "--candidate", missing_candidate),
            "candidate_read_error",
        )

        missing_source = self.cwd / "AUDIT_PRIVATE_SOURCE_PATH_missing.jsonl"
        self.assert_error(
            self.run_cli(
                "audit",
                "--source",
                missing_source,
                "--kind",
                "request-jsonl",
                "--candidate",
                self.cwd / "manual-candidate.jsonl",
            ),
            "source_read_error",
        )

    def test_single_candidate_and_profile_contract_and_kind_alignment(self):
        candidate = self.cwd / "manual.jsonl"
        candidate.write_bytes(manual_candidate_bytes())

        self.assert_error(
            self.run_cli("audit", *self.source_args(), "--candidate", candidate, "--candidate", candidate),
            "invalid_arguments",
        )
        self.assert_error(
            self.run_cli("audit", *self.source_args()),
            "invalid_arguments",
        )
        self.assertEqual(
            self.assert_report(
                self.run_cli("audit", *self.source_args(), "--candidate", candidate),
                0,
            )["profile"],
            "request",
        )
        self.assertEqual(
            self.assert_report(
                self.run_cli(
                    "audit",
                    "--source",
                    CASE / "gateway.jsonl",
                    "--source",
                    CASE / "app.jsonl",
                    "--kind",
                    "request-jsonl",
                    "--kind",
                    "request-jsonl",
                    "--candidate",
                    candidate,
                    "--profile",
                    "request",
                ),
                0,
            )["exit_code"],
            0,
        )
        self.assert_error(
            self.run_cli("audit", *self.source_args(), "--candidate", candidate, "--profile", "request", "--profile", "mixed"),
            "invalid_arguments",
        )
        self.assert_error(
            self.run_cli("audit", *self.source_args(), "--candidate", candidate, "--profile", "not-a-profile"),
            "invalid_arguments",
        )
        self.assert_error(
            self.run_cli("audit", "--source", CASE / "gateway.jsonl", "--source", CASE / "app.jsonl", "--kind", "request-jsonl", "--kind", "terminal-text", "--kind", "unknown", "--candidate", candidate),
            "invalid_arguments",
        )

    def test_candidate_can_use_stdin_but_cannot_share_stdin_with_source(self):
        candidate = manual_candidate_bytes()
        report = self.assert_report(
            self.run_cli(
                "audit",
                *self.source_args(),
                "--candidate",
                "-",
                "--profile",
                "request",
                input_bytes=candidate,
            ),
            0,
        )
        self.assertEqual(report["metrics"]["parsed_records"], 4)

        self.assert_error(
            self.run_cli(
                "audit",
                "--source",
                "-",
                "--kind",
                "request-jsonl",
                "--candidate",
                "-",
                input_bytes=b"synthetic input\n",
            ),
            "invalid_arguments",
        )

    def test_source_stdin_can_be_combined_with_file_candidate(self):
        gateway = (CASE / "gateway.jsonl").read_bytes()
        report = self.assert_report(
            self.run_cli(
                "audit",
                "--source",
                "-",
                "--source",
                CASE / "app.jsonl",
                "--kind",
                "request-jsonl",
                "--candidate",
                self._write_manual_candidate(),
                "--profile",
                "request",
                input_bytes=gateway,
            ),
            0,
        )
        self.assertEqual(report["metrics"]["source_count"], 2)

    def _write_manual_candidate(self):
        path = self.cwd / "manual-for-stdin-source.jsonl"
        path.write_bytes(manual_candidate_bytes())
        return path


if __name__ == "__main__":
    unittest.main()
