"""Exercise real CLI exits and malformed-input privacy boundaries."""

import json
from contextlib import redirect_stderr, redirect_stdout
from io import StringIO
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

from traceveil.cli import main


PROJECT = Path(__file__).resolve().parents[1]


class CommandLineTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.schema = self.root / "schema.json"
        self.schema.write_text(json.dumps({
            "version": 1,
            "namespaces": {"host": {"fields": ["host"]}},
            "preserve_fields": ["event_id"],
            "scan_text_fields": ["message"],
        }), encoding="utf-8")
        self.before = self.root / "before.jsonl"
        self.after = self.root / "after.jsonl"
        self.before.write_text('{"host":"sensitive-host.example","event_id":1,"message":"ordinary event"}\n', encoding="utf-8")
        self.after.write_text('{"host":"host-token","event_id":1,"message":"ordinary event"}\n', encoding="utf-8")

    def run_cli(self, *args):
        environment = os.environ.copy()
        environment["PYTHONPATH"] = str(PROJECT / "src")
        return subprocess.run(
            [sys.executable, "-m", "traceveil", *map(str, args)],
            cwd=PROJECT, env=environment, capture_output=True, text=True, encoding="utf-8", timeout=20,
        )

    def verify_command(self, *extra):
        return self.run_cli("verify", self.before, self.after, "--schema", self.schema, *extra)

    def test_prepare_and_audit_validate_the_same_queries_before_reading_sources(self):
        commands = (["prepare"], ["audit", "--candidate", "DO_NOT_READ"])
        cases = (
            (["--status", "100", "--status", "100"], "invalid_status_filter"),
            (["--query", "http_status"], "invalid_status_filter"),
            (["--status", "600"], "invalid_status_filter"),
            (["--allow-module", "bad-name"], "invalid_allowed_modules"),
            (["--query", "default", "--status", "404"], "incompatible_query_fields"),
            (["--allow-module", "pkg"], "incompatible_query_fields"),
            (["--kind", "python-traceback"], "invalid_arguments"),
        )
        for command in commands:
            for flags, code in cases:
                with self.subTest(command=command[0], flags=flags):
                    args = [*command, "--source", "DO_NOT_READ", "--kind", "request-jsonl", *flags]
                    stdout, stderr = StringIO(), StringIO()
                    with redirect_stdout(stdout), redirect_stderr(stderr):
                        self.assertEqual(main(args), 2)
                    self.assertEqual(stdout.getvalue(), "")
                    self.assertEqual(json.loads(stderr.getvalue()), {"error": {"code": code}})

    def test_bare_status_round_trips_with_hyphen_and_underscore_kind_spellings(self):
        self.before.write_text('{"request_id":"req-a","status":502}\n', encoding="utf-8")
        self.after.write_text('{"req":"req-a","event":"Timeout","line":8}\n', encoding="utf-8")
        paths = ["--source", self.before, "--source", self.after]
        candidate = self.root / "candidate.jsonl"
        prepared = self.run_cli(
            "prepare", *paths, "--kind", "request_jsonl", "--status", 502,
            "--format", "jsonl", "--out", candidate,
        )
        self.assertEqual(prepared.returncode, 0, prepared.stderr)
        audited = self.run_cli(
            "audit", *paths, "--kind", "request-jsonl", "--kind", "request_jsonl",
            "--candidate", candidate, "--status", 502,
        )
        self.assertEqual(audited.returncode, 0, audited.stderr)
        summary = json.loads(prepared.stdout)["query_summary"]
        self.assertEqual((summary["status"], summary["matched_count"]), (502, 1))
        self.assertEqual(json.loads(audited.stdout)["query_summary"], summary)

    def test_pass_emits_machine_readable_report_and_exit_zero(self):
        result = self.verify_command()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(json.loads(result.stdout)["status"], "PASS")

    def test_failing_verification_returns_one_without_raw_values(self):
        self.after.write_bytes(self.before.read_bytes())
        result = self.verify_command()
        self.assertEqual(result.returncode, 1, result.stderr)
        self.assertEqual(json.loads(result.stdout)["status"], "FAIL")
        self.assertNotIn("sensitive-host.example", result.stdout + result.stderr)

    def test_report_file_contains_audit_json(self):
        report = self.root / "report.json"
        result = self.verify_command("--report", report)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(json.loads(report.read_text(encoding="utf-8"))["status"], "PASS")

    def test_transform_is_usable_without_installation(self):
        output = self.root / "transformed.jsonl"
        key = self.root / "key.bin"
        key.write_bytes(b"test-only-key-with-at-least-32bytes")
        result = self.run_cli("transform", self.before, "--schema", self.schema, "--output", output, "--key-file", key)
        self.assertEqual(result.returncode, 0, result.stderr)
        transformed = json.loads(output.read_text(encoding="utf-8"))
        self.assertNotEqual(transformed["host"], "sensitive-host.example")
        self.assertEqual(transformed["event_id"], 1)
        verified = self.run_cli("verify", self.before, output, "--schema", self.schema)
        self.assertEqual(verified.returncode, 0, verified.stderr)

    def test_malformed_jsonl_inputs_return_two_without_echo(self):
        invalid_documents = [
            b'{"host":"sensitive-host.example", BROKEN}\n',
            b'{"host":"sensitive-host.example","host":"other"}\n',
            b'{"host":NaN}\n',
            b'{"host":Infinity}\n',
            b'["sensitive-host.example"]\n',
            b'"sensitive-host.example"\n',
            b'{"host":"sensitive-host.example\xff"}\n',
        ]
        for document in invalid_documents:
            with self.subTest(document=document):
                self.before.write_bytes(document)
                result = self.verify_command()
                self.assertEqual(result.returncode, 2, result.stdout + result.stderr)
                self.assertNotIn("sensitive-host.example", result.stdout + result.stderr)
                self.assertNotIn("Traceback", result.stdout + result.stderr)

    def test_invalid_schema_returns_two_without_echo(self):
        self.schema.write_text('{"version":1,"namespaces":"sensitive-schema-content"}', encoding="utf-8")
        result = self.verify_command()
        self.assertEqual(result.returncode, 2, result.stdout + result.stderr)
        self.assertNotIn("sensitive-schema-content", result.stdout + result.stderr)
        self.assertNotIn("Traceback", result.stdout + result.stderr)

    def test_wrong_entity_type_returns_two_without_echo(self):
        for value in (True, 1.5, ["sensitive-host.example"], {"nested": "sensitive-host.example"}):
            with self.subTest(value=value):
                self.before.write_text(json.dumps({"host": value, "event_id": 1}), encoding="utf-8")
                result = self.verify_command()
                self.assertEqual(result.returncode, 2, result.stdout + result.stderr)
                self.assertNotIn("sensitive-host.example", result.stdout + result.stderr)
                self.assertNotIn("Traceback", result.stdout + result.stderr)

    def test_invalid_max_issues_returns_two(self):
        result = self.verify_command("--max-issues", "-1")
        self.assertEqual(result.returncode, 2, result.stdout + result.stderr)

    def test_transform_does_not_overwrite_existing_output(self):
        existing = self.after.read_bytes()
        result = self.run_cli("transform", self.before, "--schema", self.schema, "--output", self.after)
        self.assertEqual(result.returncode, 2, result.stdout + result.stderr)
        self.assertEqual(self.after.read_bytes(), existing)

    def test_transform_cannot_overwrite_its_input(self):
        existing = self.before.read_bytes()
        result = self.run_cli("transform", self.before, "--schema", self.schema, "--output", self.before)
        self.assertEqual(result.returncode, 2, result.stdout + result.stderr)
        self.assertEqual(self.before.read_bytes(), existing)

    def test_report_cannot_overwrite_source(self):
        existing = self.before.read_bytes()
        result = self.verify_command("--report", self.before)
        self.assertEqual(result.returncode, 2, result.stdout + result.stderr)
        self.assertEqual(self.before.read_bytes(), existing)

    def test_report_does_not_overwrite_existing_file(self):
        report = self.root / "report.json"
        report.write_text("keep this evidence", encoding="utf-8")
        result = self.verify_command("--report", report)
        self.assertEqual(result.returncode, 2, result.stdout + result.stderr)
        self.assertEqual(report.read_text(encoding="utf-8"), "keep this evidence")


if __name__ == "__main__":
    unittest.main()
