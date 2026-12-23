"""Scan command black-box tests use only temporary synthetic input."""

import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest


PROJECT = Path(__file__).resolve().parents[1]
PRIVATE = ("SCAN_PRIVATE_MARKER_4d2", "SCAN_KEY_MUST_NOT_ECHO", "Traceback")


class ScanCommandTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.cwd = Path(temporary.name)
        self.environment = dict(
            os.environ, PYTHONPATH=str(PROJECT / "src"),
            PYTHONDONTWRITEBYTECODE="1", PYTHONIOENCODING="utf-8",
        )

    def run_cli(self, *args, input_text=None):
        return subprocess.run(
            [sys.executable, "-m", "traceveil", *map(str, args)],
            cwd=self.cwd, env=self.environment, input=input_text,
            capture_output=True, text=True, encoding="utf-8", timeout=30,
        )

    def write(self, name, content):
        path = self.cwd / name
        path.write_text(content, encoding="utf-8", newline="")
        return path

    def assert_report(self, result, code):
        self.assertEqual(result.returncode, code, result.stdout + result.stderr)
        self.assertEqual(result.stderr, "")
        document = json.loads(result.stdout)
        self.assertEqual(document["format"], "traceveil-v2-report-v1")
        self.assertEqual(document["mode"], "scan")
        self.assertEqual(document["exit_code"], code)
        for value in PRIVATE:
            self.assertNotIn(value, result.stdout + result.stderr)
        return document

    def test_clean_terminal_file_returns_zero_with_json_summary_and_no_artifacts(self):
        source = self.write("clean-terminal.txt", "status=200 error=OK line=7\n")
        before = {p.name for p in self.cwd.iterdir()}
        report = self.assert_report(
            self.run_cli("scan", source, "--kind", "terminal-text"), 0,
        )
        self.assertEqual(report["sections"]["privacy"]["status"], "pass")
        self.assertEqual(report["sections"]["utility"]["status"], "pass")
        self.assertEqual(report["sections"]["coverage"]["status"], "pass")
        self.assertEqual({p.name for p in self.cwd.iterdir()}, before)

    def test_standard_input_is_bounded_ingested_and_scanned_without_artifacts(self):
        before = {p.name for p in self.cwd.iterdir()}
        report = self.assert_report(
            self.run_cli("scan", "-", "--kind", "terminal-text",
                         input_text="status=504 error=TimeoutError line=42\n"), 0,
        )
        self.assertEqual(report["metrics"]["source_count"], 1)
        self.assertEqual(report["metrics"]["parsed_records"], 1)
        self.assertEqual({p.name for p in self.cwd.iterdir()}, before)

    def test_confirmed_secret_returns_one_without_echo_or_share_file(self):
        source = self.write(
            "risk.txt",
            "status=500 error=Failure line=2 authorization=SCAN_KEY_MUST_NOT_ECHO\n",
        )
        before = {p.name for p in self.cwd.iterdir()}
        report = self.assert_report(self.run_cli("scan", source, "--kind", "terminal-text"), 1)
        self.assertEqual(report["sections"]["privacy"]["status"], "fail")
        self.assertIn("auth_header", {issue.get("category") for issue in report["issues"]})
        self.assertEqual({p.name for p in self.cwd.iterdir()}, before)

    def test_malformed_declared_jsonl_returns_two_with_safe_json_report(self):
        source = self.write("broken.jsonl", '{"request_id":"SCAN_PRIVATE_MARKER_4d2","status":BROKEN}\n')
        report = self.assert_report(self.run_cli("scan", source, "--kind", "request-jsonl"), 2)
        self.assertEqual(report["sections"]["utility"]["status"], "error")
        self.assertIn("invalid_json", {issue["code"] for issue in report["issues"]})

    def test_invalid_traceback_number_stays_an_error_in_coverage(self):
        self.environment["PYTHONINTMAXSTRDIGITS"] = "640"
        digits = "9" * 641
        payload = (
            "Traceback (most recent call last):\n"
            f'  File "app.py", line {digits}, in f\n'
            "ValueError: SCAN_PRIVATE_MARKER_4d2\n"
        )
        report = self.assert_report(
            self.run_cli("scan", "-", "--kind", "python-traceback", input_text=payload), 2,
        )
        coverage = report["sections"]["coverage"]
        self.assertEqual(coverage["status"], "error")
        self.assertIn("invalid_traceback_number", coverage["reason_codes"])
        issue = next(i for i in report["issues"] if i["code"] == "invalid_traceback_number")
        self.assertEqual((issue["source"], issue["line"]), (1, 2))
        self.assertNotIn(digits, json.dumps(report))

    def test_unsupported_format_returns_three_without_opening_or_echoing_path(self):
        absent = self.cwd / "SCAN_PRIVATE_MARKER_4d2" / "not-read.log"
        report = self.assert_report(self.run_cli("scan", absent, "--kind", "unknown-kind"), 3)
        self.assertEqual(report["sections"]["utility"]["status"], "review")
        self.assertIn("unsupported_input_kind", report["sections"]["utility"]["reason_codes"])
        self.assertFalse(absent.parent.exists())

    def test_unknown_terminal_text_returns_three_not_pass(self):
        source = self.write("unknown.txt", "arbitrary application output with no recognized diagnostics\n")
        report = self.assert_report(self.run_cli("scan", source, "--kind", "terminal-text"), 3)
        self.assertEqual(report["sections"]["coverage"]["status"], "review")
        self.assertGreater(report["metrics"]["uncovered_segments"], 0)

    def test_supported_jsonl_detects_sensitive_request_id_without_echo(self):
        source = self.write(
            "request.jsonl",
            '{"id":"UNTRUSTED","request_id":"SCAN_PRIVATE_MARKER_4d2","status":200}\n',
        )
        report = self.assert_report(self.run_cli("scan", source, "--kind", "request-jsonl"), 1)
        self.assertEqual(report["sections"]["privacy"]["status"], "fail")
        self.assertNotIn("UNTRUSTED", json.dumps(report))

    def test_missing_path_and_bad_arguments_return_two_without_path_echo(self):
        absent = self.cwd / "SCAN_PRIVATE_MARKER_4d2.jsonl"
        result = self.run_cli("scan", absent, "--kind", "request-jsonl")
        self.assertEqual(result.returncode, 2)
        self.assertEqual(json.loads(result.stderr)["error"]["code"], "source_read_error")
        self.assertNotIn(str(absent), result.stdout + result.stderr)
        self.assertEqual(self.run_cli("scan", "--kind", "terminal-text", "--bad").returncode, 2)

    def test_old_commands_and_demo_remain_available(self):
        version = self.run_cli("--version")
        self.assertEqual((version.returncode, version.stdout.strip()), (0, "traceveil 0.1.0"))
        demo = self.run_cli("demo", "--json")
        self.assertEqual(demo.returncode, 0, demo.stderr)
        self.assertEqual(json.loads(demo.stdout)["status"], "PASS")
        help_result = self.run_cli("verify", "--help")
        self.assertEqual(help_result.returncode, 0)


if __name__ == "__main__":
    unittest.main()
