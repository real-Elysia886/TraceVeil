from __future__ import annotations

import json
from contextlib import redirect_stdout
from io import StringIO
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

from traceveil.cli import main
from traceveil.v2 import disclosure, project


class V23DiscloseCliTests(unittest.TestCase):
    def _write_sources(self, root: Path) -> tuple[Path, Path]:
        gateway = root / "gateway.jsonl"
        app = root / "app.jsonl"
        gateway.write_text(
            '{"request_id":"req-a","status":504}\n'
            '{"request_id":"req-b","status":200}\n',
            encoding="utf-8",
        )
        app.write_text(
            '{"req":"req-a","event":"TimeoutError","line":42}\n'
            '{"req":"req-b","event":"OK","line":2}\n',
            encoding="utf-8",
        )
        return gateway, app

    def test_disclose_writes_only_after_independent_pass(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            gateway, app = self._write_sources(root)
            output = root / "witness.jsonl"
            stdout = StringIO()
            with redirect_stdout(stdout):
                code = main([
                    "disclose",
                    "--source", str(gateway),
                    "--source", str(app),
                    "--kind", "request-jsonl",
                    "--status", "504",
                    "--format", "jsonl",
                    "--out", str(output),
                ])
            report = json.loads(stdout.getvalue())
            self.assertEqual(code, 0, report)
            self.assertEqual(report["status"], "pass", report)
            self.assertEqual(report["expected_answer_count"], 1)
            self.assertTrue(output.is_file())
            rows = [json.loads(line) for line in output.read_text(encoding="utf-8").splitlines()]
            self.assertEqual(len(rows), 3)
            self.assertEqual(rows[1]["record"], 1)
            self.assertEqual(rows[2]["record"], 1)

    def test_disclose_reuses_generation_parse_but_audit_reparses_sources(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            gateway, app = self._write_sources(root)
            original_disclosure_adapter = disclosure.adapt_jsonl_source
            original_project_adapter = project.adapt_jsonl_source
            output = StringIO()
            with (
                patch.object(
                    disclosure,
                    "adapt_jsonl_source",
                    wraps=original_disclosure_adapter,
                ) as disclosure_adapter,
                patch.object(
                    project, "adapt_jsonl_source", wraps=original_project_adapter
                ) as project_adapter,
                redirect_stdout(output),
            ):
                code = main(
                    [
                        "disclose",
                        "--source", str(gateway),
                        "--source", str(app),
                        "--kind", "request-jsonl",
                        "--status", "504",
                        "--format", "jsonl",
                    ]
                )

            report = json.loads(output.getvalue())
            self.assertEqual(code, 0, report)
            self.assertEqual(disclosure_adapter.call_count, 4)
            self.assertEqual(project_adapter.call_count, 0)

    def test_disclose_review_never_creates_output(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            gateway, app = self._write_sources(root)
            output = root / "witness.jsonl"
            stdout = StringIO()
            with redirect_stdout(stdout):
                code = main([
                    "disclose",
                    "--source", str(gateway),
                    "--source", str(app),
                    "--kind", "request-jsonl",
                    "--status", "503",
                    "--format", "jsonl",
                    "--out", str(output),
                ])
            report = json.loads(stdout.getvalue())
            self.assertEqual(code, 3)
            self.assertEqual(report["status"], "review")
            self.assertFalse(output.exists())

    def test_disclose_markdown_writes_the_audited_candidate_bytes(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            gateway, app = self._write_sources(root)
            output = root / "witness.md"
            env = os.environ.copy()
            env["PYTHONPATH"] = str(Path(__file__).resolve().parents[1] / "src")
            completed = subprocess.run(
                [
                    sys.executable, "-m", "traceveil", "disclose",
                    "--source", str(gateway),
                    "--source", str(app),
                    "--kind", "request-jsonl",
                    "--status", "504",
                    "--format", "markdown",
                    "--out", str(output),
                ],
                cwd=root,
                env=env,
                capture_output=True,
                text=True,
                encoding="utf-8",
                check=False,
            )
            report = json.loads(completed.stdout)
            self.assertEqual(completed.returncode, 0, completed.stderr + completed.stdout)
            self.assertEqual(report["status"], "pass")
            self.assertEqual(report["candidate"]["envelope_format"], "markdown")
            payload = output.read_text(encoding="utf-8")
            self.assertTrue(payload.startswith("# TraceVeil Share ("))
            self.assertIn("```jsonl\n", payload)
            self.assertTrue(payload.endswith("```\n"))

    def test_disclose_audit_expectation_is_derived_from_cli_question(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            gateway, app = self._write_sources(root)
            output = root / "witness.jsonl"
            stdout = StringIO()
            with redirect_stdout(stdout):
                code = main([
                    "disclose",
                    "--source", str(gateway),
                    "--source", str(app),
                    "--kind", "request-jsonl",
                    "--status", "504",
                    "--question", "share [REDACTED] evidence",
                    "--format", "jsonl",
                    "--out", str(output),
                ])
            report = json.loads(stdout.getvalue())
            self.assertEqual(code, 0, report)
            self.assertEqual(report["status"], "pass")


if __name__ == "__main__":
    unittest.main()
