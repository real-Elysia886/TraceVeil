from __future__ import annotations

import json
from contextlib import redirect_stdout
from io import StringIO
from pathlib import Path
import tempfile
import unittest

from traceveil.cli import main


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


if __name__ == "__main__":
    unittest.main()
