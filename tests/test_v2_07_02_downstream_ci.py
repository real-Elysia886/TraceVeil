"""Tests for V2-07-02: downstream CI exit-code gate and 10-minute classroom lab."""

from __future__ import annotations

import importlib.util
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

PROJECT = Path(__file__).resolve().parents[1]
GATE_PY = PROJECT / "examples/downstream_ci/ci_gate.py"
SNIPPET_YML = PROJECT / "examples/downstream_ci/downstream-ci-snippet.yml"
LAB_DOC = PROJECT / "docs/v2/classroom-10min-lab.zh-CN.md"
RECEIPT_DOC = PROJECT / "docs/v2/reproduction-receipt-template.zh-CN.md"
CASE504 = PROJECT / "src/traceveil/v2/data/case504"


def _load_gate():
    spec = importlib.util.spec_from_file_location("ci_gate_mod", GATE_PY)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class V20702DownstreamCITests(unittest.TestCase):
    def test_v2_07_02_exit_code_injection_0_1_2_3_only_zero_enters_downstream_export(self):
        gate = _load_gate()
        for code in (0, 1, 2, 3):
            with self.subTest(injected_exit=code):
                exported_calls = 0

                def _export():
                    nonlocal exported_calls
                    exported_calls += 1

                res = gate.run_downstream_gate(
                    ["audit"],
                    export_action=_export,
                    audit_runner=lambda _args, c=code: c,
                )
                self.assertEqual(res["audit_exit_code"], code)
                self.assertEqual(res["external_platform_run"], "unverified")
                self.assertEqual(res["external_reproduction_count"], "unknown")
                if code == 0:
                    self.assertTrue(res["exported"])
                    self.assertEqual(exported_calls, 1)
                else:
                    self.assertFalse(res["exported"])
                    self.assertEqual(exported_calls, 0)

    def test_v2_07_02_classroom_lab_commands_execute_line_by_line_with_expected_0_0_1_2_3_exits(self):
        self.assertIn("contents: read", SNIPPET_YML.read_text(encoding="utf-8"))
        self.assertIn("unverified", LAB_DOC.read_text(encoding="utf-8"))
        self.assertIn("待外部复现人如实填写", RECEIPT_DOC.read_text(encoding="utf-8"))

        with tempfile.TemporaryDirectory() as tmp:
            cwd = Path(tmp)
            env = dict(
                os.environ,
                PYTHONPATH=str(PROJECT / "src"),
                PYTHONDONTWRITEBYTECODE="1",
                PYTHONIOENCODING="utf-8",
            )
            gw = cwd / "gateway.jsonl"
            app = cwd / "app.jsonl"
            gw.write_bytes((CASE504 / "gateway.jsonl").read_bytes())
            app.write_bytes((CASE504 / "app.jsonl").read_bytes())

            def run_tv(*args: str) -> subprocess.CompletedProcess[str]:
                return subprocess.run(
                    [sys.executable, "-m", "traceveil", *args],
                    cwd=cwd,
                    env=env,
                    capture_output=True,
                    text=True,
                    encoding="utf-8",
                    timeout=30,
                )

            def run_gate(cand: Path, marker: Path) -> subprocess.CompletedProcess[str]:
                return subprocess.run(
                    [
                        sys.executable,
                        str(GATE_PY),
                        "--source",
                        str(gw),
                        "--source",
                        str(app),
                        "--kind",
                        "request-jsonl",
                        "--candidate",
                        str(cand),
                        "--profile",
                        "request",
                        "--export-marker",
                        str(marker),
                    ],
                    cwd=cwd,
                    env=env,
                    capture_output=True,
                    text=True,
                    encoding="utf-8",
                    timeout=30,
                )

            # Step 1: demo -> 0
            self.assertEqual(run_tv("demo").returncode, 0)

            # Step 2: prepare -> gate audit (0 -> marker CREATED!)
            share_md = cwd / "share.md"
            self.assertEqual(
                run_tv(
                    "prepare",
                    "--source",
                    str(gw),
                    "--source",
                    str(app),
                    "--kind",
                    "request-jsonl",
                    "--format",
                    "markdown",
                    "--out",
                    str(share_md),
                ).returncode,
                0,
            )
            m0 = cwd / "m0.ok"
            self.assertEqual(run_gate(share_md, m0).returncode, 0)
            self.assertTrue(m0.exists())

            clean = share_md.read_text(encoding="utf-8")

            # Step 3: mutate line 42 -> 88 (1 -> marker NOT created!)
            bad_line = cwd / "share_bad_line.md"
            bad_line.write_text(clean.replace('"line":42', '"line":88', 1), encoding="utf-8", newline="\n")
            m1 = cwd / "m1.ok"
            self.assertEqual(run_gate(bad_line, m1).returncode, 1)
            self.assertFalse(m1.exists())

            # Step 4: invalid UTF-8 (2 -> marker NOT created!)
            bad_utf8 = cwd / "bad_utf8.md"
            bad_utf8.write_bytes(b"\xff\xfe")
            m2 = cwd / "m2.ok"
            self.assertEqual(run_gate(bad_utf8, m2).returncode, 2)
            self.assertFalse(m2.exists())

            # Step 5: dropped A1 (3 -> marker NOT created!)
            dropped = cwd / "share_dropped.md"
            dropped.write_text(
                "".join(ln for ln in clean.splitlines(keepends=True) if '"source":2,"record":1' not in ln),
                encoding="utf-8",
                newline="\n",
            )
            m3 = cwd / "m3.ok"
            self.assertEqual(run_gate(dropped, m3).returncode, 3)
            self.assertFalse(m3.exists())


if __name__ == "__main__":
    unittest.main()
