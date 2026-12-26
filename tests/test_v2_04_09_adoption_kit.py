"""Tests for V2-04-09: bilingual quickstart, 90s walkthrough, and anonymized reuse observation kit."""

from __future__ import annotations

import json
import os
import re
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

from tools.adoption_kit import (
    AdoptionObservationError,
    ObservationRecord,
    parse_observation_dict,
    summarize_reuse_observations,
)

PROJECT = Path(__file__).resolve().parents[1]
CASE504 = PROJECT / "src/traceveil/v2/data/case504"
DOCS_V2 = PROJECT / "docs/v2"


class V20409AdoptionKitTests(unittest.TestCase):
    def test_both_documented_tours_run_from_empty_folders(self):
        for lang, name in (("zh", "90s-walkthrough.zh-CN.md"), ("en", "quickstart.en.md")):
            with self.subTest(lang=lang), tempfile.TemporaryDirectory() as tmp:
                cwd = Path(tmp)
                text = (DOCS_V2 / name).read_text(encoding="utf-8")
                steps = re.findall(r"^```powershell\n(.*?)^```", text, re.M | re.S)
                self.assertEqual(len(steps), 2)
                raw = re.search(r"\$reply = @'\n(.+?)\n'@", steps[1], re.S)[1]
                self.assertIn("| 88 |", raw)
                self.assertIn("$reply.Replace('| 88 |', '| 42 |')", steps[1])
                commands = re.findall(r"(?:^|\| )python -m traceveil ([^\n]+)", "\n".join(steps), re.M)
                self.assertEqual(len(commands), 5)
                env = dict(os.environ, PYTHONPATH=str(PROJECT / "src"), PYTHONDONTWRITEBYTECODE="1", PYTHONUTF8="1")
                for i, (line, expected) in enumerate(zip(commands, (0, 0, 0, 1, 0), strict=True)):
                    reply = raw.replace("| 88 |", "| 42 |") if i == 4 else raw
                    proc = subprocess.run(
                        [sys.executable, "-m", "traceveil", *line.split()], cwd=cwd, env=env, capture_output=True,
                        input=(reply + "\r\n").encode() if i > 2 else b"", timeout=30,
                    )
                    self.assertEqual(proc.returncode, expected, (i, proc.stderr))
                    if i == 0:
                        continue
                    self.assertIn("--lang " + lang, line)
                    report = json.loads(proc.stdout)
                    self.assertTrue(report["synthetic_demo"])
                    self.assertEqual(report["exit_code"], expected)
                    if i == 1:
                        initial = (cwd / "sample.md").read_bytes()
                        self.assertTrue(initial.endswith(b"| S1#1 | S2#1 | `TimeoutError` | 42 |\n"))
                    elif i == 3:
                        self.assertEqual(report["reason"], "reply_fact_mismatch")
                        self.assertEqual(report["reply_line"], 3)
                        self.assertEqual(report["brief_reference"], "S1#1->S2#1")
                    elif i == 4:
                        self.assertEqual(report["reason"], "reply_verified")
                    self.assertEqual((cwd / "sample.md").read_bytes(), initial)
                    self.assertEqual(list(cwd.iterdir()), [cwd / "sample.md"])

    def test_v2_04_09_clean_temp_dir_replays_bilingual_commands_one_pass_and_one_blocked(self):
        # Verify bilingual docs exist, separate source vs installed paths, and reuse template is blank.
        en_doc = (DOCS_V2 / "quickstart.en.md").read_text(encoding="utf-8")
        zh_doc = (DOCS_V2 / "90s-walkthrough.zh-CN.md").read_text(encoding="utf-8")
        tpl_doc = (DOCS_V2 / "reuse-followup-template.zh-CN.md").read_text(encoding="utf-8")
        issue_doc = (DOCS_V2 / "issue-template-snippet.md").read_text(encoding="utf-8")

        self.assertIn("Source-Tree Path", en_doc)
        self.assertIn("Verified Installed Package Path", en_doc)
        self.assertIn("源码路径", zh_doc)
        self.assertIn("已验证安装路径", zh_doc)
        self.assertIn("待本人真实记录", tpl_doc)
        self.assertIn("Opt-In", issue_doc)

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

            def run_cmd(*args: str) -> subprocess.CompletedProcess[str]:
                return subprocess.run(
                    [sys.executable, "-m", "traceveil", *args],
                    cwd=cwd,
                    env=env,
                    capture_output=True,
                    text=True,
                    encoding="utf-8",
                    timeout=30,
                )

            # Step 1: demo -> 0
            self.assertEqual(run_cmd("demo").returncode, 0)
            # Step 2: prepare -> audit (SUCCESS -> 0)
            share_md = cwd / "share.md"
            self.assertEqual(
                run_cmd(
                    "prepare",
                    "--source",
                    "gateway.jsonl",
                    "--source",
                    "app.jsonl",
                    "--kind",
                    "request-jsonl",
                    "--format",
                    "markdown",
                    "--out",
                    "share.md",
                ).returncode,
                0,
            )
            self.assertEqual(
                run_cmd(
                    "audit",
                    "--source",
                    "gateway.jsonl",
                    "--source",
                    "app.jsonl",
                    "--kind",
                    "request-jsonl",
                    "--candidate",
                    "share.md",
                    "--profile",
                    "request",
                ).returncode,
                0,
            )
            # Step 3: mutate line 42 -> 88 -> audit (BLOCKED -> 1)
            mut_md = cwd / "share_mutated.md"
            mut_md.write_text(
                share_md.read_text(encoding="utf-8").replace('"line":42', '"line":88', 1),
                encoding="utf-8",
                newline="\n",
            )
            self.assertEqual(
                run_cmd(
                    "audit",
                    "--source",
                    "gateway.jsonl",
                    "--source",
                    "app.jsonl",
                    "--kind",
                    "request-jsonl",
                    "--candidate",
                    "share_mutated.md",
                    "--profile",
                    "request",
                ).returncode,
                1,
            )

    def test_v2_04_09_empty_data_claims_no_adoption_and_10_fictional_participants_yield_8_completed_3_reused_deduped(self):
        # 1. Empty observation list NEVER outputs pass rate or claims adoption!
        empty = summarize_reuse_observations(())
        self.assertEqual(empty["status"], "no_real_data")
        self.assertIsNone(empty["first_use_completion_rate"])
        self.assertIsNone(empty["reuse_rate_among_completed"])
        self.assertFalse(empty["adoption_claimed"])

        # 2. 10 fictional synthetic participants: 8 complete first_use, 3 reuse within 14d, plus duplicates!
        fictional: list[ObservationRecord] = []
        for idx in range(1, 11):
            pid = f"P{idx:02d}"
            fictional.append(ObservationRecord(pid, "install", True, synthetic_test=True))
            fictional.append(
                ObservationRecord(
                    pid,
                    "first_use",
                    succeeded=(idx <= 8),
                    friction_code=None if idx <= 8 else "uncovered_terminal_prose",
                    synthetic_test=True,
                )
            )
            if idx <= 3:
                fictional.append(
                    ObservationRecord(pid, "reuse_14d", True, day_offset=idx * 3, synthetic_test=True)
                )
        # Inject duplicate rows for P01 and P02 to test deduplication!
        fictional.append(ObservationRecord("P01", "first_use", True, synthetic_test=True))
        fictional.append(ObservationRecord("P02", "reuse_14d", True, day_offset=6, synthetic_test=True))

        # Default real-stats mode strictly EXCLUDES all synthetic_test records!
        real_summary = summarize_reuse_observations(fictional, allow_synthetic=False)
        self.assertEqual(real_summary["status"], "no_real_data")
        self.assertFalse(real_summary["adoption_claimed"])
        self.assertEqual(real_summary["excluded_synthetic_records"], len(fictional))

        # Explicit synthetic test aggregation verifies exact 10 participants, 8 completed, 3 reused, 2 duplicates ignored!
        synth_summary = summarize_reuse_observations(fictional, allow_synthetic=True)
        self.assertEqual(synth_summary["unique_participants"], 10)
        self.assertEqual(synth_summary["completed_first_use"], 8)
        self.assertEqual(synth_summary["reused_participants"], 3)
        self.assertEqual(synth_summary["duplicate_records_ignored"], 2)
        self.assertEqual(synth_summary["first_use_completion_rate"], 0.8)
        self.assertEqual(synth_summary["reuse_rate_among_completed"], 3 / 8)
        self.assertFalse(synth_summary["adoption_claimed"])

        # Reject any observation containing raw input or personal fields!
        with self.assertRaises(AdoptionObservationError) as ctx:
            parse_observation_dict(
                {"participant_id": "P01", "event_type": "first_use", "succeeded": True, "raw_input": "secret"}
            )
        self.assertEqual(ctx.exception.code, "forbidden_personal_or_input_field")


if __name__ == "__main__":
    unittest.main()
