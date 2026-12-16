"""Tests for V2-07-01: standalone maintainer integration example."""

from __future__ import annotations

import json
from pathlib import Path
import shutil
import tempfile
import unittest

from traceveil.v2.offline_audit import run_isolated_python_check
from traceveil.v2.report_contract import validate_v2_report

PROJECT = Path(__file__).resolve().parents[1]
PROJECT_SRC = PROJECT / "src"
EXAMPLE_DIR = PROJECT / "examples/maintainer_integration"
CASE504 = PROJECT / "src/traceveil/v2/data/case504"

DECOY = "NEIGHBOR_PRIVATE_DECOY_701.log"
DECOY_SECRET = "SYNTH_NEIGHBOR_SECRET_701"
SENTINELS = (
    "DEMO_ONLY_NOT_A_CREDENTIAL",
    "demo_user",
    "r-17",
    DECOY_SECRET,
    DECOY,
)


class V20701MaintainerIntegrationTests(unittest.TestCase):
    def test_v2_07_01_external_dir_with_spaces_repeat_cancel_disable_review_and_tamper_offline(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            # External project directory whose path explicitly contains spaces!
            ext_proj = root / "external proj with spaces"
            home = root / "isolated home"
            ext_proj.mkdir()
            home.mkdir()
            shutil.copytree(EXAMPLE_DIR, ext_proj / "helper")
            helper_py = ext_proj / "helper" / "prepare_bug_report.py"

            logs_dir = ext_proj / "my error logs"
            logs_dir.mkdir()
            gw = logs_dir / "gate way.jsonl"
            app = logs_dir / "app log.jsonl"
            gw.write_bytes((CASE504 / "gateway.jsonl").read_bytes())
            app.write_bytes((CASE504 / "app.jsonl").read_bytes())
            # Neighboring unselected decoy file!
            (logs_dir / DECOY).write_text(f"secret={DECOY_SECRET}\n", encoding="utf-8")
            (ext_proj / DECOY).write_text(f"secret={DECOY_SECRET}\n", encoding="utf-8")

            note_out = ext_proj / "bug note.md"

            # 1. Normal sample with spaces in paths -> exit 0, note created, zero network/decoy/leaks!
            res_ok = run_isolated_python_check(
                "maintainer_normal",
                [
                    str(helper_py),
                    "--source",
                    str(gw),
                    "--source",
                    str(app),
                    "--kind",
                    "request-jsonl",
                    "--profile",
                    "request",
                    "--out",
                    str(note_out),
                ],
                project_src=PROJECT_SRC,
                cwd=ext_proj,
                home=home,
                sentinels=SENTINELS,
                decoy_name=DECOY,
                allowed_new_cwd_files=("bug note.md",),
                expected_exit_codes=(0,),
            )
            self.assertTrue(res_ok.passed, res_ok.to_public_dict())
            self.assertTrue(note_out.exists())
            first_bytes = note_out.read_bytes()
            self.assertIn(b"# TraceVeil Share (traceveil-share-v1)", first_bytes)

            # 2. Repeat run to the same output path -> refuses overwrite (exit 2), bytes unchanged!
            res_repeat = run_isolated_python_check(
                "maintainer_repeat",
                [
                    str(helper_py),
                    "--source",
                    str(gw),
                    "--source",
                    str(app),
                    "--kind",
                    "request-jsonl",
                    "--out",
                    str(note_out),
                ],
                project_src=PROJECT_SRC,
                cwd=ext_proj,
                home=home,
                sentinels=SENTINELS,
                decoy_name=DECOY,
                expected_exit_codes=(2,),
            )
            self.assertTrue(res_repeat.passed, res_repeat.to_public_dict())
            self.assertEqual(note_out.read_bytes(), first_bytes)

            # 3. User cancel -> exit 0, ZERO new files!
            res_cancel = run_isolated_python_check(
                "maintainer_cancel",
                [
                    str(helper_py),
                    "--source",
                    str(gw),
                    "--source",
                    str(app),
                    "--out",
                    str(ext_proj / "cancelled note.md"),
                    "--cancel",
                ],
                project_src=PROJECT_SRC,
                cwd=ext_proj,
                home=home,
                sentinels=SENTINELS,
                decoy_name=DECOY,
                expected_exit_codes=(0,),
            )
            self.assertTrue(res_cancel.passed, res_cancel.to_public_dict())

            # 4. Disabled mode -> exit 0, ZERO new files!
            res_disabled = run_isolated_python_check(
                "maintainer_disabled",
                [str(helper_py), "--disabled"],
                project_src=PROJECT_SRC,
                cwd=ext_proj,
                home=home,
                sentinels=SENTINELS,
                decoy_name=DECOY,
                expected_exit_codes=(0,),
            )
            self.assertTrue(res_disabled.passed, res_disabled.to_public_dict())

            # 5. Uncovered/review input -> exit 3, NO submittable note created!
            unk = logs_dir / "unknown text.txt"
            unk.write_text("SYNTH_UNKNOWN_ISSUE_PROSE\n", encoding="utf-8")
            res_rev = run_isolated_python_check(
                "maintainer_review",
                [
                    str(helper_py),
                    "--source",
                    str(unk),
                    "--kind",
                    "terminal-text",
                    "--profile",
                    "terminal",
                    "--out",
                    str(ext_proj / "should not exist.md"),
                ],
                project_src=PROJECT_SRC,
                cwd=ext_proj,
                home=home,
                sentinels=(*SENTINELS, "SYNTH_UNKNOWN_ISSUE_PROSE"),
                decoy_name=DECOY,
                expected_exit_codes=(3,),
            )
            self.assertTrue(res_rev.passed, res_rev.to_public_dict())

            # 6. Tampered candidate -> exit 1!
            tampered = ext_proj / "tampered.md"
            raw_share = first_bytes.decode("utf-8").split("# TraceVeil Share", 1)[1]
            tampered.write_text(
                ("# TraceVeil Share" + raw_share).replace('"line":42', '"line":88', 1),
                encoding="utf-8",
                newline="\n",
            )
            res_tamper = run_isolated_python_check(
                "maintainer_tampered",
                [
                    str(helper_py),
                    "--source",
                    str(gw),
                    "--source",
                    str(app),
                    "--kind",
                    "request-jsonl",
                    "--candidate",
                    str(tampered),
                    "--profile",
                    "request",
                ],
                project_src=PROJECT_SRC,
                cwd=ext_proj,
                home=home,
                sentinels=SENTINELS,
                decoy_name=DECOY,
                expected_exit_codes=(1,),
            )
            self.assertTrue(res_tamper.passed, res_tamper.to_public_dict())


if __name__ == "__main__":
    unittest.main()
