"""Tests for V2-08-01: explicit release-manifest gated frozen benchmark entry."""

from __future__ import annotations

import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

from traceveil.v2.bench_spec import BENCH_MANIFEST_VERSION
from traceveil.v2.release_bench import (
    compute_file_sha256,
    compute_release_content_digests,
    release_policy_config,
    _load_frozen_suite_cases,
)

PROJECT = Path(__file__).resolve().parents[1]


def _write_mock_frozen_suite(suite_path: Path) -> str:
    gw = '{"request_id":"mock-f-1","status":504,"authorization":"SYNTH_MOCK_FROZEN_CRED"}\n'
    app = '{"req":"mock-f-1","event":"TimeoutError","line":42}\n'
    s = gw.index("SYNTH_MOCK_FROZEN_CRED")
    payload = {
        "suite": "mock_frozen_only",
        "is_mock_suite": True,
        "cases": [
            {
                "case_id": "mock_frozen_001",
                "family_id": "mock_frozen_req",
                "split": "frozen",
                "category": "request",
                "version": BENCH_MANIFEST_VERSION,
                "seed": 1,
                "sources": [gw, app],
                "sensitive_spans": [
                    {"source": 1, "start": s, "end": s + len("SYNTH_MOCK_FROZEN_CRED"), "category": "credential"}
                ],
                "preserved_fields": ["status", "event", "line"],
                "applicable_queries": ["request_504"],
                "expected_answers": [["G1", "A1", "TimeoutError", 42]],
                "expected_exit_code": 0,
                "synthetic": True,
            }
        ],
    }
    suite_path.write_text(json.dumps(payload, indent=2), encoding="utf-8", newline="\n")
    return compute_file_sha256(suite_path)


class V20801ReleaseBenchTests(unittest.TestCase):
    def _run_cli(self, cwd: Path, *args: str) -> subprocess.CompletedProcess[str]:
        env = dict(
            os.environ,
            PYTHONPATH=str(PROJECT / "src"),
            PYTHONDONTWRITEBYTECODE="1",
            PYTHONIOENCODING="utf-8",
        )
        return subprocess.run(
            [sys.executable, "-m", "traceveil", *args],
            cwd=cwd,
            env=env,
            capture_output=True,
            text=True,
            encoding="utf-8",
            timeout=30,
        )

    def test_v2_08_01_missing_manifest_tampered_fingerprint_duplicate_version_and_valid_mock_run(self):
        with tempfile.TemporaryDirectory() as tmp:
            cwd = Path(tmp)
            suite_file = cwd / "mock_frozen_suite.json"
            fp = _write_mock_frozen_suite(suite_file)
            candidate_file = cwd / "candidate.bin"
            candidate_file.write_bytes(b"synthetic candidate fixture v1\n")
            content_digests = compute_release_content_digests(
                _load_frozen_suite_cases(suite_file),
                policy_id="v2-default",
                candidate_files=(candidate_file.name,),
                base_dir=cwd,
            )
            hist_dir = cwd / "history"
            manifest_file = cwd / "release_manifest.json"

            # 1. Missing --release-manifest -> rejected (exit 2, release_suite_locked)!
            r_missing = self._run_cli(cwd, "bench", "--suite", "release")
            self.assertEqual(r_missing.returncode, 2)
            self.assertEqual(json.loads(r_missing.stderr)["error"]["code"], "release_suite_locked")

            # 2. Tampered fingerprint -> rejected (exit 2, suite_fingerprint_mismatch)!
            manifest_data = {
                "manifest_version": 2,
                "candidate_version": "0.1.0-rc1",
                "policy_id": "v2-default",
                "policy_config": release_policy_config("v2-default"),
                "suite_path": suite_file.name,
                "suite_fingerprint": "0" * 64,
                "environment": "windows-py313-mock",
                "owner_approved": True,
                "is_mock_suite": True,
                "candidate_files": [candidate_file.name],
                **content_digests,
            }
            manifest_file.write_text(json.dumps(manifest_data), encoding="utf-8")
            r_tamper = self._run_cli(
                cwd,
                "bench",
                "--suite",
                "release",
                "--release-manifest",
                str(manifest_file),
                "--history-dir",
                str(hist_dir),
            )
            self.assertEqual(r_tamper.returncode, 2)
            self.assertEqual(json.loads(r_tamper.stderr)["error"]["code"], "suite_fingerprint_mismatch")

            # 3. Valid mock manifest -> runs cleanly, records non-overwriting history!
            manifest_data["suite_fingerprint"] = fp
            manifest_file.write_text(json.dumps(manifest_data), encoding="utf-8")
            r_ok = self._run_cli(
                cwd,
                "bench",
                "--suite",
                "release",
                "--release-manifest",
                str(manifest_file),
                "--history-dir",
                str(hist_dir),
            )
            self.assertEqual(r_ok.returncode, 0, r_ok.stderr)
            out = json.loads(r_ok.stdout)
            self.assertTrue(out["is_mock_suite"])
            self.assertFalse(out["official_frozen_evidence"])
            self.assertEqual(out["evidence_tier"], "mock_mechanism_only")
            self.assertEqual(out["run_status"], "completed")
            self.assertEqual(out["candidate_version"], "0.1.0-rc1")
            self.assertEqual(out["group_e"]["overall"]["cases_with_any_residual"], 0)
            hist_file = hist_dir / "release-0.1.0-rc1.json"
            self.assertTrue(hist_file.exists())
            hist_bytes = hist_file.read_bytes()

            # 4. Repeating the exact same candidate_version MUST NOT overwrite history (exit 2)!
            r_dup = self._run_cli(
                cwd,
                "bench",
                "--suite",
                "release",
                "--release-manifest",
                str(manifest_file),
                "--history-dir",
                str(hist_dir),
            )
            self.assertEqual(r_dup.returncode, 2)
            self.assertEqual(json.loads(r_dup.stderr)["error"]["code"], "release_version_already_recorded")
            self.assertEqual(hist_file.read_bytes(), hist_bytes)

            # 5. Ordinary dev run records opened files and NEVER touches mock_frozen_suite.json!
            opened_log = cwd / "opened.txt"
            probe = (
                "import sys, traceveil.cli as cli\n"
                f"log = open({str(opened_log)!r}, 'w', encoding='utf-8')\n"
                "def hook(ev, args):\n"
                "    if ev == 'open' and args: log.write(str(args[0]) + '\\n')\n"
                "sys.addaudithook(hook)\n"
                "rc = cli.main(['bench', '--suite', 'dev'])\n"
                "log.close()\n"
                "sys.exit(rc)\n"
            )
            env = dict(os.environ, PYTHONPATH=str(PROJECT / "src"), PYTHONDONTWRITEBYTECODE="1")
            dev_proc = subprocess.run([sys.executable, "-c", probe], cwd=cwd, env=env, capture_output=True, timeout=30)
            self.assertEqual(dev_proc.returncode, 0)
            opened_text = opened_log.read_text(encoding="utf-8")
            self.assertNotIn("mock_frozen_suite.json", opened_text)


if __name__ == "__main__":
    unittest.main()
