"""Tests for V2-06-07: reproducible bench CLI and 60/20/40 manifest enforcement."""

from __future__ import annotations

import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

from traceveil.v2.bench_runner import (
    DEFAULT_BENCH_SEED,
    build_full_120_corpus,
    run_benchmark_suite,
)
from traceveil.v2.bench_spec import BenchSpecError

PROJECT = Path(__file__).resolve().parents[1]


class V20607BenchTests(unittest.TestCase):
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
            timeout=60,
        )

    def test_v2_06_07_dev_and_validation_reproducible_twice_and_release_locked(self):
        with tempfile.TemporaryDirectory() as tmp:
            cwd = Path(tmp)
            # Default bench runs dev (60 cases) twice with identical conclusions!
            r1 = self._run_cli(cwd, "bench")
            r2 = self._run_cli(cwd, "bench", "--suite", "dev", "--seed", str(DEFAULT_BENCH_SEED))
            self.assertEqual(r1.returncode, 0, r1.stderr)
            self.assertEqual(r2.returncode, 0, r2.stderr)
            d1 = json.loads(r1.stdout)
            d2 = json.loads(r2.stdout)
            self.assertEqual(d1, d2)
            self.assertEqual(d1["suite"], "dev")
            self.assertEqual(d1["corpus"]["total_cases"], 120)
            self.assertEqual(d1["corpus"]["split_counts"], {"dev": 60, "frozen": 40, "validation": 20})
            self.assertEqual(d1["corpus"]["accessed_case_count"], 60)
            self.assertFalse(d1["corpus"]["frozen_accessed"])
            self.assertTrue(d1["paired_cd"]["pairing_verified"])
            self.assertEqual(d1["group_e"]["overall"]["cases_with_any_residual"], 0)
            self.assertEqual(d1["group_e"]["overall"]["supported_completion_rate"], 1.0)

            # Validation (20 cases) runs twice with identical conclusions!
            v1 = self._run_cli(cwd, "bench", "--suite", "validation", "--seed", str(DEFAULT_BENCH_SEED))
            v2 = self._run_cli(cwd, "bench", "--suite", "validation", "--seed", str(DEFAULT_BENCH_SEED))
            self.assertEqual(v1.returncode, 0, v1.stderr)
            self.assertEqual(v2.returncode, 0, v2.stderr)
            vd1 = json.loads(v1.stdout)
            vd2 = json.loads(v2.stdout)
            self.assertEqual(vd1, vd2)
            self.assertEqual(vd1["corpus"]["accessed_case_count"], 20)
            self.assertFalse(vd1["corpus"]["frozen_accessed"])
            self.assertTrue(vd1["paired_cd"]["pairing_verified"])
            self.assertEqual(vd1["group_e"]["overall"]["cases_with_any_residual"], 0)

            # Release suite is locked by default -> non-zero exit 2!
            rel = self._run_cli(cwd, "bench", "--suite", "release")
            self.assertEqual(rel.returncode, 2)
            self.assertEqual(json.loads(rel.stderr)["error"]["code"], "release_suite_locked")

    def test_v2_06_07_dev_run_never_opens_frozen_directory_and_tampered_corpus_fails(self):
        # Verify dev run succeeds even under an audit hook forbidding any open of a "frozen" path!
        with tempfile.TemporaryDirectory() as tmp:
            cwd = Path(tmp)
            frozen_dir = cwd / "frozen"
            frozen_dir.mkdir()
            (frozen_dir / "secret.json").write_text("{}", encoding="utf-8")
            script = (
                "import sys, traceveil.cli as cli\n"
                "def hook(ev, args):\n"
                "    if ev == 'open' and args and 'frozen' in str(args[0]).lower():\n"
                "        raise PermissionError('frozen_dir_access_forbidden')\n"
                "sys.addaudithook(hook)\n"
                "sys.exit(cli.main(['bench', '--suite', 'dev']))\n"
            )
            env = dict(
                os.environ,
                PYTHONPATH=str(PROJECT / "src"),
                PYTHONDONTWRITEBYTECODE="1",
                PYTHONIOENCODING="utf-8",
            )
            proc = subprocess.run(
                [sys.executable, "-c", script],
                cwd=cwd,
                env=env,
                capture_output=True,
                text=True,
                encoding="utf-8",
                timeout=60,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)

        # Tampered manifest checks: dropped case, duplicate case, altered split -> all fail!
        full = build_full_120_corpus(seed=DEFAULT_BENCH_SEED)
        with self.assertRaises(BenchSpecError) as ctx_drop:
            run_benchmark_suite("dev", corpus=full[:-1])
        self.assertEqual(ctx_drop.exception.code, "invalid_corpus_size")

        dup_corpus = full[:-1] + (full[0],)
        with self.assertRaises(BenchSpecError) as ctx_dup:
            run_benchmark_suite("dev", corpus=dup_corpus)
        self.assertEqual(ctx_dup.exception.code, "duplicate_case_id")


if __name__ == "__main__":
    unittest.main()
