"""Tests for V2-06-02: 60 terminal & insufficient-evidence cases + full 120-case manifest check."""

from __future__ import annotations

from collections import Counter
import os
from pathlib import Path
import subprocess
import sys
import unittest

from traceveil.v2.bench_families_core import generate_request_and_traceback_families
from traceveil.v2.bench_families_extra import (
    CASE_VERDICT_REASONS,
    EXTRA_FAMILY_IDS,
    generate_terminal_and_insufficient_families,
    oracle_jsonl_evidence_verdict,
)
from traceveil.v2.bench_spec import (
    BenchmarkManifest,
    default_bench_manifest,
    validate_manifest,
)

PROJECT = Path(__file__).resolve().parents[1]


class V20602FamiliesExtraTests(unittest.TestCase):
    def test_v2_06_02_generates_60_deterministic_cases_with_exact_unicode_and_crlf_spans(self):
        first = generate_terminal_and_insufficient_families(seed=20261216)
        second = generate_terminal_and_insufficient_families(seed=20261216)
        self.assertEqual(len(first), 60)
        self.assertEqual(first, second)

        fam_counts = Counter(c.family_id for c in first)
        self.assertEqual(fam_counts, Counter({fid: 10 for fid in EXTRA_FAMILY_IDS}))

        # Check CRLF, ANSI, emoji & Chinese Unicode span offsets on validation terminal cases.
        ansi_cases = [c for c in first if c.family_id == "val_term_ansi"]
        self.assertEqual(len(ansi_cases), 10)
        for case in ansi_cases:
            raw = case.sources[0]
            self.assertIn("\r\n", raw)
            self.assertIn("\x1b[31m", raw)
            self.assertIn("合成告警🙂", raw)
            self.assertEqual(len(case.sensitive_spans), 3)
            spans_by_category = {span.category: span for span in case.sensitive_spans}
            self.assertEqual(
                set(spans_by_category), {"path_prefix", "filename", "credential"}
            )
            ordered_spans = sorted(case.sensitive_spans, key=lambda span: span.start)
            self.assertEqual(ordered_spans, list(case.sensitive_spans))
            path_span = spans_by_category["path_prefix"]
            filename_span = spans_by_category["filename"]
            pwd_span = spans_by_category["credential"]
            path_slice = raw[path_span.start : path_span.end]
            filename_slice = raw[filename_span.start : filename_span.end]
            pwd_slice = raw[pwd_span.start : pwd_span.end]
            self.assertTrue(path_slice.startswith("C:\\Users\\") and path_slice.endswith("\\shop\\"))
            self.assertEqual(filename_slice, "client.py")
            self.assertTrue(pwd_slice.startswith("SYNTH_ANSI_PWD_"))

        # Every family carries explicit verdict & rationale distinguishing review (3) vs pass (0).
        for case in first:
            exp_code, _label, _reason = CASE_VERDICT_REASONS[case.family_id]
            self.assertEqual(case.expected_exit_code, exp_code)
            if case.category == "insufficient_evidence":
                self.assertEqual(case.applicable_queries, ())
                self.assertEqual(case.expected_exit_code, 3)
            else:
                self.assertTrue(case.applicable_queries)
                self.assertEqual(case.preserved_fields, ("status", "error", "line"))

    def test_v2_06_02_distinguishes_empty_id_review_from_corrupt_syntax_error(self):
        extra = generate_terminal_and_insufficient_families(seed=20261216)
        empty_case = next(c for c in extra if c.family_id == "dev_insuff_empty")

        # Empty/null request IDs -> REVIEW (exit 3), NOT syntax error (2).
        code_empty, reason_empty = oracle_jsonl_evidence_verdict(empty_case.sources[0])
        self.assertEqual(code_empty, 3)
        self.assertEqual(reason_empty, "no_request_id_evidence")

        # Inject corrupt JSON syntax into the same dev sample -> ERROR (exit 2), distinct from 3!
        corrupt = empty_case.sources[0] + '{"request_id": BROKEN_JSON}\n'
        code_corrupt, reason_corrupt = oracle_jsonl_evidence_verdict(corrupt)
        self.assertEqual(code_corrupt, 2)
        self.assertEqual(reason_corrupt, "invalid_json")

    def test_v2_06_02_combines_with_v2_06_01_for_complete_120_case_60_20_40_corpus(self):
        core_60 = generate_request_and_traceback_families(seed=20261216)
        extra_60 = generate_terminal_and_insufficient_families(seed=20261216)
        all_120 = core_60 + extra_60
        self.assertEqual(len(all_120), 120)

        split_case_counts = Counter(c.split for c in all_120)
        self.assertEqual(split_case_counts, Counter({"dev": 60, "validation": 20, "frozen": 40}))

        base = default_bench_manifest()
        full_manifest = BenchmarkManifest(
            version=base.version,
            seed=base.seed,
            families=base.families,
            cases=all_120,
        )
        summary = validate_manifest(full_manifest, require_full_splits=True)
        self.assertEqual(summary["family_count"], 12)
        self.assertEqual(summary["case_count"], 120)

    def test_v2_06_02_does_not_import_product_classifiers(self):
        env = dict(os.environ, PYTHONPATH=str(PROJECT / "src"), PYTHONDONTWRITEBYTECODE="1")
        script = "\n".join(
            [
                "import sys",
                "for mod in ('traceveil.v2.detect_secrets', 'traceveil.v2.detect_entities', 'traceveil.v2.policy', 'traceveil.v2.verify_privacy'):",
                "    sys.modules[mod] = None",
                "from traceveil.v2.bench_families_extra import generate_terminal_and_insufficient_families",
                "cases = generate_terminal_and_insufficient_families(seed=7)",
                "assert len(cases) == 60",
                "print('EXTRA_ISOLATED_OK')",
            ]
        )
        res = subprocess.run(
            [sys.executable, "-c", script],
            cwd=PROJECT,
            env=env,
            capture_output=True,
            text=True,
            encoding="utf-8",
            timeout=15,
        )
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertIn("EXTRA_ISOLATED_OK", res.stdout)


if __name__ == "__main__":
    unittest.main()
