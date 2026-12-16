"""Tests for V2-05-02: independent benchmark manifest, 6/2/4 splits, and frozen isolation."""

from __future__ import annotations

from dataclasses import replace
import os
from pathlib import Path
import subprocess
import sys
import unittest

from traceveil.v2.bench_spec import (
    BENCH_MANIFEST_VERSION,
    BenchSpecError,
    BenchmarkManifest,
    GroundTruthCase,
    GroundTruthSpan,
    TemplateFamilySpec,
    default_bench_manifest,
    load_split_cases,
    validate_manifest,
)

PROJECT = Path(__file__).resolve().parents[1]


class V20502BenchSpecTests(unittest.TestCase):
    def test_v2_05_02_default_manifest_validates_6_2_4_splits_and_frozen_categories(self):
        manifest = default_bench_manifest()
        summary = validate_manifest(manifest, require_full_splits=True)
        self.assertEqual(summary["version"], BENCH_MANIFEST_VERSION)
        self.assertEqual(summary["family_count"], 12)
        self.assertEqual(summary["split_counts"], {"dev": 6, "validation": 2, "frozen": 4})
        self.assertEqual(
            summary["frozen_categories"],
            ["insufficient_evidence", "request", "terminal", "traceback"],
        )

        # Dev and validation splits never expose frozen truth.
        dev_cases = load_split_cases(manifest, "dev")
        val_cases = load_split_cases(manifest, "validation")
        self.assertTrue(all(c.split == "dev" for c in dev_cases))
        self.assertTrue(all(c.split == "validation" for c in val_cases))
        self.assertGreaterEqual(len(dev_cases), 1)
        self.assertGreaterEqual(len(val_cases), 1)

        # Frozen truth access is forbidden by default.
        with self.assertRaises(BenchSpecError) as ctx:
            load_split_cases(manifest, "frozen")
        self.assertEqual(ctx.exception.code, "frozen_truth_access_forbidden")

    def test_v2_05_02_rejects_duplicate_family_shared_template_missing_truth_and_bad_spans(self):
        base = default_bench_manifest()

        # 1. Duplicate family ID rejected.
        dup_fam = replace(base, families=base.families + (base.families[0],))
        with self.assertRaises(BenchSpecError) as ctx:
            validate_manifest(dup_fam, require_full_splits=False)
        self.assertEqual(ctx.exception.code, "duplicate_family_id")

        # 2. Shared mother template across two splits (dev & frozen) rejected.
        fams = list(base.families)
        fams[-1] = replace(fams[-1], template_id=fams[0].template_id)
        shared_tpl = replace(base, families=tuple(fams))
        with self.assertRaises(BenchSpecError) as ctx:
            validate_manifest(shared_tpl, require_full_splits=True)
        self.assertEqual(ctx.exception.code, "shared_mother_template")

        # 3. Missing ground truth (no expected answers on applicable request query) rejected.
        missing_ans = replace(base.cases[0], expected_answers=())
        with self.assertRaises(BenchSpecError) as ctx:
            validate_manifest(replace(base, cases=(missing_ans,)), require_full_splits=True)
        self.assertEqual(ctx.exception.code, "missing_expected_answers")

        # 4. Out-of-bounds span coordinate rejected.
        bad_span_case = replace(
            base.cases[0],
            sensitive_spans=(GroundTruthSpan(1, 0, len(base.cases[0].sources[0]) + 10, "credential"),),
        )
        with self.assertRaises(BenchSpecError) as ctx:
            validate_manifest(replace(base, cases=(bad_span_case,)), require_full_splits=True)
        self.assertEqual(ctx.exception.code, "span_out_of_bounds")

        # 5. Span referencing non-existent source ordinal rejected.
        bad_src_case = replace(
            base.cases[0],
            sensitive_spans=(GroundTruthSpan(9, 0, 5, "credential"),),
        )
        with self.assertRaises(BenchSpecError) as ctx:
            validate_manifest(replace(base, cases=(bad_src_case,)), require_full_splits=True)
        self.assertEqual(ctx.exception.code, "span_source_out_of_range")

        # 6. Frozen checksum tampering rejected.
        tampered_sum = replace(base, frozen_checksum="0" * 64)
        with self.assertRaises(BenchSpecError) as ctx:
            validate_manifest(tampered_sum, require_full_splits=True)
        self.assertEqual(ctx.exception.code, "frozen_checksum_mismatch")

    def test_v2_05_02_manifest_validation_runs_with_product_detectors_blocked(self):
        env = dict(os.environ, PYTHONPATH=str(PROJECT / "src"), PYTHONDONTWRITEBYTECODE="1")
        script = "\n".join(
            [
                "import importlib.util, sys",
                "for name in ('traceveil.core', 'traceveil.v2.detect_secrets', 'traceveil.v2.detect_entities', 'traceveil.v2.policy', 'traceveil.v2.verify_privacy'):",
                "    sys.modules[name] = None",
                "spec = importlib.util.spec_from_file_location('bench_spec_isolated', 'src/traceveil/v2/bench_spec.py')",
                "mod = importlib.util.module_from_spec(spec)",
                "sys.modules['bench_spec_isolated'] = mod",
                "spec.loader.exec_module(mod)",
                "summary = mod.validate_manifest(mod.default_bench_manifest())",
                "assert summary['family_count'] == 12",
                "print('ISOLATED_BENCH_SPEC_OK')",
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
        self.assertIn("ISOLATED_BENCH_SPEC_OK", res.stdout)


if __name__ == "__main__":
    unittest.main()
