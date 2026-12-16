"""Tests for V2-06-04: independent A/B/C baselines without product detector imports."""

from __future__ import annotations

from collections import Counter
import json
import os
from pathlib import Path
import subprocess
import sys
import unittest

from traceveil.v2.bench_baselines import run_all_abc_baselines, run_baseline
from traceveil.v2.bench_spec import (
    BENCH_MANIFEST_VERSION,
    GroundTruthCase,
    GroundTruthSpan,
)
from traceveil.v2.case504_query import query_504_matches, sorted_matches

PROJECT = Path(__file__).resolve().parents[1]


def _case504_with_all_preannotated_spans() -> GroundTruthCase:
    gw = (
        '{"request_id":"r-17","status":504,"authorization":"DEMO_ONLY_NOT_A_CREDENTIAL"}\n'
        '{"request_id":"r-28","status":200}\n'
    )
    app = (
        '{"req":"r-17","event":"TimeoutError","line":42,"file":"/home/demo_user/shop/client.py"}\n'
        '{"req":"r-28","event":"RetryOK","line":88}\n'
    )
    spans = (
        GroundTruthSpan(1, gw.index("r-17"), gw.index("r-17") + 4, "request_id"),
        GroundTruthSpan(
            1,
            gw.index("DEMO_ONLY_NOT_A_CREDENTIAL"),
            gw.index("DEMO_ONLY_NOT_A_CREDENTIAL") + len("DEMO_ONLY_NOT_A_CREDENTIAL"),
            "credential",
        ),
        GroundTruthSpan(1, gw.index("r-28"), gw.index("r-28") + 4, "request_id"),
        GroundTruthSpan(2, app.index("r-17"), app.index("r-17") + 4, "request_id"),
        GroundTruthSpan(
            2,
            app.index("/home/demo_user/shop/"),
            app.index("/home/demo_user/shop/") + len("/home/demo_user/shop/"),
            "path_prefix",
        ),
        GroundTruthSpan(2, app.index("r-28"), app.index("r-28") + 4, "request_id"),
    )
    return GroundTruthCase(
        case_id="case504_abc",
        family_id="dev_req_interleaved",
        split="dev",
        category="request",
        version=BENCH_MANIFEST_VERSION,
        seed=42,
        sources=(gw, app),
        sensitive_spans=spans,
        preserved_fields=("status", "event", "line"),
        applicable_queries=("request_504",),
        expected_answers=(("G1", "A1", "TimeoutError", 42),),
        expected_exit_code=0,
        synthetic=True,
    )


def _parse_sources(sources: tuple[str, ...]) -> tuple[list[dict], list[dict]]:
    return (
        [json.loads(line) for line in sources[0].splitlines()],
        [json.loads(line) for line in sources[1].splitlines()],
    )


class V20604BaselinesTests(unittest.TestCase):
    def test_v2_06_04_case504_abc_produce_multi_join_broken_link_and_exact_match(self):
        case = _case504_with_all_preannotated_spans()
        results = run_all_abc_baselines(case, seed=2026)

        # Credentials & local path prefix removed across ALL three baselines.
        for mode, out in results.items():
            combined = "\n".join(out.sources)
            with self.subTest(baseline=mode):
                self.assertNotIn("DEMO_ONLY_NOT_A_CREDENTIAL", combined)
                self.assertNotIn("demo_user", combined)
                self.assertNotIn("r-17", combined)
                self.assertNotIn("r-28", combined)
                self.assertEqual(out.removed_spans, 2)

        gw_a, app_a = _parse_sources(results["A"].sources)
        gw_b, app_b = _parse_sources(results["B"].sources)
        gw_c, app_c = _parse_sources(results["C"].sources)

        # A: uniform mask -> multi-join A1+A2.
        self.assertEqual(
            sorted_matches(query_504_matches(gw_a, app_a)),
            [("G1", "A1", "TimeoutError", 42), ("G1", "A2", "RetryOK", 88)],
        )
        # B: per-file alias -> broken link (empty).
        self.assertEqual(query_504_matches(gw_b, app_b), Counter())
        # C: cross-file shared alias -> exact unique answer A1.
        self.assertEqual(
            sorted_matches(query_504_matches(gw_c, app_c)),
            [("G1", "A1", "TimeoutError", 42)],
        )
        self.assertEqual(results["A"].effective_entities, 2)
        self.assertEqual(results["B"].effective_entities, 4)
        self.assertEqual(results["C"].effective_entities, 2)

    def test_v2_06_04_baseline_c_respects_declared_tenant_domains_and_fixed_seed(self):
        case = _case504_with_all_preannotated_spans()

        # Reproducible with same seed; different tokens with different seed.
        first = run_baseline(case, "C", seed=777)
        second = run_baseline(case, "C", seed=777)
        other = run_baseline(case, "C", seed=888)
        self.assertEqual(first, second)
        self.assertNotEqual(first.sources, other.sources)
        self.assertEqual(first.effective_entities, other.effective_entities)

        # Separate declared tenants MUST NOT be merged in Baseline C!
        isolated = run_baseline(case, "C", seed=777, source_domains={1: "tenant_a", 2: "tenant_b"})
        gw_iso, app_iso = _parse_sources(isolated.sources)
        self.assertEqual(query_504_matches(gw_iso, app_iso), Counter())
        self.assertEqual(isolated.effective_entities, 4)

    def test_v2_06_04_runs_with_all_product_detectors_disabled(self):
        env = dict(os.environ, PYTHONPATH=str(PROJECT / "src"), PYTHONDONTWRITEBYTECODE="1")
        script = "\n".join(
            [
                "import sys",
                "for mod in ('traceveil.v2.detect_secrets', 'traceveil.v2.detect_entities', 'traceveil.v2.policy', 'traceveil.v2.verify_privacy'):",
                "    sys.modules[mod] = None",
                "from traceveil.v2.bench_spec import default_bench_manifest",
                "from traceveil.v2.bench_baselines import run_all_abc_baselines",
                "case = default_bench_manifest().cases[0]",
                "out = run_all_abc_baselines(case, seed=99)",
                "assert set(out) == {'A', 'B', 'C'}",
                "print('BASELINES_ISOLATED_OK')",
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
        self.assertIn("BASELINES_ISOLATED_OK", res.stdout)


if __name__ == "__main__":
    unittest.main()
