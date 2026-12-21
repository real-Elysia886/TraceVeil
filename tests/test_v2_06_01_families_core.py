"""Tests for V2-06-01: 60 synthetic request & traceback benchmark cases."""

from __future__ import annotations

from collections import Counter
from dataclasses import replace
import json
import re
import unittest

from traceveil.v2.bench_families_core import (
    CORE_FAMILY_IDS,
    generate_request_and_traceback_families,
)
from traceveil.v2.bench_spec import (
    BenchSpecError,
    BenchmarkManifest,
    default_bench_manifest,
    validate_manifest,
)
from traceveil.v2.case504_query import query_504_matches


def _independent_recompute_request_504(case) -> Counter:
    gw = [json.loads(ln) for ln in case.sources[0].splitlines()]
    app = [json.loads(ln) for ln in case.sources[1].splitlines()]
    return query_504_matches(gw, app)


def _independent_recompute_tb_chain(case) -> list[tuple]:
    source_bytes = case.sources[0].encode("utf-8")
    frames = re.findall(rb'File "([^"]+)", line (\d+), in ([A-Za-z0-9_]+)', source_bytes)
    excs = re.findall(rb"^([A-Za-z0-9_.]+Error):", source_bytes, flags=re.MULTILINE)
    relations = ["primary"]
    for line in source_bytes.splitlines():
        marker = line.strip()
        if marker == b"The above exception was the direct cause of the following exception:":
            relations.append("cause")
        elif marker == b"During handling of the above exception, another exception occurred:":
            relations.append("context")
    assert len(frames) == 2 and len(excs) == 2 and len(relations) == len(excs)
    return [
        (
            f"chain{i}",
            f[0].replace(b"\\", b"/").rsplit(b"/", 1)[-1].decode("utf-8"),
            int(f[1]),
            f[2].decode("ascii"),
            excs[i].decode("ascii"),
            relations[i],
        )
        for i, f in enumerate(frames)
    ]


class V20601FamiliesCoreTests(unittest.TestCase):
    def test_v2_06_01_generates_60_structurally_distinct_cases_deterministically(self):
        first = generate_request_and_traceback_families(seed=20261216)
        second = generate_request_and_traceback_families(seed=20261216)
        other_seed = generate_request_and_traceback_families(seed=9999)

        self.assertEqual(len(first), 60)
        self.assertEqual(first, second)
        self.assertNotEqual(first, other_seed)

        # Different seeds keep identical family IDs, splits, and categories.
        self.assertEqual(
            [(c.family_id, c.split, c.category) for c in first],
            [(c.family_id, c.split, c.category) for c in other_seed],
        )

        # Exact 10 cases per family across all 6 families.
        fam_counts = Counter(c.family_id for c in first)
        self.assertEqual(fam_counts, Counter({fid: 10 for fid in CORE_FAMILY_IDS}))

        # Structural differentiation across the 3 request families:
        # interleaved: 2 sources, 1 answer; retry: 2 sources, 2 answers; scoped: 3 sources, 1 answer.
        by_fam = {fid: [c for c in first if c.family_id == fid] for fid in CORE_FAMILY_IDS}
        self.assertEqual(len(by_fam["dev_req_interleaved"][0].sources), 2)
        self.assertEqual(len(by_fam["dev_req_interleaved"][0].expected_answers), 1)
        self.assertEqual(len(by_fam["dev_req_retry"][0].sources), 2)
        self.assertEqual(len(by_fam["dev_req_retry"][0].expected_answers), 2)
        self.assertEqual(len(by_fam["frozen_req_scoped"][0].sources), 3)
        self.assertEqual(len(by_fam["frozen_req_scoped"][0].expected_answers), 1)

        # Structural validation across all 60 cases via bench_spec.validate_manifest
        # (frozen split checked structurally only).
        base = default_bench_manifest()
        full_manifest = BenchmarkManifest(
            version=base.version,
            seed=base.seed,
            families=base.families,
            cases=first,
        )
        summary = validate_manifest(full_manifest, require_full_splits=True)
        self.assertEqual(summary["case_count"], 60)

    def test_v2_06_01_dev_and_val_independent_recomputation_and_tampering_failure(self):
        cases = generate_request_and_traceback_families(seed=20261216)

        # Independently recompute EVERY dev request case (20 cases).
        dev_reqs = [c for c in cases if c.split == "dev" and c.category == "request"]
        self.assertEqual(len(dev_reqs), 20)
        for case in dev_reqs:
            recomputed = _independent_recompute_request_504(case)
            self.assertEqual(recomputed, Counter(case.expected_answers))

        # Mutate 1 line number in a dev request case -> recomputed answer MUST diverge!
        sample_req = dev_reqs[0]
        orig_line = sample_req.expected_answers[0][3]
        mutated_app = sample_req.sources[1].replace(f'"line":{orig_line}', f'"line":{orig_line + 100}', 1)
        mutated_case = replace(sample_req, sources=(sample_req.sources[0], mutated_app))
        self.assertNotEqual(_independent_recompute_request_504(mutated_case), Counter(sample_req.expected_answers))

        # Mutate 1 join edge (swap request ID on matching app record) -> recomputed answer MUST diverge!
        gw_rows = [json.loads(ln) for ln in sample_req.sources[0].splitlines()]
        app_rows = [json.loads(ln) for ln in sample_req.sources[1].splitlines()]
        app_rows[2]["req"] = gw_rows[0]["request_id"]
        broken_edge_app = "".join(json.dumps(r) + "\n" for r in app_rows)
        broken_edge_case = replace(sample_req, sources=(sample_req.sources[0], broken_edge_app))
        self.assertNotEqual(_independent_recompute_request_504(broken_edge_case), Counter(sample_req.expected_answers))

        # Independently recompute EVERY dev traceback chain case (10 cases).
        dev_tbs = [c for c in cases if c.family_id == "dev_tb_chain"]
        self.assertEqual(len(dev_tbs), 10)
        for case in dev_tbs:
            self.assertEqual(_independent_recompute_tb_chain(case), list(case.expected_answers))

        sample_tb = dev_tbs[0]
        cause_marker = "The above exception was the direct cause of the following exception:"
        context_marker = "During handling of the above exception, another exception occurred:"
        context_source = sample_tb.sources[0].replace(cause_marker, context_marker, 1)
        context_case = replace(sample_tb, sources=(context_source,))
        context_answers = _independent_recompute_tb_chain(context_case)
        self.assertEqual(context_answers[1][-1], "context")
        self.assertNotEqual(context_answers, list(sample_tb.expected_answers))

        cause_again_source = context_source.replace(context_marker, cause_marker, 1)
        cause_again_case = replace(context_case, sources=(cause_again_source,))
        self.assertNotEqual(_independent_recompute_tb_chain(cause_again_case), context_answers)

        # Verify every sensitive span slices a real non-empty token inside its source.
        for case in [c for c in cases if c.split in ("dev", "validation")]:
            for sp in case.sensitive_spans:
                sliced = case.sources[sp.source - 1][sp.start : sp.end]
                self.assertTrue(sliced)
                self.assertNotIn("\n", sliced)

        # Verify invalid seed is rejected.
        with self.assertRaises(BenchSpecError):
            generate_request_and_traceback_families(seed="not-an-int")  # type: ignore[arg-type]


if __name__ == "__main__":
    unittest.main()
