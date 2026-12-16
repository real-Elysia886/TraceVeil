"""Independent, handwritten expectations for the four 504 counterexamples."""

from collections import Counter
from copy import deepcopy
import unittest
from unittest.mock import patch

from traceveil.v2.case504_query import (
    build_comparison_candidates, load_case504, query_504_matches,
    run_case504_comparisons, sorted_matches,
)


TRUTH = [("G1", "A1", "TimeoutError", 42)]
EXPECTED = {
    "uniform_mask": [("G1", "A1", "TimeoutError", 42), ("G1", "A2", "RetryOK", 88)],
    "per_file_alias": [],
    "swapped_app_alias": [("G1", "A2", "RetryOK", 88)],
    "consistent_alias": TRUTH,
}


class Case504QueryTests(unittest.TestCase):
    def test_four_comparisons_match_exact_tuples_and_old_verifier(self):
        result = run_case504_comparisons()
        self.assertEqual(result["baseline"], Counter(TRUTH))
        self.assertEqual(result["expected_answers"], TRUTH)
        self.assertEqual([case["name"] for case in result["comparisons"]], list(EXPECTED))
        for case in result["comparisons"]:
            name = case["name"]
            with self.subTest(name=name):
                self.assertEqual(case["matches"], EXPECTED[name])
                self.assertEqual(case["match_counts"], Counter(EXPECTED[name]))
                self.assertEqual(case["matches_truth"], name == "consistent_alias")
                self.assertEqual(case["legacy_report"]["status"], "PASS" if name == "consistent_alias" else "FAIL")
                self.assertEqual(case["legacy_report"]["format"], "traceveil-audit-v1")

    def test_equal_count_is_not_equal_answer(self):
        cases = {case["name"]: case for case in run_case504_comparisons()["comparisons"]}
        wrong, right = cases["swapped_app_alias"], cases["consistent_alias"]
        self.assertEqual(len(wrong["matches"]), len(right["matches"]))
        self.assertEqual(len(wrong["matches"]), 1)
        self.assertNotEqual(wrong["match_counts"], right["match_counts"])
        self.assertEqual(wrong["matches"][0], ("G1", "A2", "RetryOK", 88))
        self.assertEqual(right["matches"][0], ("G1", "A1", "TimeoutError", 42))

    def test_duplicate_a1_retains_both_positions_and_multiplicity(self):
        gateway, app = load_case504()
        original = query_504_matches(gateway, app)
        repeated = query_504_matches(gateway, app + [deepcopy(app[0])])
        self.assertEqual(sorted_matches(repeated), [
            ("G1", "A1", "TimeoutError", 42), ("G1", "A3", "TimeoutError", 42),
        ])
        self.assertEqual(sum(original.values()), 1)
        self.assertEqual(sum(repeated.values()), 2)
        self.assertNotEqual(original, repeated)
        diagnostic_counts = Counter((g, event, line) for g, a, event, line in repeated.elements())
        self.assertEqual(diagnostic_counts[("G1", "TimeoutError", 42)], 2)

    def test_noid_variant_is_fully_equivalent(self):
        self.assertEqual(run_case504_comparisons(noid=True), run_case504_comparisons())

    def test_query_never_trusts_input_ids(self):
        gateway, app = load_case504()
        for record in gateway + app:
            record["id"] = "WRONG_SAME_ID"
        self.assertEqual(query_504_matches(gateway, app), Counter(TRUTH))

    def test_query_is_independent_of_the_legacy_verifier(self):
        gateway, app = load_case504()
        with patch("traceveil.v2.case504_query.verify", side_effect=AssertionError("must not call verify")):
            self.assertEqual(query_504_matches(gateway, app), Counter(TRUTH))
        with patch("traceveil.v2.case504_query.verify", return_value={"status": "PASS"}):
            result = run_case504_comparisons()
        for case in result["comparisons"]:
            self.assertEqual(case["matches"], EXPECTED[case["name"]])

    def test_candidates_preserve_sources_and_remove_private_fields(self):
        gateway, app = load_case504()
        before = deepcopy((gateway, app))
        candidates = build_comparison_candidates(gateway, app)
        self.assertEqual((gateway, app), before)
        for candidate_gateway, candidate_app in candidates.values():
            self.assertEqual([row["status"] for row in candidate_gateway], [504, 200])
            self.assertEqual([row["line"] for row in candidate_app], [42, 88])
            self.assertTrue(all(set(row) == {"request_id", "status"} for row in candidate_gateway))
            self.assertTrue(all(set(row) == {"req", "event", "line"} for row in candidate_app))
        candidates["uniform_mask"][0][0]["status"] = 123
        self.assertEqual(candidates["consistent_alias"][0][0]["status"], 504)
        self.assertEqual((gateway, app), before)

    def test_strict_types_and_empty_request_ids_do_not_join(self):
        gateway = [{"request_id": "17", "status": 504}]
        app = [{"req": 17, "event": "TimeoutError", "line": 42}]
        self.assertEqual(query_504_matches(gateway, app), Counter())
        for value in (None, "", False, True, [], {}):
            with self.subTest(value=value):
                gateway[0]["request_id"] = value
                app[0]["req"] = value
                self.assertEqual(query_504_matches(gateway, app), Counter())
        gateway[0]["request_id"] = app[0]["req"] = 17
        self.assertEqual(query_504_matches(gateway, app), Counter(TRUTH))
        gateway[0]["status"] = 504.0
        self.assertEqual(query_504_matches(gateway, app), Counter())

    def test_changed_line_disagrees_with_independent_static_truth(self):
        gateway, app = load_case504()
        app[0]["line"] = 88
        with patch("traceveil.v2.case504_query.load_case504", return_value=(gateway, app)):
            result = run_case504_comparisons()
        self.assertNotEqual(result["baseline"], Counter(TRUTH))
        consistent = result["comparisons"][-1]
        self.assertFalse(consistent["matches_truth"])
        self.assertEqual(consistent["matches"], [("G1", "A1", "TimeoutError", 88)])

    def test_sorted_multiset_expansion_does_not_drop_repeated_answers(self):
        matches = Counter({("G1", "A1", "TimeoutError", 42): 2})
        self.assertEqual(sorted_matches(matches), TRUTH + TRUTH)


if __name__ == "__main__":
    unittest.main()
