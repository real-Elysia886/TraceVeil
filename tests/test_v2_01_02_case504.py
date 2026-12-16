"""Handwritten 504 fixtures: the oracle uses only the Python standard library."""

from collections import Counter
import json
from pathlib import Path
import shutil
import tempfile
import unittest


CASE = Path(__file__).resolve().parents[1] / "src/traceveil/v2/data/case504"
EXPECTED = [("G1", "A1", "TimeoutError", 42)]


def read_jsonl(path):
    """Read physical records separately; never collapse duplicate records."""
    with path.open(encoding="utf-8") as stream:
        return [json.loads(line) for line in stream]


def check_truth(root, *, noid=False):
    """Check static annotations and the join, without importing TraceVeil."""
    truth = json.loads((root / "ground_truth.json").read_text(encoding="utf-8"))
    assert truth["version"] == "traceveil-case504-truth-v1"
    assert truth["synthetic"] is True
    assert [(s["source"], s["role"]) for s in truth["source_order"]] == [
        (1, "gateway"), (2, "app"),
    ]
    sources = {}
    for source in truth["source_order"]:
        records = read_jsonl(root / source["noid_file" if noid else "file"])
        assert len(records) == source["record_count"] == 2, "record count changed"
        sources[source["source"]] = records
        if noid:
            assert all("id" not in record for record in records)

    annotated_fields = Counter()
    for annotation in truth["annotations"]:
        source, record = annotation["source"], annotation["record"]
        actual = sources[source][record - 1][annotation["field"]]
        expected = annotation["value"]
        assert type(actual) is type(expected) and actual == expected, "annotation changed"
        annotated_fields[source, record, annotation["field"]] += 1
    actual_fields = Counter(
        (source, record, field)
        for source, records in sources.items()
        for record, row in enumerate(records, 1)
        for field in row if field != "id"
    )
    assert annotated_fields == actual_fields, "missing or duplicate annotation"

    # The source/record position defines identity; an input 'id' is never trusted.
    answers = [
        (f"G{g_index}", f"A{a_index}", app["event"], app["line"])
        for g_index, gateway in enumerate(sources[1], 1)
        if gateway["status"] == 504
        for a_index, app in enumerate(sources[2], 1)
        if type(gateway["request_id"]) is type(app["req"])
        and gateway["request_id"] == app["req"]
    ]
    expected_answers = [tuple(answer) for answer in truth["expected_answers"]]
    assert Counter(answers) == Counter(expected_answers), "query answer changed"
    assert expected_answers == EXPECTED, "handwritten oracle changed"
    return answers


class Case504TruthTests(unittest.TestCase):
    def copy_case(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        root = Path(temporary.name) / "case504"
        shutil.copytree(CASE, root)
        return root

    def test_handwritten_truth_has_exact_unique_answer(self):
        self.assertEqual(check_truth(CASE), EXPECTED)

    def test_noid_variant_has_identical_answer_and_fields(self):
        self.assertEqual(check_truth(CASE, noid=True), EXPECTED)
        for role in ("gateway", "app"):
            originals = read_jsonl(CASE / f"{role}.jsonl")
            without_ids = read_jsonl(CASE / f"{role}_noid.jsonl")
            self.assertEqual(without_ids, [
                {key: value for key, value in row.items() if key != "id"}
                for row in originals
            ])

    def test_source_positions_override_misleading_ids(self):
        root = self.copy_case()
        for role in ("gateway", "app"):
            path = root / f"{role}.jsonl"
            rows = read_jsonl(path)
            for row in rows:
                row["id"] = "UNTRUSTED_SAME_ID"
            path.write_text("".join(json.dumps(row) + "\n" for row in rows), encoding="utf-8")
        self.assertEqual(check_truth(root), EXPECTED)

    def test_tampering_a1_line_is_rejected_with_and_without_ids(self):
        for noid in (False, True):
            with self.subTest(noid=noid):
                root = self.copy_case()
                path = root / ("app_noid.jsonl" if noid else "app.jsonl")
                rows = read_jsonl(path)
                rows[0]["line"] = 88
                path.write_text("".join(json.dumps(row) + "\n" for row in rows), encoding="utf-8")
                with self.assertRaisesRegex(AssertionError, "annotation changed"):
                    check_truth(root, noid=noid)

    def test_duplicating_any_record_is_rejected(self):
        for filename in ("gateway.jsonl", "app.jsonl", "gateway_noid.jsonl", "app_noid.jsonl"):
            for index in (0, 1):
                with self.subTest(filename=filename, record=index + 1):
                    root = self.copy_case()
                    path = root / filename
                    lines = path.read_text(encoding="utf-8").splitlines(keepends=True)
                    path.write_text("".join(lines + [lines[index]]), encoding="utf-8")
                    with self.assertRaisesRegex(AssertionError, "record count changed"):
                        check_truth(root, noid="noid" in filename)

    def test_equal_count_wrong_request_pair_is_rejected(self):
        root = self.copy_case()
        path = root / "app.jsonl"
        rows = read_jsonl(path)
        rows[0]["req"], rows[1]["req"] = rows[1]["req"], rows[0]["req"]
        path.write_text("".join(json.dumps(row) + "\n" for row in rows), encoding="utf-8")
        with self.assertRaises(AssertionError):
            check_truth(root)

    def test_tampering_the_expected_answer_is_rejected(self):
        root = self.copy_case()
        path = root / "ground_truth.json"
        truth = json.loads(path.read_text(encoding="utf-8"))
        truth["expected_answers"] = [["G1", "A2", "RetryOK", 88]]
        path.write_text(json.dumps(truth), encoding="utf-8")
        with self.assertRaisesRegex(AssertionError, "query answer changed"):
            check_truth(root)

    def test_all_non_id_fields_have_handwritten_categories(self):
        truth = json.loads((CASE / "ground_truth.json").read_text(encoding="utf-8"))
        self.assertEqual({item["category"] for item in truth["annotations"]}, {
            "request_identifier", "status_code", "credential",
            "exception_type", "line_number", "local_path",
        })
        self.assertEqual(truth["privacy_test_values"], {
            "credential": ["DEMO_ONLY_NOT_A_CREDENTIAL"],
            "request_identifier": ["r-17", "r-28"],
            "username": ["demo_user"],
            "local_path": ["/home/demo_user/shop/client.py"],
        })
        self.assertEqual(len(truth["annotations"]), 12)


if __name__ == "__main__":
    unittest.main()
