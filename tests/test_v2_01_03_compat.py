"""Black-box compatibility checks for the original 0.1.0 CLI and public API."""

import copy
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest


PROJECT = Path(__file__).resolve().parents[1]
CASES = (
    ("sysmon", "valid", 0, set(), 3),
    ("sysmon", "merge", 1, {"entity_merge", "link_changed"}, 3),
    ("sysmon", "split", 1, {"entity_split", "link_changed"}, 3),
    ("sysmon", "text-leak", 1, {"text_residual"}, 3),
    ("suricata", "valid", 0, set(), 2),
)
REPORT_KEYS = {
    "format", "status", "before_records", "after_records", "aligned_records",
    "scope", "namespaces", "issue_count", "counts", "issues", "limited",
}

API_SCRIPT = r'''
import copy, json, pathlib, sys
from traceveil import TraceVeilError, load_schema, transform, verify
root = pathlib.Path(sys.argv[1])
def rows(path):
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines()]
reports = []
for family, variant in [("sysmon", "valid"), ("sysmon", "merge"), ("sysmon", "split"),
                        ("sysmon", "text-leak"), ("suricata", "valid")]:
    schema = load_schema(json.loads((root / "schemas" / (family + ".json")).read_text(encoding="utf-8")))
    reports.append(verify(rows(root / "examples" / (family + ".before.jsonl")),
                          rows(root / "examples" / (family + "." + variant + ".jsonl")), schema))
schema = load_schema({"version": 1, "namespaces": {"host": {"fields": ["host"]}},
                      "preserve_fields": ["event_id"], "scan_text_fields": ["message"]})
original = [{"host": "COMPAT_ONLY_HOST", "event_id": 42, "message": "ordinary synthetic event"},
            {"host": "COMPAT_ONLY_HOST", "event_id": 88, "message": "ordinary synthetic event"}]
before = copy.deepcopy(original)
output = transform(original, schema)
generated = verify(original, output, schema)
error = None
try:
    load_schema({"version": 999})
except TraceVeilError as exc:
    error = {"code": exc.code, "record_index": exc.record_index, "is_value_error": isinstance(exc, ValueError)}
print(json.dumps({"reports": reports, "generated": generated, "input_unchanged": original == before,
                  "same_alias": output[0]["host"] == output[1]["host"],
                  "was_renamed": output[0]["host"] != original[0]["host"],
                  "preserved": [row["event_id"] for row in output],
                  "text_unchanged": all(row["message"] == before[i]["message"] for i, row in enumerate(output)),
                  "error": error}))
'''


class LegacyCompatibilityTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.environment = dict(os.environ, PYTHONPATH=str(PROJECT / "src"), PYTHONDONTWRITEBYTECODE="1")

    def process(self, arguments, *, cwd=None):
        return subprocess.run(
            [sys.executable, *map(str, arguments)], cwd=cwd or PROJECT,
            env=self.environment, capture_output=True, text=True, encoding="utf-8", timeout=20,
        )

    def cli(self, *arguments, cwd=None):
        return self.process(["-m", "traceveil", *arguments], cwd=cwd)

    def verify_arguments(self, family="sysmon", variant="valid"):
        return [
            "verify", PROJECT / "examples" / f"{family}.before.jsonl",
            PROJECT / "examples" / f"{family}.{variant}.jsonl",
            "--schema", PROJECT / "schemas" / f"{family}.json",
        ]

    def assert_report(self, report, code, issue_types, records):
        self.assertEqual(set(report), REPORT_KEYS)
        self.assertEqual(report["format"], "traceveil-audit-v1")
        self.assertEqual(report["status"], "PASS" if code == 0 else "FAIL")
        self.assertEqual((report["before_records"], report["after_records"], report["aligned_records"]),
                         (records, records, records))
        self.assertEqual(set(report["counts"]), issue_types)
        self.assertEqual({issue["code"] for issue in report["issues"]}, issue_types)
        self.assertEqual(report["issue_count"], sum(report["counts"].values()))
        self.assertEqual(report["issue_count"], len(report["issues"]))
        self.assertIs(report["limited"], False)
        self.assertEqual(report["scope"],
                         "ordered-records;declared-fields;consistent-renaming;literal-text-residuals")
        self.assertIsInstance(report["namespaces"], dict)
        self.assertTrue(report["namespaces"])

    def assert_private_error(self, result, code, *forbidden):
        self.assertEqual(result.returncode, 2, result.stdout + result.stderr)
        self.assertEqual(result.stdout, "")
        self.assertEqual(json.loads(result.stderr)["error"]["code"], code)
        for value in (*forbidden, "Traceback"):
            self.assertNotIn(value, result.stdout + result.stderr)

    def test_five_cli_examples_from_repository_and_temporary_cwd(self):
        for cwd in (PROJECT, self.root):
            for family, variant, code, issues, records in CASES:
                with self.subTest(cwd=cwd, family=family, variant=variant):
                    result = self.cli(*self.verify_arguments(family, variant), cwd=cwd)
                    self.assertEqual(result.returncode, code, result.stdout + result.stderr)
                    self.assertEqual(result.stderr, "")
                    self.assert_report(json.loads(result.stdout), code, issues, records)
                    for raw in ("LAB-SOC-01", "analyst01", "203.0.113.7", "198.51.100.9"):
                        self.assertNotIn(raw, result.stdout)

    def test_public_api_in_fresh_process_from_both_working_directories(self):
        for cwd in (PROJECT, self.root):
            with self.subTest(cwd=cwd):
                result = self.process(["-c", API_SCRIPT, PROJECT], cwd=cwd)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(result.stderr, "")
                document = json.loads(result.stdout)
                self.assertEqual(len(document["reports"]), 5)
                for report, (_, _, code, issues, records) in zip(document["reports"], CASES):
                    self.assert_report(report, code, issues, records)
                self.assert_report(document["generated"], 0, set(), 2)
                for field in ("input_unchanged", "same_alias", "was_renamed", "text_unchanged"):
                    self.assertIs(document[field], True)
                self.assertEqual(document["preserved"], [42, 88])
                self.assertEqual(document["error"], {
                    "code": "unsupported_schema_version", "record_index": None, "is_value_error": True,
                })
                self.assertNotIn("COMPAT_ONLY_HOST", result.stdout + result.stderr)

    def test_transform_keeps_source_bytes_and_original_text_behavior(self):
        source = PROJECT / "examples/sysmon.before.jsonl"
        schema = PROJECT / "schemas/sysmon.json"
        originals = source.read_bytes(), schema.read_bytes()
        source_rows = [json.loads(line) for line in originals[0].splitlines()]
        for index, cwd in enumerate((PROJECT, self.root)):
            with self.subTest(cwd=cwd):
                output = self.root / f"transformed-{index}.jsonl"
                result = self.cli("transform", source, "--schema", schema, "--output", output, cwd=cwd)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(result.stderr, "")
                self.assertEqual(json.loads(result.stdout), {"status": "WRITTEN", "records": 3, "text_fields_changed": False})
                rows = [json.loads(line) for line in output.read_text(encoding="utf-8").splitlines()]
                self.assertEqual([row["EventRecordID"] for row in rows], [1, 2, 3])
                self.assertEqual([row["CommandLine"] for row in rows], [row["CommandLine"] for row in source_rows])
                self.assertNotEqual(rows[0]["Computer"], source_rows[0]["Computer"])
                self.assertEqual(rows[0]["Computer"], rows[1]["Computer"])
                self.assertNotEqual(rows[0]["Computer"], rows[2]["Computer"])
                checked = self.cli("verify", source, output, "--schema", schema, cwd=cwd)
                self.assertEqual(checked.returncode, 1, checked.stderr)
                self.assertEqual(set(json.loads(checked.stdout)["counts"]), {"text_residual"})
                self.assertEqual((source.read_bytes(), schema.read_bytes()), originals)

    def test_report_file_is_legacy_report_and_matches_stdout(self):
        path = self.root / "report.json"
        result = self.cli(*self.verify_arguments(), "--report", path, cwd=self.root)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(path.read_text(encoding="utf-8"), result.stdout)
        self.assert_report(json.loads(path.read_bytes()), 0, set(), 3)

    def test_existing_output_and_report_are_refused_without_overwrite(self):
        sentinel = b"COMPAT_ONLY_EXISTING_FILE\r\n\x00\xff"
        output = self.root / "existing.jsonl"
        report = self.root / "existing-report.json"
        for path in (output, report):
            path.write_bytes(sentinel)
        source = PROJECT / "examples/sysmon.before.jsonl"
        before = source.read_bytes()
        result = self.cli("transform", source, "--schema", PROJECT / "schemas/sysmon.json",
                          "--output", output, cwd=self.root)
        self.assert_private_error(result, "output_exists", "COMPAT_ONLY_EXISTING_FILE")
        result = self.cli(*self.verify_arguments(), "--report", report, cwd=self.root)
        self.assert_private_error(result, "output_exists", "COMPAT_ONLY_EXISTING_FILE")
        self.assertEqual(output.read_bytes(), sentinel)
        self.assertEqual(report.read_bytes(), sentinel)
        self.assertEqual(source.read_bytes(), before)

    def test_transform_refuses_to_overwrite_its_input(self):
        source = self.root / "input.jsonl"
        original = (PROJECT / "examples/sysmon.before.jsonl").read_bytes()
        source.write_bytes(original)
        result = self.cli("transform", source, "--schema", PROJECT / "schemas/sysmon.json",
                          "--output", source, cwd=self.root)
        self.assert_private_error(result, "output_exists", "LAB-SOC-01")
        self.assertEqual(source.read_bytes(), original)

    def test_bad_json_missing_schema_and_bad_arguments_are_private_errors(self):
        secret = "COMPAT_ONLY_PRIVATE_MARKER"
        invalid = self.root / "invalid.jsonl"
        invalid.write_text('{"host":"' + secret + '", BROKEN}\n', encoding="utf-8")
        schema = PROJECT / "schemas/sysmon.json"
        source = PROJECT / "examples/sysmon.before.jsonl"
        candidate = PROJECT / "examples/sysmon.valid.jsonl"
        missing = self.root / f"{secret}.json"
        commands = [
            (["verify", invalid, candidate, "--schema", schema], "invalid_json"),
            (["transform", invalid, "--schema", schema, "--output", self.root / "bad-output"], "invalid_json"),
            (["verify", source, candidate, "--schema", missing], "io_error"),
            (["transform", source, "--schema", missing, "--output", self.root / "missing-output"], "io_error"),
            (["verify", source, candidate], "invalid_arguments"),
            (["transform", source, "--schema", schema, "--output", self.root / "argument-output",
              "--unknown-" + secret], "invalid_arguments"),
        ]
        before = {path.name: path.read_bytes() for path in self.root.iterdir()}
        for arguments, code in commands:
            with self.subTest(command=arguments[0], error=code):
                self.assert_private_error(self.cli(*arguments, cwd=self.root), code, secret, str(missing))
                self.assertEqual({path.name: path.read_bytes() for path in self.root.iterdir()}, before)

    def test_old_help_and_version_need_no_schema(self):
        for arguments in (("--version",), ("verify", "--help"), ("transform", "--help")):
            with self.subTest(arguments=arguments):
                result = self.cli(*arguments, cwd=self.root)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(result.stderr, "")
                self.assertTrue(result.stdout.strip())
        self.assertEqual(self.cli("--version").stdout.strip(), "traceveil 0.1.0")

    def test_report_checks_reject_same_count_but_wrong_issue_type(self):
        # A handwritten report is the negative control for our assertions.
        report = {
            "format": "traceveil-audit-v1", "status": "FAIL",
            "before_records": 3, "after_records": 3, "aligned_records": 3,
            "scope": "ordered-records;declared-fields;consistent-renaming;literal-text-residuals",
            "namespaces": {"host": {}}, "issue_count": 1,
            "counts": {"text_residual": 1}, "issues": [{"code": "text_residual"}], "limited": False,
        }
        self.assert_report(report, 1, {"text_residual"}, 3)
        wrong = copy.deepcopy(report)
        wrong["counts"] = {"entity_merge": 1}
        wrong["issues"] = [{"code": "entity_merge"}]
        with self.assertRaises(AssertionError):
            self.assert_report(wrong, 1, {"text_residual"}, 3)


if __name__ == "__main__":
    unittest.main()
