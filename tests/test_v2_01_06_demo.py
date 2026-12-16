"""Real-process offline demonstration and adversarial self-check tests."""

import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest


PROJECT = Path(__file__).resolve().parents[1]
FORBIDDEN = ("DEMO_ONLY_NOT_A_CREDENTIAL", "demo_user", "/home/demo_user/shop/client.py", "r-17", "r-28", "Traceback")


class DemoCommandTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.environment = dict(os.environ, PYTHONPATH=str(PROJECT / "src"), PYTHONDONTWRITEBYTECODE="1")

    def process(self, arguments, *, environment=None):
        return subprocess.run([sys.executable, *map(str, arguments)], cwd=self.root,
                              env=environment or self.environment, capture_output=True,
                              text=True, encoding="utf-8", timeout=20)

    def assert_private(self, result):
        for value in FORBIDDEN:
            self.assertNotIn(value, result.stdout + result.stderr)

    def test_human_demo_runs_from_empty_cwd_and_explains_same_count(self):
        result = self.process(["-m", "traceveil", "demo"])
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stderr, "")
        for phrase in ("SYNTHETIC DEMO", "A1+A2", "empty", "A2", "A1", "88", "42",
                       "same count", "wrong request", "credential", "path_prefix", "synthetic_demo_only"):
            self.assertIn(phrase, result.stdout)
        self.assert_private(result)
        self.assertEqual(list(self.root.iterdir()), [])

    def test_json_demo_reports_exact_answers_and_expected_bad_candidates(self):
        result = self.process(["-m", "traceveil", "demo", "--json"])
        self.assertEqual(result.returncode, 0, result.stderr)
        document = json.loads(result.stdout)
        self.assertEqual(document["format"], "traceveil-demo-v1")
        self.assertTrue(document["synthetic_demo"])
        self.assertEqual(document["status"], "PASS")
        self.assertEqual(document["truth"], [["G1", "A1", "TimeoutError", 42]])
        self.assertEqual([row["count"] for row in document["cases"]], [2, 0, 1, 1])
        self.assertEqual([row["legacy_status"] for row in document["cases"]], ["FAIL", "FAIL", "FAIL", "PASS"])
        self.assertEqual([row["answers"] for row in document["cases"]], [
            [["G1", "A1", "TimeoutError", 42], ["G1", "A2", "RetryOK", 88]], [],
            [["G1", "A2", "RetryOK", 88]], [["G1", "A1", "TimeoutError", 42]],
        ])
        self.assertEqual(document["removed_categories"], ["credential", "path_prefix"])
        self.assertIn("synthetic_demo_only", document["limitations"])
        self.assert_private(result)

    def test_external_paths_and_old_schema_option_are_rejected_without_echo(self):
        path = self.root / "DEMO_ONLY_NOT_A_CREDENTIAL.jsonl"
        for arguments in ([str(path)], ["--schema", str(path)]):
            with self.subTest(arguments=arguments):
                result = self.process(["-m", "traceveil", "demo", *arguments])
                self.assertEqual(result.returncode, 2)
                self.assertEqual(json.loads(result.stderr)["error"]["code"], "invalid_arguments")
                self.assertEqual(result.stdout, "")
                self.assert_private(result)

    def test_mutating_expected_comparison_fails_in_real_process(self):
        script = '''
import sys
from traceveil.v2 import demo
from traceveil.cli import main
demo.EXPECTED_MATCHES["consistent_alias"] = [("G1", "A2", "RetryOK", 88)]
raise SystemExit(main(["demo", "--json"]))
'''
        result = self.process(["-c", script])
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(result.stdout, "")
        self.assert_private(result)

    def test_mutating_handwritten_truth_on_disk_fails_in_isolated_copy(self):
        copied_src = self.root / "copied-src"
        shutil.copytree(PROJECT / "src/traceveil", copied_src / "traceveil", ignore=shutil.ignore_patterns("__pycache__", "*.pyc"))
        environment = dict(self.environment, PYTHONPATH=str(copied_src))
        baseline = self.process(["-m", "traceveil", "demo", "--json"], environment=environment)
        self.assertEqual(baseline.returncode, 0, baseline.stderr)
        truth_path = copied_src / "traceveil/v2/data/case504/ground_truth.json"
        truth = json.loads(truth_path.read_text(encoding="utf-8"))
        truth["expected_answers"] = [["G1", "A2", "RetryOK", 88]]
        truth_path.write_text(json.dumps(truth), encoding="utf-8")
        result = self.process(["-m", "traceveil", "demo", "--json"], environment=environment)
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(result.stdout, "")
        self.assert_private(result)

    def test_wrong_candidate_or_sensitive_exception_never_reaches_output(self):
        scripts = [
            '''
from traceveil.v2 import demo
from traceveil.cli import main
original = demo.run_case504_comparisons
def bad():
    result = original()
    result["comparisons"][-1]["matches"] = [("G1", "A1", "DEMO_ONLY_NOT_A_CREDENTIAL", 88)]
    return result
demo.run_case504_comparisons = bad
raise SystemExit(main(["demo"]))
''',
            '''
from traceveil.v2 import demo
from traceveil.cli import main
def bad():
    raise RuntimeError("DEMO_ONLY_NOT_A_CREDENTIAL /home/demo_user/shop/client.py")
demo.generate_demo_share_sample = bad
raise SystemExit(main(["demo"]))
''',
        ]
        for script in scripts:
            with self.subTest(script=script.splitlines()[1]):
                result = self.process(["-c", script])
                self.assertNotEqual(result.returncode, 0)
                self.assertEqual(result.stdout, "")
                self.assert_private(result)

    def test_network_and_nonpackage_content_reads_are_blocked(self):
        script = r'''
import builtins, io, os, pathlib, socket, sys
from traceveil.cli import main
package = pathlib.Path(sys.argv[1]).resolve() / "src/traceveil"
opened, network = [], []
real_open = io.open
def guarded_open(file, *args, **kwargs):
    if isinstance(file, (str, bytes, os.PathLike)):
        path = pathlib.Path(os.fsdecode(file)).resolve()
        if not path.is_relative_to(package):
            raise AssertionError("unexpected content read")
        opened.append(path)
    return real_open(file, *args, **kwargs)
def blocked_network(*args, **kwargs):
    network.append(True)
    raise AssertionError("network forbidden")
builtins.open = io.open = guarded_open
socket.socket = socket.create_connection = socket.getaddrinfo = blocked_network
code = main(["demo", "--json"])
assert opened and not network
raise SystemExit(code)
'''
        result = self.process(["-c", script, PROJECT])
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual(json.loads(result.stdout)["status"], "PASS")
        self.assert_private(result)

    def test_only_final_share_bytes_changed_is_detected(self):
        for mutation in ("candidate.payload_bytes.replace(b'42', b'88', 1)",
                         "candidate.payload_bytes + b'DEMO_ONLY_NOT_A_CREDENTIAL'"):
            with self.subTest(mutation=mutation):
                script = '''
from dataclasses import replace
from traceveil.v2 import demo
from traceveil.cli import main
original = demo.generate_demo_share_sample
def bad():
    bundle = original()
    candidate = bundle.candidate_jsonl
    changed = replace(candidate, payload_bytes=MUTATION)
    return replace(bundle, candidate_jsonl=changed)
demo.generate_demo_share_sample = bad
raise SystemExit(main(["demo"]))
'''.replace("MUTATION", mutation)
                result = self.process(["-c", script])
                self.assertNotEqual(result.returncode, 0)
                self.assertEqual(result.stdout, "")
                self.assert_private(result)


if __name__ == "__main__":
    unittest.main()
