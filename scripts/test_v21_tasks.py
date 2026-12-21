"""Run with python scripts/test_v21_tasks.py. No project or Concord writes."""
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

import v21_tasks as planner


class PlannerTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.text = planner.BOOK.read_text(encoding="utf-8-sig")
        cls.cards = planner.parse(cls.text)

    def actions(self, **kwargs):
        return [(action, c.id) for action, c in planner.queue(self.cards, **kwargs)]

    def test_all_pairs_end_at_independent_review(self):
        self.assertEqual(len(self.cards), 60)
        verified, review = [], []
        while len(verified) < len(self.cards):
            steps = self.actions(done=verified, review=review)
            self.assertTrue(steps)
            for action, key in steps:
                role = self.cards[key].role
                if action == "BUILD":
                    self.assertIn(key[:-1] + "T", verified)
                    self.assertEqual(role, "antigravity")
                    review.append(key)
                else:
                    if action == "REVIEW":
                        review.remove(key)
                    else:
                        self.assertEqual(role, "codex")
                    verified.append(key)
        self.assertFalse(review)
        self.assertFalse(self.actions(done=verified))

    def test_start_and_prepared(self):
        self.assertEqual(self.actions(role="antigravity"), [])
        x, y = "V21-01-01-T", "V21-01-02-T"
        self.assertEqual(self.actions(role="codex", approved=[y, x]), [("TEST", y), ("TEST", x)])
        self.assertEqual(self.actions(role="antigravity", done=[x]), [("BUILD", "V21-01-01-I")])
        self.assertFalse(self.actions(role="codex", approved=[]))

    def test_assignment_does_not_unlock_dependents(self):
        t, i, next_t = "V21-01-01-T", "V21-01-01-I", "V21-01-06-T"
        for state in ("busy", "review", "blocked"):
            self.assertNotIn(("TEST", next_t), self.actions(done=[t], **{state: [i]}))
        self.assertIn(("TEST", next_t), self.actions(done=[t, i]))
        self.assertFalse(self.actions(role="antigravity", done=[t], review=[i]))
        self.assertEqual(self.actions(role="codex", done=[t], review=[i], approved=["V21-01-02-T"]),
                         [("REVIEW", i), ("TEST", "V21-01-02-T")])

    def test_no_performance_claim_required_to_report_a_gap(self):
        done = []
        while wave := self.actions(done=done, blocked=["V21-04-04-I"]):
            done.extend(key for _, key in wave)
        self.assertIn("V21-06-04-I", done)
        self.assertNotIn("V21-04-04-I", done)

    def test_bad_state(self):
        t, i = "V21-01-01-T", "V21-01-01-I"
        for kwargs in (dict(done=[i]), dict(review=[t]), dict(review=[i]),
                       dict(busy=[i], blocked=[i]), dict(approved=[t,t]),
                       dict(approved=["V2-01-01"]), dict(done=[t,i], review=[i])):
            with self.subTest(kwargs=kwargs), self.assertRaises(ValueError):
                self.actions(**kwargs)

    def test_bad_cards(self):
        for text in ("", self.text + "\n" + self.text,
                     self.text.replace("**独立测试**", "**意外**", 1),
                     self.text.replace("**依赖** 无", "**依赖** V21-01-01", 1),
                     self.text.replace("**依赖** 无", "**依赖** V21-99-99", 1)):
            with self.assertRaises(ValueError):
                planner.parse(text)

    def test_cli_from_clean_directory(self):
        with tempfile.TemporaryDirectory() as directory:
            def cli(*args):
                return subprocess.run([sys.executable, str(Path(planner.__file__).resolve()), *args],
                                      cwd=directory, capture_output=True, encoding="utf-8", timeout=20)
            self.assertEqual(cli("check").returncode, 0)
            self.assertIn("验收标准", cli("show", "V21-03-02-I").stdout)
            self.assertEqual(cli("show", "V2-01-01").returncode, 2)
            result = cli("ready", "--role", "codex", "--done", "V21-01-01-T",
                         "--review", "V21-01-01-I", "--approved", "V21-01-02-T", "--json")
            self.assertEqual([row["action"] for row in json.loads(result.stdout)], ["REVIEW","TEST"])
            self.assertEqual(list(Path(directory).iterdir()), [])


if __name__ == "__main__":
    unittest.main()
