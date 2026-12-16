"""Exercise task selection without needing a live session or changing Concord state."""

from importlib.util import module_from_spec, spec_from_file_location
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

SCRIPT = Path(__file__).resolve().parents[1] / "scripts" / "v2_tasks.py"
spec = spec_from_file_location("v2_tasks", SCRIPT)
planner = module_from_spec(spec)
spec.loader.exec_module(planner)


def example(index, deps="无"):
    return (
        f"### V2-01-{index:02d} · 示例任务\n\n"
        f"- **依赖** {deps}\n"
        "- **技术方案** 输入和输出\n"
        "- **验收标准** 有效\n"
        "- **测试方法** 在临时目录复现\n"
    )


class TaskPlanTests(unittest.TestCase):
    def load(self, *entries):
        with tempfile.TemporaryDirectory() as path:
            directory = Path(path)
            (directory / "tasks-example.zh-CN.md").write_text(
                "## 01 · 示例\n" + "\n".join(entries), encoding="utf-8"
            )
            return planner.read_cards(directory)

    def test_full_graph_can_run_in_waves(self):
        cards = planner.read_cards(planner.DOCS)
        self.assertEqual({c.id[3:5] for c in cards.values()},
                         {f"{n:02d}" for n in range(1, 10)})
        done = set()
        while len(done) < len(cards):
            wave = planner.ready(cards, done, set(), set())
            self.assertTrue(wave, set(cards) - done)
            self.assertTrue(all(set(c.dependencies) <= done for c in wave))
            done.update(c.id for c in wave)
        self.assertFalse(planner.ready(cards, done, set(), set()))

    def test_default_roles_cover_every_wave_exactly_once(self):
        cards = planner.read_cards(planner.DOCS)
        roles = planner.read_roles(planner.DOCS, cards)
        self.assertEqual(cards.keys(), roles.keys())
        self.assertEqual(roles["V2-03-10"], "antigravity")
        self.assertEqual(roles["V2-04-03"], "codex")
        done = set()
        while len(done) < len(cards):
            ready = planner.ready(cards, done, set(), set())
            queues = [planner.select_queue(cards, ready, roles, role) for role in planner.ROLES]
            self.assertCountEqual([c for queue in queues for c in queue], ready)
            chosen = {queue[0].id for queue in queues if queue}
            self.assertTrue(chosen, set(cards) - done)
            done.update(chosen)

    def test_first_dispatch_and_review_order(self):
        cards = planner.read_cards(planner.DOCS)
        roles = planner.read_roles(planner.DOCS, cards)
        a, b, c, d, e, f, g, h = [f"V2-01-{n:02d}" for n in range(1, 9)]

        def queue(done, busy, approved):
            ready = planner.ready(cards, done, busy, set())
            return [x.id for x in planner.select_queue(cards, ready, roles, "codex", approved)]

        self.assertEqual(queue(set(), set(), [b, c]), [b, c])
        self.assertEqual(queue(set(), {a, b}, [b, c, d]), [c])
        # A quick review of 02 must leave room for 03 if it has not started yet.
        self.assertEqual(queue({b}, {a}, [c, d]), [c, d])
        self.assertEqual(queue({b}, {a, c}, [d, g]), [d, g])
        self.assertEqual(queue({a, b, c, d}, {e}, [f, g]), [g])
        self.assertEqual(queue({a, b, c, d, e}, set(), [f, g]), [f, g])
        done = {a, b, c, d, e, f, g}
        self.assertFalse(queue(done, set(), [h]))
        ready = planner.ready(cards, done, set(), set())
        self.assertEqual(planner.select_queue(cards, ready, roles, "antigravity", [h]), [cards[h]])

    def test_dispatch_is_ordered_and_cannot_override_readiness(self):
        cards = planner.read_cards(planner.DOCS)
        roles = planner.read_roles(planner.DOCS, cards)
        a, b, c, d, g = ["V2-01-" + n for n in ("01", "02", "03", "04", "07")]
        ready = planner.ready(cards, set(), set(), {c})
        self.assertEqual(planner.select_queue(cards, ready, roles, "codex", [g, d, c, b, a]),
                         [cards[g], cards[b]])
        self.assertEqual(planner.select_queue(cards, ready, roles, approved=[a]), [cards[a]])
        self.assertEqual(planner.select_queue(cards, ready, roles, "codex", []), [])
        for approved in ([b, b], [b, "unknown"]):
            with self.assertRaises(ValueError):
                planner.select_queue(cards, ready, roles, "codex", approved)

    def test_assignment_table_validation(self):
        cards = self.load(example(1), example(2))
        with tempfile.TemporaryDirectory() as path:
            root = Path(path)
            table = root / "dual.zh-CN.md"
            row = "| 01 | 01 | 02 | 说明 |"
            table.write_text(row, encoding="utf-8")
            self.assertEqual(planner.read_roles(root, cards),
                             {"V2-01-01": "antigravity", "V2-01-02": "codex"})
            for malformed in ("", row + "\n" + row, "| 01 | 01 | 01,02 | 重复 |",
                              "| 01 | 01 | - | 缺卡 |", "| 01 | 01,03 | 02 | 未知 |",
                              "| 01 | 01 | 02 |"):
                table.write_text(malformed, encoding="utf-8")
                with self.subTest(malformed=malformed), self.assertRaises(ValueError):
                    planner.read_roles(root, cards)

    def test_independent_branches_when_desktop_is_blocked(self):
        cards = planner.read_cards(planner.DOCS)
        done = set()
        while wave := planner.ready(cards, done, set(), {"V2-04-10"}):
            done.update(c.id for c in wave)
        self.assertIn("V2-09-03", done)
        self.assertNotIn("V2-04-10", done)

    def test_busy_and_blocked_do_not_unlock_dependents(self):
        cards = self.load(example(1), example(2), example(3, "V2-01-01, V2-01-02"))
        first, second, third = cards
        self.assertFalse(planner.ready(cards, set(), {first}, {second}))
        self.assertEqual(planner.ready(cards, {first}, set(), set()), [cards[second]])
        self.assertEqual(planner.ready(cards, {first, second}, set(), set()), [cards[third]])

    def test_bad_states_are_rejected(self):
        cards = self.load(example(1), example(2, "V2-01-01"))
        first, second = cards
        for done, busy in [({first}, {first}), ({second}, set()), ({"unknown"}, set())]:
            with self.subTest(done=done), self.assertRaises(ValueError):
                planner.ready(cards, done, busy, set())

    def test_invalid_cards_are_rejected(self):
        sample = example(1)
        for entries in [
            [], [sample, sample], [sample.replace("V2-01-", "V2-02-")],
            [sample.split("- **测试方法**")[0]], [sample + "- **依赖** 无\n"],
            [example(1, "V2-01-01")], [example(2, "V2-01-01")],
            [sample, example(2, "V2-01-01, V2-01-01")],
            [example(1, "V2-01-02"), example(2, "V2-01-01")],
        ]:
            with self.subTest(entries=entries), self.assertRaises(ValueError):
                self.load(*entries)

    def test_cli_runs_from_another_directory(self):
        with tempfile.TemporaryDirectory() as directory:
            def run(*args):
                return subprocess.run([sys.executable, str(SCRIPT), *args], cwd=directory,
                                      capture_output=True, encoding="utf-8", timeout=20)
            result = run("ready", "--done", "V2-01-02", "--busy", "V2-01-01",
                         "--blocked", "V2-01-07", "--json")
            self.assertEqual(result.returncode, 0, result.stderr)
            keys = {c["id"] for c in json.loads(result.stdout)}
            self.assertIn("V2-01-04", keys)
            self.assertFalse(keys & {"V2-01-01", "V2-01-02", "V2-01-05", "V2-01-07"})
            self.assertIn("技术方案", run("show", "V2-01-04").stdout)
            self.assertIn("antigravity", run("show", "V2-01-01").stdout)
            dispatch = run("ready", "--role", "codex", "--approved", "V2-01-03",
                           "V2-01-02", "V2-01-01", "V2-01-04", "--json")
            self.assertEqual(dispatch.returncode, 0, dispatch.stderr)
            self.assertEqual([c["id"] for c in json.loads(dispatch.stdout)],
                             ["V2-01-03", "V2-01-02"])
            self.assertEqual(run("ready", "--approved", "unknown").returncode, 2)
            self.assertEqual(run("ready", "--role", "unassigned").returncode, 2)
            self.assertEqual(run("check").returncode, 0)
            error = run("show", "unknown")
            self.assertEqual(error.returncode, 2)
            self.assertIn("未知任务", error.stderr)
            self.assertEqual(list(Path(directory).iterdir()), [])


if __name__ == "__main__":
    unittest.main()
