"""Read TraceVeil's V2 task cards. This tool neither reads nor writes Concord state."""

import argparse
from collections import Counter
from dataclasses import asdict, dataclass
from graphlib import CycleError, TopologicalSorter
import json
from pathlib import Path
import re
import sys


DOCS = Path(__file__).resolve().parents[1] / "docs" / "v2"
ID = r"V2-\d{2}-\d{2}"
LABELS = ("依赖", "技术方案", "验收标准", "测试方法")
ROLES = ("antigravity", "codex")


@dataclass(frozen=True)
class Card:
    id: str
    title: str
    dependencies: tuple[str, ...]
    method: str
    acceptance: str
    test: str
    source: str
    line: int


def read_cards(directory: Path) -> dict[str, Card]:
    cards: dict[str, Card] = {}
    for path in sorted(directory.glob("tasks-*.zh-CN.md")):
        lines = path.read_text(encoding="utf-8-sig").splitlines()
        stage = None
        for i, line in enumerate(lines):
            if line.startswith("## "):
                stage = line[3:5]
            if not line.startswith("### "):
                continue
            where = f"{path.name}:{i+1}"
            match = re.fullmatch(rf"### ({ID}) · (.+)", line)
            if not match or not match[2].strip() or match[1][3:5] != stage:
                raise ValueError(f"{where} 任务标题或阶段号错误")
            key, title = match.groups()
            if key in cards:
                raise ValueError(f"{where} 重复任务 {key}")
            fields = {}
            for j in range(i + 1, len(lines)):
                row = lines[j].strip()
                if row.startswith("#"):
                    break
                if not row:
                    continue
                field = re.fullmatch(r"- \*\*(.+?)\*\*\s+(.+)", row)
                if not field or field[1] not in LABELS or field[1] in fields:
                    raise ValueError(f"{path.name}:{j+1} {key} 字段错误或重复")
                fields[field[1]] = field[2].strip()
            missing = [name for name in LABELS if not fields.get(name)]
            if missing:
                raise ValueError(f"{where} {key} 缺少 {', '.join(missing)}")
            deps = fields["依赖"]
            parents = () if deps == "无" else tuple(re.split(r"\s*[,，]\s*", deps))
            if len(set(parents)) != len(parents) or key in parents:
                raise ValueError(f"{where} {key} 依赖重复或自引用")
            cards[key] = Card(key, title, parents, fields["技术方案"], fields["验收标准"],
                              fields["测试方法"], path.name, i + 1)
    if not cards:
        raise ValueError("没有找到任务卡")
    graph = {c.id: c.dependencies for c in cards.values()}
    for key, deps in graph.items():
        for dep in deps:
            if dep not in graph:
                raise ValueError(f"{key} 引用了不存在的任务 {dep}")
    try:
        TopologicalSorter(graph).prepare()
    except CycleError as e:
        raise ValueError("依赖环 " + " -> ".join(e.args[1])) from e
    return dict(sorted(cards.items()))


def read_roles(directory: Path, cards: dict[str, Card]) -> dict[str, str]:
    """Use the two numbered columns of the published division of work."""
    path = directory / "dual.zh-CN.md"
    roles = {}
    stages = set()
    for number, line in enumerate(path.read_text(encoding="utf-8-sig").splitlines(), 1):
        if not re.match(r"^\|\s*\d{2}\s*\|", line):
            continue
        stage, *columns = (part.strip() for part in line.strip("| ").split("|"))
        where = f"{path.name}:{number}"
        if stage in stages or len(columns) != 3:
            raise ValueError(f"{where} 分工表阶段重复或列数错误")
        stages.add(stage)
        for role, column in zip(ROLES, columns[:2]):
            if column == "-":
                continue
            for item in re.split(r"\s*[,，]\s*", column):
                key = f"V2-{stage}-{item}"
                if key not in cards:
                    raise ValueError(f"{where} 分工表出现未知任务 {key}")
                if key in roles:
                    raise ValueError(f"{where} 重复分配 {key}")
                roles[key] = role
    missing = cards.keys() - roles.keys()
    if missing:
        raise ValueError("未分配任务 " + ", ".join(sorted(missing)))
    return roles


def ready(cards, done, busy, blocked):
    unavailable = done | busy | blocked
    unknown = unavailable - cards.keys()
    if unknown:
        raise ValueError("未知任务 " + ", ".join(sorted(unknown)))
    if done & busy or done & blocked or busy & blocked:
        raise ValueError("同一任务不能有多个状态")
    for key in sorted(done):
        missing = set(cards[key].dependencies) - done
        if missing:
            raise ValueError(f"{key} 的完成列表缺少前置证据 {', '.join(sorted(missing))}")
    return [c for c in cards.values()
            if c.id not in unavailable and done.issuperset(c.dependencies)]


def select_queue(cards, options, roles, role=None, approved=None):
    """Intersect ready work with a role and/or an explicitly ordered dispatch."""
    available = {c.id: c for c in options if role is None or roles[c.id] == role}
    if approved is None:
        return list(available.values())
    unknown = set(approved) - cards.keys()
    if unknown:
        raise ValueError("派单含未知任务 " + ", ".join(sorted(unknown)))
    if len(set(approved)) != len(approved):
        raise ValueError("派单含重复任务")
    return [available[key] for key in approved if key in available]


def describe(c, role):
    print(f"{c.id} · {c.title}  [{c.source}:{c.line}]")
    print(f"双端默认主责　{role}")
    values = [", ".join(c.dependencies) or "无", c.method, c.acceptance, c.test]
    for label, value in zip(LABELS, values):
        print(f"{label}　{value}")


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="cmd", required=True)
    commands.add_parser("check", help="校验任务卡、依赖图与双端分工")
    commands.add_parser("show", help="读取一张卡").add_argument("id")
    pick = commands.add_parser("ready", help="按传入的状态筛出候选，默认空状态")
    for name in ("done", "busy", "blocked"):
        pick.add_argument("--" + name, nargs="+", default=[], metavar="ID")
    pick.add_argument("--role", choices=ROLES, help="按双端默认主责筛选，仅供计划")
    pick.add_argument("--approved", nargs="+", metavar="ID",
                      help="仅返回本次派单中已就绪的卡，保留派单顺序，不校验授权来源")
    pick.add_argument("--json", action="store_true", help="输出完整候选卡数组")
    args = parser.parse_args(argv)
    try:
        cards = read_cards(DOCS)
        roles = read_roles(DOCS, cards)
        counts = Counter(c.id[3:5] for c in cards.values())
        missing = {f"{i:02d}" for i in range(1, 10)} - counts.keys()
        if missing:
            raise ValueError("任务册缺少阶段 " + ", ".join(sorted(missing)))
        if args.cmd == "check":
            print("任务", len(cards), "· 依赖图无环 · 起始候选",
                  len(ready(cards, set(), set(), set())))
            print("各阶段", "  ".join(f"{k}={v}" for k, v in counts.items()))
            totals = Counter(roles.values())
            print("双端默认主责", "  ".join(f"{r}={totals[r]}" for r in ROLES))
        elif args.cmd == "show":
            if args.id not in cards:
                raise ValueError(f"未知任务 {args.id}")
            describe(cards[args.id], roles[args.id])
        else:
            options = ready(cards, set(args.done), set(args.busy), set(args.blocked))
            options = select_queue(cards, options, roles, args.role, args.approved)
            if args.json:
                print(json.dumps([asdict(c) for c in options], ensure_ascii=False, indent=2))
            elif options:
                for c in options:
                    print(f"{c.id} · {c.title}")
            else:
                print("当前输入下无候选。请核对派单、主责、依赖、认领和阻塞状态。")
    except (ValueError, OSError) as error:
        parser.error(str(error))


if __name__ == "__main__":
    for stream in (sys.stdout, sys.stderr):
        stream.reconfigure(encoding="utf-8")
    main()
