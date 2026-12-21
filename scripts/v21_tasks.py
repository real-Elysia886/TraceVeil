"""TraceVeil V2.1 read-only planner. No Concord connection or automatic assignment."""

import argparse
from collections import Counter
from dataclasses import asdict, dataclass
from graphlib import CycleError, TopologicalSorter
import json
from pathlib import Path
import re
import sys

BOOK = Path(__file__).resolve().parents[1] / "docs" / "v2.1" / "tasks.zh-CN.md"
LABELS = ("依赖", "独立测试", "技术方案", "验收标准", "复验方法")
PAIR = r"V21-\d{2}-\d{2}"


@dataclass(frozen=True)
class Card:
    id: str
    title: str
    role: str
    dependencies: tuple[str, ...]
    test: str
    method: str
    acceptance: str
    replay: str
    line: int


def parse(text: str) -> dict[str, Card]:
    cards = {}
    phase = None
    lines = text.splitlines()
    for index, row in enumerate(lines):
        if row.startswith("## "):
            phase = row[3:5]
        if not row.startswith("### "):
            continue
        title = re.fullmatch(rf"### ({PAIR}) · (.+)", row)
        where = f"{BOOK.name}:{index+1}"
        if not title or title[1][4:6] != phase:
            raise ValueError(f"{where} 标题或阶段号有误")
        key, name = title.groups()
        if key + "-T" in cards:
            raise ValueError(f"{where} 重复编号 {key}")
        fields = {}
        for item in lines[index+1:]:
            if item.startswith("#"):
                break
            if not item.strip():
                continue
            field = re.fullmatch(r"- \*\*(.+?)\*\* (.+)", item)
            if not field or field[1] not in LABELS or field[1] in fields or not field[2].strip():
                raise ValueError(f"{where} 未知、空白或重复字段")
            fields[field[1]] = field[2]
        if set(fields) != set(LABELS):
            raise ValueError(f"{where} {key} 任务字段不完整")
        deps = [] if fields["依赖"] == "无" else re.split(r"\s*[,，]\s*", fields["依赖"])
        if len(set(deps)) != len(deps) or not all(re.fullmatch(PAIR, x) for x in deps):
            raise ValueError(f"{where} 前置编号错误或重复")
        common = dict(title=name, test=fields["独立测试"], replay=fields["复验方法"], line=index+1)
        t, i = key + "-T", key + "-I"
        cards[t] = Card(t, role="codex", dependencies=tuple(x + "-I" for x in deps),
                        method="独立构造真值和测试，在修前副本执行并封存证据。不得改产品。",
                        acceptance="正反例能区分，记录修前实际与预期、样本摘要及复跑命令。仅结束测试准备。",
                        **common)
        cards[i] = Card(i, role="antigravity", dependencies=(t,), method=fields["技术方案"],
                        acceptance=fields["验收标准"], **common)
    if not cards:
        raise ValueError("任务册为空")
    for card in cards.values():
        for dep in card.dependencies:
            if dep not in cards:
                raise ValueError(f"{card.id} 未知前置 {dep}")
    try:
        TopologicalSorter({k: c.dependencies for k, c in cards.items()}).prepare()
    except CycleError as exc:
        raise ValueError("依赖环 " + " → ".join(exc.args[1])) from exc
    return cards


def queue(cards, *, role=None, done=(), busy=(), blocked=(), review=(), approved=None):
    """review means assigned for independent review. Never counts as completion."""
    taken = set()
    for state in (done, busy, blocked, review):
        if len(state) != len(set(state)) or taken.intersection(state):
            raise ValueError("同一编号重复或状态互斥")
        taken.update(state)
    unknown = (taken | set(approved or ())) - cards.keys()
    if unknown:
        raise ValueError("未知编号 " + ", ".join(sorted(unknown)))
    if approved is not None and len(set(approved)) != len(approved):
        raise ValueError("派单编号重复")
    for key in review:
        if not key.endswith("-I"):
            raise ValueError("只有 I 卡可进入独立验收")
    verified = set(done)
    for key in sorted(verified | set(review)):
        missing = set(cards[key].dependencies) - verified
        if missing:
            raise ValueError(f"{key} 缺前置证据 " + ", ".join(sorted(missing)))
    result = []
    if role in (None, "codex"):
        result.extend(("REVIEW", cards[k]) for k in review)
    for key in cards if approved is None else approved:
        c = cards[key]
        if key in taken or (role and c.role != role):
            continue
        if verified.issuperset(c.dependencies):
            result.append(("TEST" if key.endswith("-T") else "BUILD", c))
    return result


def describe(card, action=None):
    print(f"{card.id} · {card.title}  [{BOOK.name}:{card.line}]")
    print("角色", card.role, "· I 卡必须由 Codex 独立验收")
    print("依赖", ", ".join(card.dependencies) or "无")
    for label, value in zip(LABELS[1:], [card.test, card.method, card.acceptance, card.replay]):
        print(f"{label}　{value}")
    if card.id.endswith("-T"):
        print("以下是后续 I 卡的产品目标，T 只负责先验证修前差异。")
        print(action.acceptance)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("check", help="检查任务、角色和依赖")
    commands.add_parser("show", help="查看完整编号的卡").add_argument("id")
    pick = commands.add_parser("ready", help="用人工核对的状态预览，未传状态时从空状态计算")
    pick.add_argument("--role", choices=("antigravity", "codex"))
    for flag in ("done", "busy", "blocked", "review", "approved"):
        pick.add_argument("--" + flag, nargs="+", metavar="ID")
    pick.add_argument("--json", action="store_true")
    args = parser.parse_args(argv)
    try:
        cards = parse(BOOK.read_text(encoding="utf-8-sig"))
        if args.command == "check":
            stages = Counter(c[4:6] for c in cards if c.endswith("-T"))
            if set(stages) != {f"{n:02}" for n in range(1, 7)}:
                raise ValueError("应有 01 至 06 阶段")
            print(f"{len(cards)//2} 组，{len(cards)} 卡，依赖无环，起始 T 卡 {len(queue(cards))} 张")
            print("各阶段组数", " ".join(f"{k}={v}" for k, v in stages.items()))
        elif args.command == "show":
            if args.id not in cards:
                raise ValueError(f"未知编号 {args.id}")
            describe(cards[args.id], cards[args.id[:-1] + "I"])
        else:
            result = queue(cards, role=args.role, done=args.done or (), busy=args.busy or (),
                           blocked=args.blocked or (), review=args.review or (), approved=args.approved)
            if args.json:
                data = [dict(action=a, actor="codex" if a == "REVIEW" else c.role, card=asdict(c))
                        for a, c in result]
                print(json.dumps(data, ensure_ascii=False, indent=2))
            else:
                print("只读预览。REVIEW 仅指已指派给本端的 I 卡，其他候选须核对派单。")
                for action, c in result:
                    print(f"{action:6} {c.id} · {c.title}")
                if not result:
                    print("无就绪工作，请核对依赖、分派和证据。")
    except (OSError, ValueError) as exc:
        parser.error(str(exc))


if __name__ == "__main__":
    for stream in (sys.stdout, sys.stderr):
        stream.reconfigure(encoding="utf-8")
    main()
