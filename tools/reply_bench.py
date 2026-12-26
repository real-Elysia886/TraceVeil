"""Independent, offline, synthetic cited-reply controls. No model calls or private files."""

from __future__ import annotations

import argparse
from collections import Counter, defaultdict
from dataclasses import dataclass, replace
from hashlib import sha256
import json
from pathlib import Path

from tools.handoff_bench import Case, _jsonl, cases, sql_truth
from traceveil.v2.brief import prepare_brief
from traceveil.v2.contracts import ContractError, InputKind, LocalDiagnosticQuery, QueryKind
from traceveil.v2.ingest import paste_input, read_sources
from traceveil.v2.reply import check_reply
from traceveil.v2.safe_io import write_exclusive_bytes


@dataclass(frozen=True)
class Claim:
    status: int
    event: str
    line: int
    count: int
    pairs: tuple[tuple[int, int], ...]


def controls(case: Case) -> tuple[Claim, ...]:
    """Group SQL answers without consulting the generated brief or its verifier."""
    groups = defaultdict(list)
    for gateway, application, event, line in sql_truth(case):
        groups[event, line].append((gateway, application))
    return tuple(Claim(case.status, event, line, len({g for g, _ in pairs}), tuple(pairs))
                 for (event, line), pairs in groups.items())


def render(rows: tuple[Claim, ...], alternate: bool = False) -> bytes:
    out = ['| HTTP | Event | Line | Requests | Evidence |', '| --- | --- | --- | --- | --- |']
    for row in rows:
        arrow = ' → ' if alternate else '->'
        pairs = ', '.join(f'S1#{g}{arrow}S2#{a}' for g, a in row.pairs)
        name = f'`{row.event}`' if alternate else row.event
        out.append(f'| {row.status} | {name} | {row.line} | {row.count} | {pairs} |')
    ending = '\r\n' if alternate else '\n'
    return (ending.join(out) + ending).encode()


def variants(rows: tuple[Claim, ...]):
    """Labels are assigned at construction. A swap changes bindings while preserving all cited pairs."""
    first, *rest = rows
    yield 'original', 0, rows
    yield 'presentation', 0, tuple(replace(r, pairs=r.pairs[::-1]) for r in reversed(rows))
    for mutation, edits in (
        ('wrong_status', {'status': 200}), ('wrong_line', {'line': first.line+1}),
        ('wrong_event', {'event': 'KeyError'}), ('inflated_count', {'count': first.count+1}),
        ('unknown_pair', {'pairs': ((999, 1), *first.pairs[1:])}),
        ('duplicate_pair', {'pairs': first.pairs + first.pairs[:1]}),
    ):
        yield mutation, 1, (replace(first, **edits), *rest)
    yield 'drop_group', 1, tuple(rest)
    if rest:
        second = rest[0]
        yield 'rebind_facts', 1, (
            replace(first, pairs=second.pairs, count=second.count),
            replace(second, pairs=first.pairs, count=first.count), *rest[1:],
        )
    if len(first.pairs) > 1:
        remaining = first.pairs[1:]
        yield 'drop_reference', 1, (replace(first, pairs=remaining, count=len({g for g, _ in remaining})), *rest)
    yield 'extra_prose', 3, rows
    yield 'no_table', 3, None


def measure(case: Case) -> dict:
    sources = read_sources([paste_input(_jsonl(rows).decode('ascii'), declared_kind=InputKind.REQUEST_JSONL)
                            for rows in (case.gateway, case.app)])
    query = LocalDiagnosticQuery(QueryKind.HTTP_STATUS, status_filter=case.status)
    original = prepare_brief(sources, query, ask_table=True)
    claims = controls(case)
    wanted = Counter(pair for claim in claims for pair in claim.pairs)
    if original.exit_code or original.answer_count != wanted.total():
        raise ValueError('benchmark_brief_failed')
    trials = []
    for name, expected, rows in variants(claims):
        observed = Counter(pair for row in rows or () for pair in row.pairs)
        body = render(rows, name == 'presentation') if rows is not None else b'No tabulated evidence.\n'
        if name == 'extra_prose':
            body += b'Additional unverified hypothesis.\n'
        result = check_reply(sources, original.payload_bytes, body, query, ask_table=True)
        trials.append({
            'variant': name, 'expected': expected, 'actual': result.exit_code, 'reason': result.reason,
            'count_matches': observed.total() == wanted.total(), 'pairs_match': observed == wanted,
            'reply_sha256': sha256(body).hexdigest(),
        })
    return {'case': case.name, 'source_sha256': sha256(case.input_bytes).hexdigest(),
            'references': wanted.total(), 'groups': len(claims), 'trials': trials}


def run() -> dict:
    examples = [measure(case) for case in cases()]
    totals = {}
    for code, label in ((0, 'valid'), (1, 'conflict'), (3, 'manual')):
        items = [t for case in examples for t in case['trials'] if t['expected'] == code]
        totals[label] = {'n': len(items), 'count_matches': sum(t['count_matches'] for t in items),
                         'pairs_match': sum(t['pairs_match'] for t in items),
                         **{s: sum(t['actual'] == n for t in items)
                            for n, s in enumerate(('pass', 'fail', 'error', 'review'))}}
    return {'format': 'traceveil-reply-bench-v1', 'synthetic_only': True, 'model_calls': 0,
            'cases': examples, 'summary': totals}


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--out', type=Path, help='Optional new JSON file for the complete per-case report.')
    args = parser.parse_args(argv)
    report = run()
    if args.out is not None:
        try:
            write_exclusive_bytes(args.out, (json.dumps(report, indent=2) + '\n').encode('ascii'))
        except ContractError as exc:
            print(exc.code)
            return 2
    print(json.dumps(report['summary'], indent=2))
    return int(any(t['actual'] != t['expected'] for case in report['cases'] for t in case['trials']))


if __name__ == '__main__':
    raise SystemExit(main())
