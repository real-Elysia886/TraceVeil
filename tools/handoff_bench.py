"""Compare HTTP handoffs on fixed, public synthetic inputs, never real logs.

Run with PYTHONPATH=src and python -m tools.handoff_bench. A pinned local
LogVeil checkout is opt-in. The comparison never installs or downloads it.
"""

from __future__ import annotations

import argparse
from collections import Counter
from contextlib import redirect_stderr, redirect_stdout
from dataclasses import dataclass
import hashlib
import io
import json
from pathlib import Path
import re
import sqlite3
import subprocess
import sys
from tempfile import TemporaryDirectory
from typing import Any

from traceveil.cli import main as cli
from traceveil.v2.brief import audit_brief
from traceveil.v2.contracts import InputKind, LocalDiagnosticQuery, QueryKind
from traceveil.v2.disclosure import audit_request_disclosure
from traceveil.v2.ingest import paste_input, read_sources
from traceveil.v2.safe_io import write_exclusive_bytes
from traceveil.v2.service import audit_candidate

# Pin the audited text of the five upstream Python files. Copy just those
# bytes into a fresh directory and isolate imports from user paths and caches.
LOGVEIL_REVISION = 'c3617a1d2b0b77954772ae0b474b15edaa29a692'
LOGVEIL_DIGEST = 'a6490bfd115b71a399b1089992c6ffedf5421c0bad90ab4282b0891e092dacdb'
LOGVEIL_RULES = {'extra_patterns': {'REQUEST': r'\bSYN-REQ-[A-Z][0-9]{4}\b'}}
FILES = ('__init__.py', '__main__.py', 'cli.py', 'detectors.py', 'redactor.py')
Answer = tuple[int, int, str, int]


def _jsonl(rows):
    return ''.join(json.dumps(row, separators=(',', ':')) + '\n' for row in rows).encode('ascii')


@dataclass(frozen=True)
class Case:
    name: str
    status: int
    gateway: list[dict[str, Any]]
    app: list[dict[str, Any]]

    @property
    def input_bytes(self):
        return _jsonl(self.gateway + self.app)

    @property
    def private(self):
        return {str(row[k]) for row in self.gateway + self.app for k in ('email', 'ip', 'request_id', 'req') if k in row}


def cases() -> list[Case]:
    """Same roles and columns for every method. Each record is one line."""
    def gateway(key, status):
        return {'request_id': f'SYN-REQ-{key}0001', 'status': status, 'email': f'test-{key}@example.invalid'}

    def app(key, event, line):
        return {'req': f'SYN-REQ-{key}0001', 'event': event, 'line': line, 'ip': '192.0.2.101'}

    ga, gb, gc = gateway('A', 504), gateway('B', 200), gateway('C', 504)
    aa, ab, ac = app('A', 'TimeoutError', 42), app('B', 'RetryOK', 88), app('C', 'ConnectionError', 71)
    retry = app('A', 'ReadTimeout', 53)
    return [
        Case('single', 504, [ga], [aa]),
        Case('reordered', 504, [ga, gb], [ab, aa]),
        Case('two-targets', 504, [ga, gb, gc], [ac, ab, aa]),
        Case('identical-retries', 504, [ga, gb, ga], [aa, ab]),
        Case('many-to-many', 504, [ga, ga, gc], [aa, ac, retry]),
        Case('same-diagnostic', 504, [ga, gc], [app('C', 'TimeoutError', 42), aa]),
        Case('other-status', 502, [ga, gateway('B', 502), gc], [ac, aa, ab]),
        Case('sparse', 504, [gb] * 15 + [ga] + [gb] * 16, [ab] * 4 + [aa] + [ab] * 27),
    ]


def sql_truth(case: Case) -> list[Answer]:
    """Independent SQL oracle using original physical positions and type tags."""
    conn = sqlite3.connect(':memory:')
    try:
        conn.execute('CREATE TABLE g (pos INTEGER, rid, status INTEGER)')
        conn.execute('CREATE TABLE a (pos INTEGER, rid, event TEXT, line INTEGER)')
        conn.executemany('INSERT INTO g VALUES (?,?,?)',
                         [(i, row['request_id'], row['status']) for i, row in enumerate(case.gateway, 1)])
        conn.executemany('INSERT INTO a VALUES (?,?,?,?)',
                         [(i, row['req'], row['event'], row['line']) for i, row in enumerate(case.app, 1)])
        return conn.execute('SELECT g.pos,a.pos,event,line FROM g JOIN a ON typeof(g.rid)=typeof(a.rid) '
                            'AND g.rid=a.rid WHERE status=? ORDER BY g.pos,a.pos', (case.status,)).fetchall()
    finally:
        conn.close()


def baseline(case: Case, method: str) -> bytes:
    """A blanket mask, a strong shared alias allowlist, or a scoped per-file alias."""
    keys = {}
    output = []
    for source in (case.gateway, case.app):
        if method == 'per_file':
            keys.clear()
        for row in source:
            key = 'request_id' if 'request_id' in row else 'req'
            alias = keys.setdefault(row[key], f'R{len(keys) + 1}')
            allowed = {key: 'MASK' if method == 'blanket' else alias}
            allowed.update({k: row[k] for k in ('status', 'event', 'line') if k in row})
            output.append(allowed)
    return _jsonl(output)


def _run_traceveil(root: Path, case: Case, method: str) -> bytes | None:
    gateway, app, output = root / 'gateway.jsonl', root / 'app.jsonl', root / f'{case.name}-{method}'
    gateway.write_bytes(_jsonl(case.gateway))
    app.write_bytes(_jsonl(case.app))
    args = ['--source', str(gateway), '--source', str(app), '--status', str(case.status), '--kind', 'request-jsonl']
    flags = ['--format', 'jsonl'] if method == 'disclose' else []
    mode = '--disclosure' if method == 'disclose' else '--brief'
    with redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
        code = cli([method, *args, *flags, '--out', str(output)])
        if code:
            if output.exists() or code == 2:
                raise RuntimeError('traceveil_generation_error')
            return None
        if cli(['audit', mode, *args, '--candidate', str(output)]):
            raise RuntimeError('traceveil_readback_error')
    return output.read_bytes()


def _stage_logveil(checkout: Path, temp: Path) -> None:
    digest = hashlib.sha256()
    contents = {}
    for name in FILES:
        payload = (checkout / 'logveil' / name).read_bytes().replace(b'\r\n', b'\n')
        digest.update(name.encode('ascii') + b'\0' + payload + b'\0')
        contents[name] = payload
    if digest.hexdigest() != LOGVEIL_DIGEST:
        raise ValueError('logveil_source_mismatch')
    (temp / 'logveil').mkdir()
    for name, payload in contents.items():
        (temp / 'logveil' / name).write_bytes(payload)
    (temp / 'rules.json').write_text(json.dumps(LOGVEIL_RULES), encoding='utf-8')


def _run_logveil(temp: Path, case: Case, *, configured: bool) -> bytes:
    # One invocation for both files preserves the strongest shared-alias behavior.
    # Split by known input line counts after checking that output is aligned.
    code = "import sys;sys.path.insert(0,'.');from logveil.cli import main;sys.exit(main())"
    flags = ['--config', 'rules.json'] if configured else []
    result = subprocess.run([sys.executable, '-I', '-S', '-B', '-X', 'utf8', '-c', code, 'redact', *flags],
                            input=case.input_bytes, cwd=temp, capture_output=True, timeout=15, check=False)
    if result.returncode:
        raise RuntimeError('logveil_execution_failed')
    return result.stdout.replace(b'\r\n', b'\n')


def _json_answers(case: Case, raw: bytes, *, disclosure: bool) -> tuple[list[Answer], int]:
    rows = [json.loads(line) for line in raw.splitlines()]
    if disclosure:
        if rows[0]['format'] != 'traceveil-share-v2':
            raise ValueError('bad_envelope')
        entries = [(row['source'], row['record'], row['fields']) for row in rows[1:]]
    else:
        n = len(case.gateway)
        if len(rows) != n + len(case.app):
            raise ValueError('unaligned_output')
        entries = [(1, i, row) for i, row in enumerate(rows[:n], 1)]
        entries.extend((2, i, row) for i, row in enumerate(rows[n:], 1))
    answers = []
    for src, i, g in entries:
        if src != 1 or g.get('status') != case.status:
            continue
        for ref, j, a in entries:
            if ref == 2 and g['request' if disclosure else 'request_id'] == a['request' if disclosure else 'req']:
                answers.append((i, j, a['event'], a['line']))
    return answers, sum(len(fields) for _, _, fields in entries)


def _brief_answers(case: Case, raw: bytes) -> list[Answer]:
    lines = raw.decode().splitlines()
    if not lines[0].startswith(f'## HTTP {case.status} '):
        raise ValueError('unexpected_query')
    output = []
    for line in lines[lines.index('| --- | --- | --- | ---: |') + 1:]:
        g, a, event, num = (cell.strip() for cell in line.strip('|').split('|'))
        if not (g.startswith('S1#') and a.startswith('S2#') and re.fullmatch(r'`[A-Za-z0-9_.]+`', event)):
            raise ValueError('unexpected_cell')
        output.append((int(g[3:]), int(a[3:]), event.strip('`'), int(num)))
    return output


def score(case: Case, method: str, raw: bytes | None, expected: list[Answer]) -> dict[str, Any]:
    if raw is None:
        return {'status': 'blocked'}
    try:
        if method == 'brief':
            answers, fields = _brief_answers(case, raw), None
        else:
            answers, fields = _json_answers(case, raw, disclosure=method == 'disclose')
    except (ValueError, KeyError, IndexError, TypeError):
        return {'status': 'unscorable'}
    # The fixture canaries contain no escapes. Also check decoded JSON to avoid
    # treating simple JSON re-escaping as redaction.
    visible = raw.decode('utf-8')
    if method != 'brief':
        visible += '\n' + '\n'.join(str(json.loads(line)) for line in raw.splitlines())
    residuals = sum(token in visible for token in case.private)
    return {'status': 'measured', 'answer_count': len(answers), 'exact': Counter(answers) == Counter(expected),
            'same_count': len(answers) == len(expected), 'residual_values': residuals,
            'data_fields': fields, 'bytes': len(raw)}


def _audit(case: Case, method: str, data: bytes) -> int:
    query = LocalDiagnosticQuery(QueryKind.HTTP_STATUS, status_filter=case.status)
    native = method in ('disclose', 'brief')
    # LogVeil received one joined stream. Keep that same original line order
    # when verifying the raw output. Do not rewrite or annotate its candidates.
    inputs = (case.gateway, case.app) if native else (case.gateway + case.app,)
    sources = read_sources([paste_input(_jsonl(rows).decode(), declared_kind=InputKind.REQUEST_JSONL)
                            for rows in inputs])
    if method == 'disclose':
        return audit_request_disclosure(sources, data, target_status=case.status, header_version=2).exit_code
    if method == 'brief':
        return audit_brief(sources, data, query).exit_code
    return audit_candidate(sources, data, query=query, profile='request', external_mapping='external-jsonl-v1').exit_code


def _mutations(case: Case, method: str, data: bytes):
    """Change a confirmed answer or its scope. Mutants are never vendor output."""
    if method == 'brief':
        lines = data.decode().splitlines()
        first = lines.index('| --- | --- | --- | ---: |') + 1
        row = lines[first]
        for name, edited in [('line', re.sub(r'\d+ \|$', '9999 |', row)),
                             ('pair', row.replace('S2#1 ', 'S2#2 ') if 'S2#1 ' in row else re.sub(r'S2#\d+', 'S2#1', row)),
                             ('extra', row + '\n' + case.gateway[0]['email'])]:
            yield name, ('\n'.join([*lines[:first], edited, *lines[first+1:]]) + '\n').encode()
        yield 'drop', ('\n'.join(lines[:first] + lines[first+1:]) + '\n').encode()
        return
    objects = [json.loads(r) for r in data.splitlines()]
    if method == 'disclose':
        i = next(i for i, row in enumerate(objects) if row.get('source') == 2)
        row = objects[i]['fields']
        key = 'request'
    else:
        i = len(case.gateway) + sql_truth(case)[0][1] - 1
        row = objects[i]
        key = 'req'
    old = dict(row)
    for name, change in [('line', {'line': 9999}), ('extra', {'email': case.gateway[0]['email']})]:
        row.update(change)
        yield name, _jsonl(objects)
        row.clear()
        row.update(old)
    yield 'drop', _jsonl(objects[:i] + objects[i+1:])
    # Only report same-count alias swaps that actually change the SQL answer.
    for other in objects[i+1:]:
        fields = other.get('fields', other)
        if key in fields and fields[key] != row[key]:
            fields[key], row[key] = row[key], fields[key]
            trial = _jsonl(objects)
            fields[key], row[key] = row[key], fields[key]
            check = score(case, method, trial, sql_truth(case))
            if check.get('same_count') and not check['exact']:
                yield 'pair', trial
                break


def _controls(case: Case, method: str, data: bytes, expected: list[Answer]) -> dict[str, Any]:
    controls = {'valid': _audit(case, method, data)}
    for change, candidate in _mutations(case, method, data):
        check = score(case, method, candidate, expected)
        if check.get('exact') and not check['residual_values']:
            raise RuntimeError('unchanged_control')
        if change == 'pair' and not check.get('same_count'):
            raise RuntimeError('unmatched_control_count')
        controls[change] = _audit(case, method, candidate)
    return controls


def run(checkout: Path | None = None) -> dict[str, Any]:
    records = []
    methods = ['blanket', 'per_file', 'shared', 'disclose', 'brief']
    with TemporaryDirectory() as name:
        temp = Path(name)
        if checkout is not None:
            _stage_logveil(checkout, temp)
            methods += ['logveil_default', 'logveil_configured']
        for case in cases():
            expected = sql_truth(case)
            results = {}
            for method in methods:
                if method in ('brief', 'disclose'):
                    data = _run_traceveil(temp, case, method)
                elif method.startswith('logveil_'):
                    data = _run_logveil(temp, case, configured=method == 'logveil_configured')
                else:
                    data = baseline(case, method)
                results[method] = score(case, method, data, expected)
                if data is not None and method in ('brief', 'disclose', 'shared', 'logveil_configured'):
                    results[method]['audit_exits'] = _controls(case, method, data, expected)
            records.append({'case': case.name, 'http_status': case.status, 'input_bytes': len(case.input_bytes),
                            'input_sha256': hashlib.sha256(case.input_bytes).hexdigest(),
                            'expected_answers': len(expected), 'distinct_canaries': len(case.private), 'results': results})
    return {'format': 'traceveil-handoff-benchmark-v1', 'synthetic': True, 'split': 'public-dev',
            'logveil': {'status': 'not_run'} if checkout is None else {
                'status': 'measured', 'version': '1.0.0', 'matched_source_revision': LOGVEIL_REVISION,
                'normalized_python_digest': LOGVEIL_DIGEST, 'configured_rules': LOGVEIL_RULES,
                'one_process_per_case': True}, 'summary': summarize(records, methods), 'cases': records}


def summarize(records: list[dict[str, Any]], methods: list[str]) -> dict[str, Any]:
    """Recalculate totals from per-case results for the CLI and the offline lab."""
    summary = {}
    for method in methods:
        all_rows = [row['results'][method] for row in records]
        measured = [row for row in all_rows if row['status'] == 'measured']
        summary[method] = {
            'cases': len(records), 'measured': len(measured),
            'blocked': sum(r['status'] == 'blocked' for r in all_rows),
            'unscorable': sum(r['status'] == 'unscorable' for r in all_rows),
            'exact': sum(r['exact'] for r in measured),
            'same_count_wrong_answer': sum(r['same_count'] and not r['exact'] for r in measured),
            'with_residual': sum(r['residual_values'] > 0 for r in measured),
            'exact_without_residual': sum(r['exact'] and not r['residual_values'] for r in measured),
            'total_bytes': sum(r['bytes'] for r in measured),
            'data_fields': None if method == 'brief' else sum(r['data_fields'] for r in measured),
        }
        controls = [r['audit_exits'] for r in measured if 'audit_exits' in r]
        if controls:
            bad = [rc for group in controls for key, rc in group.items() if key != 'valid']
            summary[method]['audit'] = {
                'valid_pass': sum(group['valid'] == 0 for group in controls), 'valid_total': len(controls),
                'tampered_total': len(bad), 'pair_total': sum('pair' in group for group in controls),
                'false_accept': bad.count(0), 'detected': bad.count(1), 'error': bad.count(2), 'review': bad.count(3),
            }
    return summary


def passed(report: dict[str, Any]) -> bool:
    """A review is not a detection. Strictly gate both native workflows."""
    for method in ('disclose', 'brief'):
        row = report['summary'][method]
        controls = row.get('audit', {})
        if (not report['cases'] or row['exact_without_residual'] != len(report['cases'])
                or controls.get('valid_pass') != len(report['cases']) or not controls.get('pair_total')
                or controls['detected'] != controls['tampered_total']):
            return False
    return True


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--logveil-source', type=Path, help='Explicit local checkout, pinned source only.')
    parser.add_argument('--out', type=Path, help='Optional new JSON file. Never overwrite.')
    args = parser.parse_args()
    report = run(args.logveil_source)
    if args.out:
        write_exclusive_bytes(args.out, (json.dumps(report, indent=2, sort_keys=True) + '\n').encode())
    print(json.dumps(report['summary'], indent=2))
    return 0 if passed(report) else 1


if __name__ == '__main__':
    raise SystemExit(main())
