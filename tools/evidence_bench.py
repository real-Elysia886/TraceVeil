"""Run pre-labelled synthetic handoff probes against the importable TraceVeil CLI."""
import argparse
from contextlib import redirect_stderr, redirect_stdout
from dataclasses import asdict
from hashlib import sha256
from io import StringIO
import json
from pathlib import Path
from tempfile import TemporaryDirectory

from tools.evidence_cases import Case, cases
from traceveil.cli import main as cli
from traceveil.v2.contracts import ContractError
from traceveil.v2.safe_io import write_exclusive_bytes


def _invoke(*args):
    with redirect_stdout(StringIO()) as output, redirect_stderr(StringIO()) as errors:
        code = cli([str(x) for x in args])
    return code, json.loads(output.getvalue() or errors.getvalue())


def _measure(case: Case, root: Path) -> dict:
    paths = [root / f's{i}.txt' for i in range(len(case.sources))]
    inputs = [part for path in paths for part in ('--source', path)]
    for path, text in zip(paths, case.sources, strict=True):
        if case.restore is not None and case.operation.startswith('audit-'):
            text = text.replace(json.dumps(case.restore), '"local-known-good"')
        path.write_bytes(text.encode())
    if case.layout:
        (root / 'layout.json').write_bytes(case.layout.encode())
        inputs += ['--layout', root / 'layout.json']
    if case.modules:
        inputs += [part for name in case.modules for part in ('--allow-module', name)]
    else:
        inputs += ['--status', '503', '--kind', 'request-jsonl']
    candidate = root / 'handoff.txt'
    op = case.operation.removeprefix('audit-')
    generator = 'brief' if op == 'reply' else op
    if op == 'reply':
        inputs += ['--ask-table']
    options = ['--format', 'jsonl'] if generator != 'brief' else []
    code, report = _invoke(generator, *inputs, *options, '--out', candidate)
    emitted = candidate.exists()
    consistent = emitted == (code == 0)
    if code == 0 and emitted and generator == 'brief' and case.answer:
        content = candidate.read_bytes().decode().splitlines()
        consistent &= tuple(s for s in content if s.startswith('| S')) == case.answer
    if case.operation.startswith('audit-'):
        if code != 0 or not emitted:
            raise RuntimeError(f'{case.name}: could not generate control (exit {code})')
        if case.restore is not None:
            for path, text in zip(paths, case.sources, strict=True):
                path.write_bytes(text.encode())
        if case.alias is not None:
            rows = [json.loads(line) for line in candidate.read_bytes().splitlines()]
            if len(rows) != 3:
                raise RuntimeError('unexpected control file')
            for row in rows[1:]:
                row['fields']['request'] = case.alias
            candidate.write_bytes(''.join(json.dumps(r) + '\n' for r in rows).encode())
        flags = {'prepare': [], 'disclose': ['--disclosure'], 'brief': ['--brief'],
                 'reply': ['--brief', '--reply', root / 'reply.md']}[op]
        if op == 'reply':
            (root / 'reply.md').write_bytes(case.reply.encode())
        code, report = _invoke('audit', *flags, *inputs, '--candidate', candidate)
        if case.restore is not None and op == 'reply':
            consistent &= report.get('checked_references') == 0 and report.get('table_verified') is False
    reasons = report.get('reason_codes') or [r['code'] for r in report.get('issues', [])]
    return {'case': case.name, 'expected': case.expected, 'actual': code, 'consistent': consistent,
            'reason': report.get('brief_issue') or report.get('reason') or (reasons[0] if reasons else None)}


def run():
    probes = list(cases())
    frozen = json.dumps([asdict(c) for c in probes], sort_keys=True, separators=(',', ':')).encode()
    results = []
    for case in probes:
        with TemporaryDirectory() as d:
            results.append(_measure(case, Path(d)))
    summary = {
        'cases': len(results), 'mismatches': sum(t['actual'] != t['expected'] or not t['consistent'] for t in results),
        'false_pass': sum(t['actual'] == 0 and t['expected'] != 0 for t in results),
        'false_block': sum(t['actual'] != 0 and t['expected'] == 0 for t in results),
        **{name: sum(t['actual'] == code for t in results)
           for code, name in enumerate(('pass', 'fail', 'error', 'review'))},
    }
    return {'format': 'traceveil-evidence-bench-v1', 'synthetic_only': True, 'model_calls': 0,
            'cases_sha256': sha256(frozen).hexdigest(), 'summary': summary, 'trials': results}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--out', type=Path, help='Write a new JSON report including individual cases.')
    args = parser.parse_args(argv)
    result = run()
    if args.out:
        try:
            write_exclusive_bytes(args.out, (json.dumps(result, indent=2) + '\n').encode('ascii'))
        except ContractError as exc:
            print(exc.code)
            return 2
    print(json.dumps(result['summary'], indent=2))
    return int(result['summary']['mismatches'] > 0)


if __name__ == '__main__':
    raise SystemExit(main())
