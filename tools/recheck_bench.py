"""Check decisions, physical coordinates and unchanged inputs across five public CLI paths."""
import argparse
from contextlib import redirect_stderr, redirect_stdout
from dataclasses import asdict
from hashlib import sha256
from io import StringIO
import json
from pathlib import Path
from tempfile import TemporaryDirectory

from tools.recheck_cases import Check, scenarios
from traceveil.cli import main as cli
from traceveil.v2.contracts import ContractError
from traceveil.v2.safe_io import write_exclusive_bytes


def _invoke(*args):
    with redirect_stdout(StringIO()) as out, redirect_stderr(StringIO()) as err:
        code = cli([str(arg) for arg in args])
    return code, json.loads(out.getvalue() or err.getvalue())


def _edit_line(payload, brief):
    if brief:
        old, new = b' | 317 |\n', b' | 318 |\n'
    else:
        old, new = b'"line":317', b'"line":318'
    if payload.count(old) != 1:
        raise ValueError('expected one code line to change')
    return payload.replace(old, new)


def _measure(case: Check, root: Path):
    inputs = []
    originals = [root / f's{i}.txt' for i in range(len(case.original))]
    for src, path in zip(case.original, originals, strict=True):
        path.write_bytes(src.encode())
        inputs.extend(('--source', path))
    if case.modules:
        for name in case.modules:
            inputs.extend(('--allow-module', name))
    else:
        inputs.extend(('--status', '429'))
    if case.layout:
        config = root / 'layout.json'
        config.write_bytes(case.layout.encode())
        inputs.extend(('--layout', config))
    brief = case.op in ('brief', 'reply', 'generate')
    if brief:
        inputs.extend(('--lang', case.lang, '--ask-table'))
    artifact = root / 'artifact.txt'
    generator = 'brief' if brief else ('disclose' if case.op == 'disclose' else 'prepare')
    extra = [] if brief else ['--kind', 'request-jsonl', '--format', 'jsonl']
    code, report = _invoke(generator, *inputs, *extra, '--out', artifact)
    checks = {'export': artifact.exists() == (code == 0),
              'unchanged': all(p.read_bytes() == t.encode() for p, t in zip(originals, case.original, strict=True))}
    if case.op != 'generate':
        if code or not artifact.exists():
            return {'case': case.name, 'expected': case.expected, 'actual': None,
                    'reason': (report.get('reason_codes') or ['setup_error'])[0], 'unmet': ['control']}
        payload = artifact.read_bytes()
        if brief and case.answers:
            checks['answers'] = tuple(t for t in payload.decode().splitlines() if t.startswith('| S')) == case.answers
        if case.edit:
            payload = _edit_line(payload, brief)
            artifact.write_bytes(payload)
        if case.reloaded:
            for src, path in zip(case.reloaded, originals, strict=True):
                path.write_bytes(src.encode())
        packet = root / 'packet.json'
        reply = root / 'reply.md'
        if case.op == 'reply':
            reply.write_bytes(case.reply.encode())
        command = {
            'full': ('audit', '--kind', 'request-jsonl'),
            'explain': ('explain', '--json', '--replay-out', packet),
            'disclose': ('audit', '--disclosure', '--kind', 'request-jsonl'),
            'brief': ('audit', '--brief'),
            'reply': ('audit', '--brief', '--reply', reply),
        }[case.op]
        before = {p: p.read_bytes() for p in root.iterdir()}
        code, report = _invoke(*command, *inputs, '--candidate', artifact)
        checks['unchanged'] &= before == {p: p.read_bytes() for p in root.iterdir()}
        if case.op == 'reply':
            checks['scope'] = report.get('root_cause_verified') is False and report.get('recommendations_verified') is False
            if case.reloaded or case.edit:
                checks['abstained'] = (report.get('checked_references') == 0 and report.get('table_verified') is False
                                       and report.get('brief_verified') is False)
        if case.gap:
            notes = [report.get('source_issue')] + list(report.get('issues', []))
            checks['located'] = any(note and (note.get('source'), note.get('line') or note.get('record')) == case.gap
                                    and note.get('severity') == 'review' for note in notes)
        if case.op == 'explain':
            checks['replay'] = not packet.exists() and report.get('replay_available') is False
    checks['redacted'] = not any(x in str(report) for x in ('west-opaque', 'res-314', '/private/', 'toolshed.sub', 'tzdata'))
    reasons = report.get('reason_codes') or [i['code'] for i in report.get('issues', [])]
    reason = report.get('brief_issue') or report.get('reason') or next(iter(reasons), None)
    return {'case': case.name, 'expected': case.expected, 'actual': code, 'reason': reason,
            'unmet': [k for k, ok in checks.items() if not ok]}


def run():
    cases = list(scenarios())
    frozen = json.dumps([asdict(c) for c in cases], sort_keys=True, separators=(',', ':')).encode()
    results = []
    for item in cases:
        with TemporaryDirectory() as folder:
            results.append(_measure(item, Path(folder)))
    summary = {'cases': len(results),
               'mismatches': sum(bool(t['unmet']) or t['expected'] != t['actual'] for t in results),
               'not_reached': sum(t['actual'] is None for t in results),
               'wrong_decisions': sum(t['actual'] is not None and t['expected'] != t['actual'] for t in results),
               'false_pass': sum(t['actual'] == 0 and t['expected'] != 0 for t in results),
               'false_block': sum(t['actual'] not in (0, None) and t['expected'] == 0 for t in results),
               **{name: sum(t['actual'] == code for t in results)
                  for code, name in enumerate(('pass', 'fail', 'error', 'review'))}}
    return {'format': 'traceveil-recheck-bench-v1', 'synthetic_only': True, 'model_calls': 0,
            'cases_sha256': sha256(frozen).hexdigest(), 'summary': summary, 'trials': results}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--out', type=Path, help='Optional new JSON report with individual results.')
    args = parser.parse_args(argv)
    result = run()
    if args.out:
        try:
            write_exclusive_bytes(args.out, (json.dumps(result, indent=2) + '\n').encode('ascii'))
        except ContractError as error:
            print(error.code)
            return 2
    print(json.dumps(result['summary'], indent=2))
    return int(bool(result['summary']['mismatches']))


if __name__ == '__main__':
    raise SystemExit(main())
