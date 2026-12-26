"""Run prospectively specified handoffs at the CLI boundary, offline and in fresh folders."""
import argparse
from contextlib import redirect_stderr, redirect_stdout
from io import StringIO
import json
from pathlib import Path
from tempfile import TemporaryDirectory

from tools.roundtrip_cases import fingerprint, scenarios
from traceveil.cli import main as cli
from traceveil.v2.contracts import ContractError
from traceveil.v2.safe_io import write_exclusive_bytes


CASE_SHA256 = '649d071950b8f1558a76ec64206a54ea9b721a4988ff69d4bf50ee9ac4055d92'
_PRIVATE = ('hidden-quay', 'quarry-3912', 'outside-804', 'spare-829', 'OtherPrivateEvent', 'vault-lab', 'unknownlib')


def _invoke(args):
    with redirect_stdout(StringIO()) as output, redirect_stderr(StringIO()) as errors:
        rc = cli(list(map(str, args)))
    raw = output.getvalue() or errors.getvalue()
    return rc, json.loads(raw), output.getvalue() + errors.getvalue()


def _files(folder):
    return {p.name: p.read_bytes() for p in folder.iterdir()}


def _reason(data):
    return data.get('reason') or next(iter(data.get('reason_codes', ())), None) or data.get('error', {}).get('code')


def _trial(case, root):
    paths = [root / f'log-{i}.txt' for i in range(len(case.sources))]
    inputs = ['--lang', case.language, '--ask-table']
    for path, content in zip(paths, case.sources, strict=True):
        path.write_bytes(content.encode())
        inputs.extend(('--source', path))
    if case.modules:
        for item in case.modules:
            inputs.extend(('--allow-module', item))
    else:
        inputs.extend(('--status', '409'))
    if case.layout:
        layout = root / 'layout.json'
        layout.write_bytes(case.layout.encode())
        inputs.extend(('--layout', layout))
    artifact = root / 'sent.md'
    before = _files(root)
    code, data, console = _invoke(['brief', *inputs, '--out', artifact])
    report = {'case': case.case, 'expected': case.expected, 'actual': None, 'reason': _reason(data), 'unmet': []}
    checks = {'export': artifact.exists() == (code == 0),
              'sources': {k: v for k, v in _files(root).items() if k != artifact.name} == before}
    payload = artifact.read_bytes() if artifact.exists() else b''
    if not case.generate:
        if code or not payload:
            report['unmet'] = ['setup'] + [k for k, ok in checks.items() if not ok]
            if any(s in console + payload.decode() for s in _PRIVATE):
                report['unmet'].append('private')
            return report
        lines = payload.decode().split('\n')
        checks['answers'] = (tuple(line for line in lines if line.startswith('| S')) == case.answers
                             and data.get('answer_count') == len(case.answers) and data.get('exit_code') == 0)
        if case.edit:
            old, new = (t.encode() for t in case.edit)
            if not payload.count(old):
                raise ValueError('edit_did_not_apply')
            artifact.write_bytes(payload.replace(old, new))
        if case.reload:
            for path, content in zip(paths, case.reload, strict=True):
                path.write_bytes(content.encode())
        command = ['audit', '--brief', *inputs, '--candidate', artifact]
        if case.reply is not None:
            reply = root / 'received.md'
            reply.write_bytes(case.reply.encode())
            command.extend(('--reply', reply))
        original = _files(root)
        code, data, echoed = _invoke(command)
        console += echoed
        checks['unchanged'] = original == _files(root)
    reason = _reason(data)
    report.update(actual=code, reason=reason)
    checks['decision'] = (type(data.get('exit_code')) is int and data['exit_code'] == code
                          and data.get('status') == ('pass', 'fail', 'error', 'review')[code])
    if case.reason:
        checks['reason'] = reason == case.reason
    if case.gap:
        issues = [data.get('source_issue'), *data.get('issues', [])]
        checks['gap'] = any(i and i.get('severity') == 'review' and
                            f"S{i.get('source')}#{i.get('line') or i.get('record')}" == case.gap for i in issues)
        if case.expected == 1:
            conflict = data.get('brief_conflict') if case.reply is not None else next(iter(data.get('issues', [])), None)
            checks['conflict'] = bool(conflict and conflict.get('severity') == 'fail')
    if case.reply is not None:
        verified = case.reason in ('reply_verified', 'reply_unverified_text')
        checks['scope'] = (data.get('format') == 'traceveil-reply-report-v1'
                           and data.get('scope') == 'cited_table_facts_only'
                           and data.get('brief_verified') is (case.reason != 'brief_not_verified')
                           and data.get('table_verified') is verified
                           and data.get('root_cause_verified') is False and data.get('recommendations_verified') is False)
        if verified:
            checks['references'] = (data.get('checked_references') == data.get('expected_references') == len(case.answers))
        if case.reason == 'brief_not_verified':
            checks['skipped'] = (data.get('checked_references') == data.get('expected_references') == 0
                                 and data.get('reply_line') is None and data.get('brief_reference') is None)
        if case.columns:
            checks['columns'] = tuple(data.get('reply_columns', ())) == case.columns and data.get('reply_line') == case.line
    checks['private'] = not any(s in console + payload.decode() for s in _PRIVATE)
    report['unmet'] = [k for k, ok in checks.items() if not ok]
    return report


def run():
    cases = tuple(scenarios())
    if fingerprint(cases) != CASE_SHA256 or len({c.case for c in cases}) != len(cases):
        raise ValueError('case_set_changed')
    trials = []
    for case in cases:
        with TemporaryDirectory() as folder:
            trials.append(_trial(case, Path(folder)))
    summary = {'cases': len(cases),
               'mismatches': sum(bool(t['unmet']) or t['actual'] != t['expected'] for t in trials),
               'not_reached': sum(t['actual'] is None for t in trials),
               'wrong_decisions': sum(t['actual'] is not None and t['expected'] != t['actual'] for t in trials),
               'false_pass': sum(t['actual'] == 0 and t['expected'] != 0 for t in trials),
               'false_block': sum(t['expected'] == 0 and t['actual'] not in (0, None) for t in trials),
               **{label: sum(t['actual'] == code for t in trials)
                  for code, label in enumerate(('pass', 'fail', 'error', 'review'))}}
    return {'format': 'traceveil-roundtrip-bench-v1', 'cases_sha256': CASE_SHA256,
            'synthetic_only': True, 'model_calls': 0, 'summary': summary, 'trials': trials}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--out', type=Path, help='Write a new report without replacing an existing file.')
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
