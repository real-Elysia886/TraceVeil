"""Replay sealed exception-chain examples using only the supplied handoff wheel."""
import argparse
from hashlib import sha256
import io
import json
import os
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
from zipfile import BadZipFile, ZipFile

HERE = Path(__file__).resolve().parent
PLAN = '1dd1635130648a637275662e4391cb654723095213fc83c3427589fe7a3cdad7'
RESULT = 'efad967421d81027a852df9b31a2c666205cfa9ff01a4e0e8222914a876ddae4'
WINDOWS = '9e2f969d9f7533fa36011a2ea4fa23c146d0bdfc161dc2020fcf8a9317ffc87c'
WHEEL = '76ccf3b828951fa73903cf7c15dc06445a5ed2b15db61b4f123b57524051dae2'
MEMBER = 'TraceVeil/cli/traceveil-0.1.0-py3-none-any.whl'


def require(condition, context):
    if not condition:
        raise ValueError(context)


def sealed(path, digest):
    raw = path.read_bytes()
    require(sha256(raw).hexdigest() == digest, 'digest mismatch for ' + path.name)
    return raw


def inventory(folder):
    return {entry.name: entry.read_bytes() for entry in folder.iterdir()}


def install(archive, work):
    with ZipFile(io.BytesIO(sealed(archive, WINDOWS))) as package:
        require([n for n in package.namelist() if n.endswith('.whl')] == [MEMBER], 'wheel inventory')
        data = package.read(MEMBER)
    require(sha256(data).hexdigest() == WHEEL, 'wheel digest')
    wheel = work / Path(MEMBER).name
    wheel.write_bytes(data)
    env = work / 'venv'
    python = env / ('Scripts/python.exe' if os.name == 'nt' else 'bin/python')
    subprocess.run([sys.executable, '-I', '-m', 'venv', env], cwd=work, check=True, timeout=180)
    subprocess.run([python, '-I', '-m', 'pip', '--isolated', '--disable-pip-version-check',
                    'install', '--no-index', '--no-deps', '--no-cache-dir', wheel],
                   cwd=work, check=True, timeout=120, stdout=subprocess.DEVNULL)
    return python


def cli(python, cwd, *args):
    result = subprocess.run([python, '-I', '-B', '-m', 'traceveil', *args], cwd=cwd,
                            stdin=subprocess.DEVNULL, capture_output=True, timeout=45)
    report = json.loads(result.stdout)
    code = result.returncode
    require(code in (0, 1, 2, 3) and type(report.get('exit_code')) is int
            and code == report['exit_code'] and report['status'] == ('pass', 'fail', 'error', 'review')[code],
            'inconsistent CLI status')
    return code, report


def check_scope(data, why, count):
    skipped = why == 'brief_not_verified'
    verified = why in ('reply_verified', 'reply_unverified_text')
    if not (data['format'] == 'traceveil-reply-report-v1' and data['scope'] == 'cited_table_facts_only'
            and data['brief_verified'] is (not skipped) and data['table_verified'] is verified
            and data['root_cause_verified'] is False and data['recommendations_verified'] is False):
        return False
    if skipped:
        return (data['checked_references'] == data['expected_references'] == 0
                and data['brief_reference'] is None and data['reply_line'] is None)
    return not verified or data['expected_references'] == data['checked_references'] == count


def run_case(python, folder, case):
    folder.mkdir()
    options = ['--ask-table', '--lang', 'en' if case['id'] == 1 else 'zh']
    for number, log in enumerate(case['logs'], 1):
        name = f'input-{number}.txt'
        (folder / name).write_bytes(log.encode('utf-8'))
        options.extend(['--source', name])
    options.extend(['--allow-module', 'painter'])
    full = [*options, '--allow-module', 'gridfmt']
    before = inventory(folder)
    code, brief = cli(python, folder, 'brief', *full, '--out', 'sent.md')
    require(code == 0 and brief['answer_count'] == len(case['rows']), 'brief generation')
    after = inventory(folder)
    payload = after.pop('sent.md')
    require(before == after and b'/demo/worker.py' not in payload, 'input change or path disclosure')
    rows = [line for line in payload.decode('utf-8').splitlines() if line.startswith('| S')]
    require(rows == case['rows'], f"case {case['id']} evidence rows")
    trials = []
    for index, (name, table, expected, reason) in enumerate(case['tests']):
        reply = f'reply-{index}.md'
        (folder / reply).write_bytes(table.encode('utf-8'))
        start = inventory(folder)
        allowed = options if name == 'approval-lost' else full
        actual, data = cli(python, folder, 'audit', '--brief', *allowed, '--candidate', 'sent.md', '--reply', reply)
        ok = (inventory(folder) == start and actual == expected and data['reason'] == reason
              and check_scope(data, reason, len(rows)))
        trials.append(dict(id=case['id'], case=name, expected=expected, actual=actual, reason=data['reason'], ok=ok))
    return rows, trials


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('output', type=Path, help='New JSON file outside the handoff directory')
    parser.add_argument('--archive', type=Path, default=HERE.parents[1] / 'TraceVeil-Win64.zip')
    args = parser.parse_args()
    try:
        dest = args.output.resolve()
        require(not args.output.is_symlink() and not dest.exists() and dest.parent.is_dir()
                and not dest.is_relative_to(HERE.parents[1]), 'choose a new file outside the handoff directory')
        plan = json.loads(sealed(HERE / 'expected.json', PLAN))
        reference = json.loads(sealed(HERE / 'results.json', RESULT))
        report = {'confirmed_rows': [], 'expected_sha256': PLAN, 'wheel_sha256': WHEEL,
                  'script': 'local CLI verification of independently enumerated exception coordinates',
                  'synthetic_only': True, 'trials': []}
        with TemporaryDirectory(prefix='traceveil-modules-') as tmp:
            work = Path(tmp)
            python = install(args.archive, work)
            for case in plan:
                rows, trials = run_case(python, work / str(case['id']), case)
                report['confirmed_rows'].append(rows)
                report['trials'].extend(trials)
        with dest.open('x', encoding='utf-8', newline='\n') as stream:
            stream.write(json.dumps(report, sort_keys=True, indent=2) + '\n')
        require(report == reference and len(report['trials']) == 24 and all(t['ok'] for t in report['trials']),
                'results differ from recorded trials')
    except (ValueError, KeyError, TypeError, OSError, RuntimeError, BadZipFile, subprocess.SubprocessError) as exc:
        print('FAILED', str(exc)[:220], file=sys.stderr)
        return 1
    print('OK 3 briefs, 24 replies matched. Pass 3, block 12, review 9.')
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
