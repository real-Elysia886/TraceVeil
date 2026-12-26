"""Read-only cross-check of this local TraceVeil handoff. No extraction or execution of the archives."""
import hashlib
import io
import json
from pathlib import Path
from zipfile import BadZipFile, ZipFile

BASE = Path(__file__).resolve().parent
EVIDENCE = BASE / 'evidence'
ARCHIVE = '9e2f969d9f7533fa36011a2ea4fa23c146d0bdfc161dc2020fcf8a9317ffc87c'
WHEEL = '76ccf3b828951fa73903cf7c15dc06445a5ed2b15db61b4f123b57524051dae2'
CASES = '649d071950b8f1558a76ec64206a54ea9b721a4988ff69d4bf50ee9ac4055d92'
ORDER = 'c6c90a39dad64a8a1f4fe43d6745df933ab2cae8457932233544212bcdbfb052'


def require(test, label):
    if not test:
        raise ValueError(label)


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def load(name):
    return json.loads((EVIDENCE / name).read_bytes())


def file_checks():
    lines = (BASE / 'SHA256SUMS.txt').read_text(encoding='utf-8').splitlines()
    names = set()
    for line in lines:
        checksum, name = line.split('  ', 1)
        require(Path(name).as_posix() == name and not Path(name).drive and '..' not in Path(name).parts, 'entry path')
        target = (BASE / name).resolve()
        require(target.is_relative_to(BASE) and name not in names and target.is_file(), 'inventory name')
        require(sha(target.read_bytes()) == checksum, 'file mismatch ' + name)
        names.add(name)
    required = {
        'TraceVeil-Handoff.md',
        'TraceVeil-Lab.html',
        'TraceVeil-Source.zip',
        'TraceVeil-Win64.zip',
        'build.json',
        'evidence/final-acceptance.json',
        'evidence/independent_order.py',
        'evidence/integration/merge-cold.json',
        'evidence/integration/merge-defense.json',
        'evidence/integration/merge-win311.json',
        'evidence/integration/merge-win313.json',
        'evidence/integration/request-ids.json',
        'evidence/manifest.json',
        'evidence/module-evaluation/expected.json',
        'evidence/module-evaluation/replay.py',
        'evidence/module-evaluation/results.json',
        'evidence/order-plan.json',
        'evidence/order-result.json',
        'evidence/preflight.json',
        'evidence/roundtrip-bench-before.json',
        'evidence/roundtrip-bench.json',
        'evidence/roundtrip-plan.json',
        'evidence/roundtrip-registration.json',
        'evidence/source-manifest.json',
        'evidence/walkthroughs.json',
        'evidence/win11-ci.json',
        'evidence/win11-cold.json',
        'evidence/win11-defense.json',
        'evidence/win13-ci.json',
        'evidence/win13-cold.json',
        'evidence/win13-defense.json',
        'evidence/wsl11-ci.json',
        'evidence/wsl11-cold.json',
        'evidence/wsl11-defense.json',
        'evidence/wsl13-ci.json',
        'evidence/wsl13-cold.json',
        'evidence/wsl13-defense.json',
        'trial/observer.md',
        'trial/participant.md',
        'verify_handoff.py',
    }
    require(names == required, 'incomplete or unexpected inventory')
    seen = set()
    for path in BASE.rglob('*'):
        require(not path.is_symlink() and not getattr(path, 'is_junction', lambda: False)(), 'linked entry')
        if path.is_file():
            seen.add(path.relative_to(BASE).as_posix())
    require(seen == required | {'SHA256SUMS.txt'}, 'unexpected or missing file in extracted folder')
    return len(names)


def crosscheck_archives(build):
    original = load('source-manifest.json')
    require(len(original) == 275, 'source manifest')
    share = BASE / 'TraceVeil-Win64.zip'
    require(sha(share.read_bytes()) == build['archive_sha256'] == ARCHIVE, 'trial digest')
    require(share.stat().st_size == build['archive_bytes'], 'archive size')
    with ZipFile(BASE / 'TraceVeil-Source.zip') as src, ZipFile(share) as win:
        require(len(src.namelist()) == len(original), 'source count')
        require(set(src.namelist()) == {'TraceVeil/' + k for k in original}, 'source names')
        for k, v in original.items():
            require(sha(src.read('TraceVeil/' + k)) == v, 'source digest ' + k)
        checks = win.read('TraceVeil/checksums.sha256').decode().splitlines()
        names = win.namelist()
        require(len(names) == len(set(names)) == build['file_count'] == len(checks) + 1 == 1019, 'trial inventory')
        actual = {k: sha(win.read(k)) for k in names if k != 'TraceVeil/checksums.sha256'}
        require(actual == {'TraceVeil/' + line[66:]: line[:64] for line in checks}, 'trial contents')
        require(win.read('TraceVeil/先读我.md') == src.read('TraceVeil/docs/v2/trial.zh-CN.md'), 'trial guide')
        require(sha((BASE / 'TraceVeil-Lab.html').read_bytes()) == actual['TraceVeil/TraceVeil-Lab.html'] == build['lab_sha256'], 'lab')
        require(actual['TraceVeil/desktop/traceveil-desktop.exe'] == build['desktop']['executable_sha256'], 'desktop')
        package = json.loads(win.read('TraceVeil/cli/candidate_manifest.json'))
        require(package['source_manifest_sha256'] == build['source_manifest_sha256'], 'package manifest')
        for row in package['source_files']:
            require(original[row['path']] == row['sha256'], 'build input ' + row['path'])
        wh, = [k for k in names if k.endswith('.whl')]
        require(actual[wh] == build['wheel_sha256'] == WHEEL, 'wheel')
        with ZipFile(io.BytesIO(win.read(wh))) as wheel:
            sources = {x for x in wheel.namelist() if x.startswith('traceveil/')}
            require(sources == {x[4:] for x in original if x.startswith('src/traceveil/')}, 'python package contents')
            for member in sources:
                require(sha(wheel.read(member)) == original['src/' + member], 'wheel member')
        for name, count in (('evidence', 71), ('reply', 93), ('recheck', 92), ('roundtrip', 56)):
            bench = json.loads(src.read('TraceVeil/docs/v2/' + name + '-bench.json'))
            require(bench['summary'] == build['installed_benchmarks'][name], 'installed ' + name)
            if name == 'reply':
                observed = sum(len(case['trials']) for case in bench['cases'])
                require(observed == sum(group['n'] for group in bench['summary'].values()), 'reply counts')
            else:
                observed = len(bench['trials'])
                require(observed == bench['summary']['cases'], 'summary count ' + name)
            require(observed == count, 'benchmark size ' + name)
        before = json.loads(src.read('TraceVeil/docs/v2/roundtrip-bench-before.json'))
        after = json.loads(src.read('TraceVeil/docs/v2/roundtrip-bench.json'))
    require(sha((EVIDENCE / 'roundtrip-plan.json').read_bytes()) == CASES == before['cases_sha256'] == after['cases_sha256'], 'first plan')
    plan = load('roundtrip-plan.json')
    require(len(plan) == 56 and len({x['case'] for x in plan}) == 56, 'unique cases')
    for observed in (before, after):
        require([(x['case'], x['expected']) for x in observed['trials']] == [(x['case'], x['expected']) for x in plan], 'expected labels')
    errors = [(x['expected'], x['actual']) for x in before['trials'] if x['expected'] != x['actual']]
    require(len(errors) == 14 and errors.count((3, 0)) == 3 and errors.count((1, 3)) == 11, 'first measurements')
    require(all(t['actual'] == t['expected'] and not t['unmet'] for t in after['trials']), 'roundtrip corrections')
    require([sum(t['actual'] == n for t in after['trials']) for n in range(4)] == [12, 26, 2, 16], 'roundtrip decisions')


def crosscheck_results(build):
    smoke = build['extracted_smoke']
    require(build['ok'] and not build['signed'] and build['synthetic_only'] and len(build['wheel_steps']) == 16, 'build')
    required = ['ok', 'tk_window_created', 'frozen_executable', 'wrong_cell_located', 'reply_edit_recovered',
                'reply_format_recovered', 'duplicate_with_gap_rejected', 'revision_invalidation_verified', 'clear_verified']
    require(all(smoke[k] is True for k in required) and smoke['clipboard_reads'] == 0 and not smoke['leaked_dev_paths'], 'window')
    for env in ('win11', 'win13', 'wsl11', 'wsl13'):
        ci, cold, rehearsal = [load(env + '-' + suffix + '.json') for suffix in ('ci', 'cold', 'defense')]
        require(ci['passed'] and all(s['ok'] for s in ci['steps']), env + ' regression')
        counts = next(s for s in ci['steps'] if s['step'] == 'full_regression')
        skip = int(env.startswith('wsl'))
        require((counts['tests_run'], counts['tests_passed'], counts['tests_failed'], counts['tests_errors'], counts['tests_skipped']) == (969, 969 - skip, 0, 0, skip), env + ' counts')
        require(cold['passed'] and cold['copied_count'] == 275, env + ' cold')
        require(rehearsal['passed'] and rehearsal['offline_verified'] and rehearsal['total_elapsed_seconds'] <= 180, env + ' rehearsal')
        steps = rehearsal['steps'] + rehearsal['handoff_steps']
        require([x['actual_exit'] for x in steps] == [0, 0, 0, 1, 1, 3, 0, 1, 0, 3, 3], env + ' decisions')
        require(all(x['passed'] and x['monitor_verified'] and x['network_attempts'] == 0 for x in steps), env + ' monitor')
    data = load('order-result.json')
    reg = data['registration']
    require(reg['archive_sha256'] == ARCHIVE and reg['wheel_sha256'] == WHEEL, 'order artifact')
    require(reg['script_sha256'] == sha((EVIDENCE / 'independent_order.py').read_bytes()), 'order script')
    require(reg['cases_sha256'] == sha((EVIDENCE / 'order-plan.json').read_bytes()) == ORDER, 'order digest')
    queue = load('order-plan.json')
    require(len(queue) == 24 and {c['id'] for c in queue} == set(range(51855, 51879)), 'order seeds')
    expected = [(c['id'], i, t[0], t[1]) for c in queue for i, t in enumerate(c['trials'])]
    require(len(expected) == 96 and all(x['ok'] and x['expected'] == x['actual'] for x in data['trials']), 'order results')
    require(expected == [(x['seed'], x['variant'], x['actual'], x['reason']) for x in data['trials']], 'order cases')
    require(load('final-acceptance.json')['ok'] and load('manifest.json')['replay_identical'], 'acceptance')


def crosscheck_examples(build):
    source = BASE / 'TraceVeil-Source.zip'
    require(sha(source.read_bytes()) == '75703d6809ede97e28f995125b031109d57e0eb617c94f839a808c13f5d9302a', 'source version')
    with ZipFile(source) as src:
        for suffix in ('-before', ''):
            name = 'roundtrip-bench' + suffix + '.json'
            require((EVIDENCE / name).read_bytes() == src.read('TraceVeil/docs/v2/' + name), 'measurement ' + name)
    reg = load('roundtrip-registration.json')
    require(reg['n'] == 56 and reg['cases_sha256'] == sha((EVIDENCE / 'roundtrip-plan.json').read_bytes()), 'registration')
    require(reg['wheel_sha256'] == load('manifest.json')['previous_wheel_sha256'], 'previous artifact')
    require(load('roundtrip-bench.json')['summary']['mismatches'] == 0, 'round trips')
    example = load('walkthroughs.json')
    require(example['wheel_sha256'] == build['wheel_sha256'], 'guide version')
    for lang in ('zh', 'en'):
        item = example['tutorials'][lang]
        require(item['exits'] == [0, 0, 0, 1, 0] and item['files'] == ['sample.md'], 'tutorial ' + lang)
        require(item['wrong_column'] == ['Line'] and item['wrong_row'] == 3 and item['correction'] == 'reply_verified', 'tutorial correction')
    seq = example['group_example']
    require([item['exit_code'] for item in seq] == [0, 3, 1, 0], 'example decisions')
    require(seq[2]['reason_codes'] == ['brief_link_conflict', 'brief_placeholder_request_id'], 'example reasons')
    require([(i['source'], i['record']) for i in seq[2]['issues']] == [(1, 1), (1, 2)], 'example locations')


def crosscheck_integration():
    for name in ('merge-win311', 'merge-win313'):
        ci = load('integration/' + name + '.json')
        suite, = [step for step in ci['steps'] if step['step'] == 'full_regression']
        require(ci['passed'] and all(step['ok'] for step in ci['steps']), name)
        require(suite['tests_run'] == suite['tests_passed'] == 969, name + ' total')
    cold = load('integration/merge-cold.json')
    require(cold['passed'] and cold['copied_count'] == 275, 'merged cold start')
    defense = load('integration/merge-defense.json')
    steps = defense['steps'] + defense['handoff_steps']
    require(defense['passed'] and defense['offline_verified'] and len(steps) == 11, 'merged rehearsal')
    require(all(x['passed'] and x['monitor_verified'] and x['network_attempts'] == 0 for x in steps), 'merged steps')
    require([x['actual_exit'] for x in steps] == [0, 0, 0, 1, 1, 3, 0, 1, 0, 3, 3], 'merged decisions')
    preflight = load('preflight.json')
    require(preflight['overall_status'] == 'pending_confirmation', 'preflight state')
    require([x['code'] for x in preflight['items'] if x['status'] != 'pass'] == ['missing_human_receipts'],
            'preflight boundary')
    typed = load('integration/request-ids.json')
    require(typed['source_commit'] == '52f2e052ed41eb79a8ad84b47074516b435b529e', 'source commit')
    require(typed['synthetic_only'] is True and len(typed['controls']) == 4, 'control count')
    for n, control in enumerate(typed['controls']):
        old, new = control['earlier'], control['merged']
        expected = [3, 3, 3, 0] if n < 3 else [0, 0, 0, 1]
        require(new['key'] == old['key'] == ('-', '   ', '[REDACTED]', None)[n], 'control identifier')
        require(new['expected'] == old['expected'] == new['actual'] == expected and new['ok'], 'typed ID')
        require(old['actual'] == ([0, 0, 0, 2] if n < 3 else expected), 'earlier ID')
        require(len(new['rows']) == expected[-1] and '88' not in str(new['rows']), 'filtered answer')


def crosscheck_modules():
    module = EVIDENCE / 'module-evaluation'
    expected_sha = '1dd1635130648a637275662e4391cb654723095213fc83c3427589fe7a3cdad7'
    result_sha = 'efad967421d81027a852df9b31a2c666205cfa9ff01a4e0e8222914a876ddae4'
    cases = load('module-evaluation/expected.json')
    report = load('module-evaluation/results.json')
    require(sha((module / 'expected.json').read_bytes()) == report['expected_sha256'] == expected_sha, 'module plan')
    require(sha((module / 'results.json').read_bytes()) == result_sha, 'module record')
    require(report['synthetic_only'] is True and report['wheel_sha256'] == WHEEL, 'module version')
    require([c['id'] for c in cases] == [0, 1, 2] and all(len(c['tests']) == 8 for c in cases), 'module cases')
    require([c['rows'] for c in cases] == report['confirmed_rows'], 'module evidence')
    expected = [(c['id'], key, code, why) for c in cases for key, _, code, why in c['tests']]
    trials = report['trials']
    require(expected == [(t['id'], t['case'], t['actual'], t['reason']) for t in trials], 'module decisions')
    require(all(t['expected'] == t['actual'] and t['ok'] is True for t in trials), 'module results')
    require([sum(t['actual'] == k for t in trials) for k in range(4)] == [3, 12, 0, 9], 'module counts')
    require('待填' in (BASE / 'trial/observer.md').read_text(encoding='utf-8'), 'blank observation form')
    require('观察依据' not in (BASE / 'trial/participant.md').read_text(encoding='utf-8'), 'participant tasks')


def main():
    if not (BASE / 'SHA256SUMS.txt').is_file():
        print('CHECK FAILED missing SHA256SUMS.txt. Run the verifier inside the extracted final ZIP.')
        return 1
    try:
        total = file_checks()
        build = json.loads((BASE / 'build.json').read_bytes())
        crosscheck_archives(build)
        crosscheck_results(build)
        crosscheck_examples(build)
        crosscheck_integration()
        crosscheck_modules()
    except (ValueError, KeyError, IndexError, OSError, RuntimeError, TypeError, BadZipFile, EOFError) as exc:
        print('CHECK FAILED', type(exc).__name__, str(exc)[:140])
        return 1
    print('OK', total, 'files checked. Source 275, archive 1019, round trips 56, SQLite checks 96, module replies 24, merge checks passed.')
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
