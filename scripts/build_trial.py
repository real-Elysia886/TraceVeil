"""Build an unsigned Win64 trial in a new directory and test exactly what ships.

From the checkout root on Windows x64, with the build tools already installed:
    py -3.13 -I -B scripts/build_trial.py --out-dir <new-folder-outside-checkout>
"""
from __future__ import annotations

import argparse
from hashlib import sha256
import importlib.metadata
import importlib.util
import json
import ntpath
from pathlib import Path, PureWindowsPath
import platform
import struct
import subprocess
import sys
from tempfile import TemporaryDirectory
from zipfile import ZIP_DEFLATED, ZipFile, ZipInfo

ROOT = Path(__file__).resolve().parents[1]
if __name__ == '__main__':
    sys.path[:0] = [str(ROOT / 'src'), str(ROOT)]

from tools.desktop_build import build_windows_desktop_artifact, run_real_window_smoke
from tools.handoff_lab import build_page
from tools.manifest import link_rejection_reason
from tools.package_audit import PackageAuditError, build_environment, build_wheel_candidate, copy_build_inputs
from traceveil.v2.safe_io import write_exclusive_bytes


EXAMPLES = (
    'replies/verified.md', 'replies/wrong-line.md', 'replies/extra-text.md',
    'grouped_http/layout.json', 'grouped_http/alpha-gateway.jsonl', 'grouped_http/alpha-app.jsonl',
    'grouped_http/beta-gateway.jsonl', 'grouped_http/beta-app.jsonl',
)
CLI_CASES = (
    ('verified', 0, 'reply_verified'), ('wrong-line', 1, 'reply_fact_mismatch'),
    ('extra-text', 3, 'reply_unverified_text'),
)
BENCHMARKS = ('evidence', 'reply', 'recheck', 'roundtrip')
ZIP_NAME = 'TraceVeil-Win64.zip'
LAB_NAME = 'TraceVeil-Lab.html'


class TrialError(RuntimeError):
    """Only fixed messages can reach the public build report."""


def _require(ok, code):
    if not ok:
        raise TrialError(code)


def _hash(data: bytes) -> str:
    return sha256(data).hexdigest()


def _local_file(root: Path, name: str) -> bytes:
    path = root
    for part in name.split('/'):
        _require(part not in ('', '.', '..') and not PureWindowsPath(part).drive and '\\' not in part, 'invalid_input')
        path = path / part
        _require(not link_rejection_reason(path, root), 'linked_input')
    _require(path.is_file(), 'missing_input')
    return path.read_bytes()


def _licenses() -> dict[str, bytes]:
    package = importlib.metadata.distribution('pyinstaller')
    terms = [f for f in package.files or () if str(f).endswith('.dist-info/COPYING.txt')]
    _require(len(terms) == 1, 'missing_pyinstaller_license')
    return {
        'licenses/windows-notices.md': _local_file(ROOT, 'docs/v2/windows-notices.md'),
        'licenses/Python.txt': (Path(sys.base_prefix) / 'LICENSE.txt').read_bytes(),
        'licenses/PyInstaller.txt': package.locate_file(terms[0]).read_bytes(),
    }


def _reserved(part: str) -> bool:
    if hasattr(ntpath, 'isreserved'):
        return ntpath.isreserved(part)
    return PureWindowsPath(part).is_reserved()


def _archive(path: Path, files: dict[str, bytes]) -> dict[str, str]:
    """Write deterministic member ordering and an inventory over the exact inputs."""
    seen = {'checksums.sha256'}
    inventory = {}
    for name, data in sorted(files.items()):
        parts = name.split('/')
        _require(not any(p in ('', '.', '..') or p.endswith((' ', '.')) or _reserved(p)
                         for p in parts) and not any(c in name for c in '\\:*?"<>|')
                 and name.isprintable() and name.casefold() not in seen, 'invalid_archive_name')
        seen.add(name.casefold())
        inventory[name] = _hash(data)
    checksums = ''.join(f'{digest}  {name}\n' for name, digest in inventory.items()).encode()
    with ZipFile(path, 'x') as archive:
        for name, payload in sorted([*files.items(), ('checksums.sha256', checksums)]):
            archive.writestr(ZipInfo('TraceVeil/' + name), payload, compress_type=ZIP_DEFLATED, compresslevel=7)
    return {**inventory, 'checksums.sha256': _hash(checksums)}


def _read_back(path: Path, inventory: dict[str, str], destination: Path) -> None:
    """Extract only the in-memory build inventory into a fresh temporary tree."""
    destination.mkdir()
    with ZipFile(path) as archive:
        expected = sorted('TraceVeil/' + name for name in inventory)
        _require(archive.namelist() == expected, 'archive_members_changed')
        for name, digest in inventory.items():
            target = destination / name
            target.parent.mkdir(exist_ok=True, parents=True)
            with target.open('xb') as stream:
                stream.write(archive.read('TraceVeil/' + name))
            _require(_hash(target.read_bytes()) == digest, 'archive_changed')


def _run(python: Path, args: list[str], cwd: Path, expected: int = 0, *, probes: bool = False) -> bytes:
    # A clean work directory can import just the copied probe scripts. All other
    # commands are isolated even from that directory. Never invoke a shell.
    options = ['-B', '-s'] if probes else ['-I', '-B']
    result = subprocess.run([str(python), *options, '-m', *args], env=build_environment(isolated=True),
                            cwd=cwd, capture_output=True, stdin=subprocess.DEVNULL, timeout=120)
    _require(result.returncode == expected, 'installed_' + args[0].replace('.', '_') + '_failed')
    return result.stdout


def _installed_cli(dst: Path, wheel: str, work: Path) -> dict:
    env = work / 'isolated'
    _run(Path(sys.executable), ['venv', str(env)], work)
    python = env / 'Scripts/python.exe'
    _run(python, ['pip', '--isolated', 'install', '--no-index', '--no-deps', str(dst / 'cli' / wheel)], work)
    target = work / 'sample.md'
    _run(python, ['traceveil', 'brief', '--demo', '--ask-table', '--out', str(target)], dst)
    _require(target.read_bytes().endswith(b'| S1#1 | S2#1 | `TimeoutError` | 42 |\n'), 'demo_answer_changed')
    decisions = []
    for name, code, reason in CLI_CASES:
        result = json.loads(_run(python, ['traceveil', 'audit', '--brief', '--demo', '--ask-table',
                                        '--candidate', str(target), '--reply', f'examples/replies/{name}.md'], dst, code))
        _require(result['reason'] == reason and result['exit_code'] == code
                 and result['table_verified'] is (code != 1) and result['root_cause_verified'] is False
                 and result['recommendations_verified'] is False, 'reply_decision_changed')
        if name == 'wrong-line':
            _require(result.get('reply_columns') == ['Line'] and result['reply_line'] == 3
                     and result['brief_reference'] == 'S1#1->S2#1', 'reply_position_changed')
        decisions.append(code)
    grouped = work / 'grouped.md'
    inputs = [token for file in EXAMPLES if file.startswith('grouped_http/') and file.endswith('.jsonl')
              for token in ('--source', 'examples/' + file)]
    inputs.extend(['--status', '502', '--layout', 'examples/grouped_http/layout.json'])
    _run(python, ['traceveil', 'brief', *inputs, '--out', str(grouped)], dst)
    checked = json.loads(_run(python, ['traceveil', 'audit', '--brief', *inputs, '--candidate', str(grouped)], dst))
    _require(checked['answer_count'] == 3, 'grouping_mismatch')
    probes = work / 'probes'
    (probes / 'tools').mkdir(parents=True)
    for script in ('__init__', 'handoff_bench', 'evidence_cases', 'recheck_cases', 'roundtrip_cases',
                   *(b + '_bench' for b in BENCHMARKS)):
        path = 'tools/' + script + '.py'
        (probes / path).write_bytes(_local_file(ROOT, path))
    tested = {}
    for suite in BENCHMARKS:
        result = probes / (suite + '.json')
        _run(python, ['tools.' + suite + '_bench', '--out', str(result)], probes, probes=True)
        expected = json.loads(_local_file(ROOT, f'docs/v2/{suite}-bench.json'))
        _require(json.loads(result.read_bytes()) == expected, 'installed_' + suite + '_mismatch')
        tested[suite] = expected['summary']
    return {'reply_exit_codes': decisions, 'grouped_answers': 3, 'installed_benchmarks': tested}


def _assemble(work: Path, release: Path) -> dict:
    # Give the two builders the same private copy of the approved project inputs.
    staged = work / 'project'
    copy_build_inputs(ROOT, staged)
    manifest = build_wheel_candidate(staged, work / 'wheel')
    desktop = build_windows_desktop_artifact(staged, work / 'app', mode='pyinstaller')
    wheel = manifest['candidate_filename']
    files = {
        '先读我.md': _local_file(ROOT, 'docs/v2/trial.zh-CN.md'),
        LAB_NAME: build_page(), 'LICENSE.txt': (staged / 'LICENSE').read_bytes(), **_licenses(),
        'cli/' + wheel: (work / 'wheel' / wheel).read_bytes(),
        'cli/candidate_manifest.json': (work / 'wheel/candidate_manifest.json').read_bytes(),
        **{'examples/' + name: _local_file(ROOT, 'examples/' + name) for name in EXAMPLES},
    }
    for path in desktop.artifact_dir.rglob('*'):
        if path.is_file():
            name = path.relative_to(desktop.artifact_dir).as_posix()
            files['desktop/' + name] = _local_file(desktop.artifact_dir, name)
    _require(_hash(files['cli/' + wheel]) == manifest['candidate_sha256']
             and _hash(files['desktop/' + desktop.executable_path.name]) == desktop.executable_sha256
             and manifest['installed_from_isolated_environment'] and not manifest['logical_rebuild_differences'],
             'product_mismatch')
    for source in manifest['source_files']:
        _require(_hash(_local_file(ROOT, source['path'])) == source['sha256'], 'source_changed')
    archive = release / ZIP_NAME
    inventory = _archive(archive, files)
    dst = work / '解压 测试'
    _read_back(archive, inventory, dst)
    empty = work / 'empty'
    empty.mkdir()
    smoke = run_real_window_smoke(dst / 'desktop' / desktop.executable_path.name, work_dir=empty, withdraw=True,
                                  forbidden_dev_paths=[str(ROOT), str(Path.home()), str(work)])
    _require(smoke['ok'] and smoke['smoke_report']['frozen_executable'], 'extracted_desktop_failed')
    reports = _installed_cli(dst, wheel, work)
    write_exclusive_bytes(release / LAB_NAME, (dst / LAB_NAME).read_bytes())
    return {'format': 'traceveil-win64-trial-v1', 'ok': True, 'signed': False, 'synthetic_only': True,
            'archive_sha256': _hash(archive.read_bytes()), 'archive_bytes': archive.stat().st_size,
            'file_count': len(inventory), 'lab_sha256': inventory[LAB_NAME],
            'source_manifest_sha256': manifest['source_manifest_sha256'], 'wheel_sha256': manifest['candidate_sha256'],
            'wheel_steps': manifest['successful_smoke_steps'], 'desktop': desktop.to_public_dict(),
            'extracted_smoke': smoke['smoke_report'], **reports}


def build(out: Path) -> dict:
    _require(not out.is_symlink() and not out.exists(), 'output_exists')
    out = out.resolve()
    _require(not out.is_relative_to(ROOT), 'output_inside_checkout')
    _require(sys.platform == 'win32' and platform.machine().lower() in ('amd64', 'x86_64')
             and struct.calcsize('P') == 8, 'windows_x64_required')
    _require(importlib.util.find_spec('PyInstaller') is not None, 'pyinstaller_required')
    out.parent.mkdir(exist_ok=True, parents=True)
    with TemporaryDirectory(prefix='tv-package-') as work, TemporaryDirectory(prefix='tv-ready-', dir=out.parent) as tmp:
        release = Path(tmp) / 'trial'
        release.mkdir()
        report = _assemble(Path(work), release)
        write_exclusive_bytes(release / 'build.json', (json.dumps(report, indent=2) + '\n').encode('ascii'))
        # Windows rename fails if the output appeared during testing.
        release.rename(out)
    return report


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--out-dir', type=Path, required=True)
    args = parser.parse_args(argv)
    try:
        report = build(args.out_dir)
    except (TrialError, PackageAuditError) as error:
        report = {'ok': False, 'error': str(error)}
    except importlib.metadata.PackageNotFoundError:
        report = {'ok': False, 'error': 'build_dependency_missing'}
    except (OSError, ValueError, RuntimeError, KeyError, subprocess.SubprocessError):
        report = {'ok': False, 'error': 'trial_build_failed'}
    print(json.dumps(report, indent=2))
    return 0 if report['ok'] else 2


if __name__ == '__main__':
    raise SystemExit(main())
