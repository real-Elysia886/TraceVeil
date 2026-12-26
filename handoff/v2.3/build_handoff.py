"""Repackage the pinned review archive plus the checked-in 2.3 handoff materials."""
import argparse
from hashlib import sha256
import io
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
from zipfile import ZipFile, ZipInfo

ROOT = Path(__file__).resolve().parent
PRIOR = 'a6f35ed29c4d8435bf58d27617589ffbbbb26ca275d0d0d1740223c12536edfd'
PREFIX = 'TraceVeil-Final-20261226/'
EXTRAS = (
    'TraceVeil-Handoff.md', 'verify_handoff.py', 'trial/participant.md', 'trial/observer.md',
    'evidence/module-evaluation/expected.json', 'evidence/module-evaluation/results.json',
    'evidence/module-evaluation/replay.py', 'evidence/integration/request-ids.json',
    'evidence/integration/merge-win311.json', 'evidence/integration/merge-win313.json',
    'evidence/integration/merge-cold.json', 'evidence/integration/merge-defense.json',
)


def assemble(review):
    source = review.read_bytes()
    if sha256(source).hexdigest() != PRIOR:
        raise ValueError('Expected the original TraceVeil-Review-20261226.zip')
    with ZipFile(io.BytesIO(source)) as old:
        files = {name.removeprefix('TraceVeil-Review/'): old.read(name) for name in old.namelist()}
    for name in ('SHA256SUMS.txt', 'TraceVeil-Handoff.md', 'verify_handoff.py'):
        del files[name]
    for name in EXTRAS:
        files[name] = (ROOT / name).read_bytes()
    manifest = ''.join(f'{sha256(data).hexdigest()}  {name}\n' for name, data in sorted(files.items()))
    files['SHA256SUMS.txt'] = manifest.encode('utf-8')
    return files


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('review', type=Path)
    parser.add_argument('output', type=Path, help='New ZIP file in an existing directory')
    args = parser.parse_args()
    if args.output.exists() or args.output.is_symlink():
        parser.error('Choose a new ZIP file')
    try:
        files = assemble(args.review)
    except (OSError, ValueError) as exc:
        parser.error(str(exc))
    # Fixed metadata and no recompression keep the bundle reproducible.
    data = io.BytesIO()
    with ZipFile(data, 'w') as archive:
        for name, raw in sorted(files.items()):
            item = ZipInfo(PREFIX + name, date_time=(2026, 12, 26, 0, 0, 0))
            item.create_system = 3
            item.external_attr = 0o100644 << 16
            archive.writestr(item, raw)
    with TemporaryDirectory(prefix='tv-final-') as tmp, ZipFile(data) as archive:
        archive.extractall(tmp)
        subprocess.run([sys.executable, '-I', '-B', 'verify_handoff.py'], cwd=Path(tmp) / PREFIX, check=True)
    with args.output.open('xb') as output:
        output.write(data.getvalue())
    print(sha256(data.getvalue()).hexdigest(), args.output)


if __name__ == '__main__':
    raise SystemExit(main())
