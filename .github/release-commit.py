#!/usr/bin/env python3
import hashlib
import json
import re
import sys
from pathlib import Path

TARGETS = (
    'x86_64-unknown-linux-musl',
    'aarch64-unknown-linux-musl',
    'x86_64-apple-darwin',
    'aarch64-apple-darwin',
)


def main():
    if len(sys.argv) != 3 or not re.fullmatch(r'[0-9]+\.[0-9]+\.[0-9]+', sys.argv[1]):
        sys.exit('Usage: release-commit.py VERSION ARCHIVE_DIRECTORY')
    version = sys.argv[1]
    directory = Path(sys.argv[2])
    archives = {target: directory / f'stoop-{version}-{target}.tar.gz' for target in TARGETS}
    for archive in archives.values():
        if archive.is_symlink() or not archive.is_file():
            sys.exit(f'missing release archive: {archive.name}')
    extras = sorted(path.name for path in directory.glob('stoop-*.tar.gz') if path not in archives.values())
    if extras:
        sys.exit(f'unexpected release archive: {extras[0]}')

    assets = {}
    for target, archive in archives.items():
        digest = hashlib.sha256()
        with archive.open('rb') as source:
            for chunk in iter(lambda: source.read(1024 * 1024), b''):
                digest.update(chunk)
        assets[target] = digest.hexdigest()
    manifest = json.dumps({'v': 1, 'version': version, 'assets': assets}, separators=(',', ':')) + '\n'
    output = Path('action/release.json')
    output.parent.mkdir(parents=True, exist_ok=True)
    with output.open('w', encoding='utf-8', newline='\n') as destination:
        destination.write(manifest)
    sys.stdout.write(manifest)


if __name__ == '__main__':
    main()
