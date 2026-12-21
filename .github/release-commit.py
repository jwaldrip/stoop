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


def cache_generation():
    path = Path('src/trace/version.rs')
    source = path.read_bytes().replace(b'\r\n', b'\n')
    markers = list(re.finditer(rb'^// (BEGIN|END) recorder versions(?:\n|\Z)', source, re.M))
    if [marker.group(1) for marker in markers] != [b'BEGIN', b'END']:
        sys.exit(f'{path}: expected exactly one BEGIN/END recorder versions block')
    block = source[markers[0].end():markers[1].start()]
    if not re.search(rb'^[ \t]*pub[ \t]+const[ \t]+\w+[ \t]*:', block, re.M):
        sys.exit(f'{path}: no pub const in recorder versions block')
    return 'g' + hashlib.sha256(block).hexdigest()[:16]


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

    generation = cache_generation()
    assets = {}
    for target, archive in archives.items():
        digest = hashlib.sha256()
        with archive.open('rb') as source:
            for chunk in iter(lambda: source.read(1024 * 1024), b''):
                digest.update(chunk)
        assets[target] = digest.hexdigest()
    manifest = json.dumps({
        'v': 1, 'version': version, 'cacheGeneration': generation, 'assets': assets,
    }, separators=(',', ':')) + '\n'
    output = Path('action/release.json')
    output.parent.mkdir(parents=True, exist_ok=True)
    with output.open('w', encoding='utf-8', newline='\n') as destination:
        destination.write(manifest)
    sys.stdout.write(manifest)


if __name__ == '__main__':
    main()
