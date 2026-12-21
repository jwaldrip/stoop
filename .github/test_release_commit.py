import hashlib
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest


GENERATOR = Path(__file__).resolve().with_name('release-commit.py')
VERSIONS = (GENERATOR.parents[1] / 'src/trace/version.rs').read_bytes().replace(b'\r\n', b'\n')
TARGETS = ('x86_64-unknown-linux-musl', 'aarch64-unknown-linux-musl',
           'x86_64-apple-darwin', 'aarch64-apple-darwin')
BEGIN = b'// BEGIN recorder versions\n'
END = b'// END recorder versions\n'
CONSTANT = b'pub const TRACER_VERSION: u32 = 15;\n'


class ReleaseCommitTest(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.versions = self.root / 'src/trace/version.rs'
        self.versions.parent.mkdir(parents=True)
        self.versions.write_bytes(VERSIONS)
        self.manifest = self.root / 'action/release.json'
        self.dist = self.root / 'dist'
        self.dist.mkdir()
        self.archives = {target: self.dist / f'stoop-1.2.3-{target}.tar.gz' for target in TARGETS}
        for target, archive in self.archives.items():
            archive.write_bytes((target + '\n').encode())

    def generate(self, version='1.2.3', *, error=None):
        result = subprocess.run([sys.executable, GENERATOR, version, 'dist'], cwd=self.root, capture_output=True)
        if error is not None:
            self.assertNotEqual(result.returncode, 0)
            self.assertIn(error, result.stderr.decode())
            self.assertFalse(self.manifest.exists())
            return
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.manifest.read_bytes(), result.stdout)
        return result.stdout

    def test_release_manifest(self):
        first = self.generate()
        self.assertEqual(self.generate(), first)
        self.assertEqual(json.loads(first), {
            'v': 1, 'version': '1.2.3', 'cacheGeneration': 'g6534d16aa11e2472',
            'assets': {target: hashlib.sha256(archive.read_bytes()).hexdigest()
                       for target, archive in self.archives.items()},
        })
        self.versions.write_bytes(VERSIONS.replace(b'\n', b'\r\n'))
        self.assertEqual(self.generate(), first)
        for target, archive in self.archives.items():
            archive.rename(self.dist / f'stoop-1.2.4-{target}.tar.gz')
        self.assertEqual(json.loads(self.generate('1.2.4')), {**json.loads(first), 'version': '1.2.4'})

    def test_hashes_only_the_block_including_comments_and_final_newline(self):
        for block in (CONSTANT, CONSTANT.replace(b'15', b'16'), CONSTANT + b'pub const NEW: u32 = 1;\n',
                      CONSTANT + b'// semantics changed\n'):
            with self.subTest(block=block):
                self.versions.write_bytes(b'// outside\n' + BEGIN + block + END + b'// outside\n')
                self.assertEqual(json.loads(self.generate())['cacheGeneration'],
                                 'g' + hashlib.sha256(block).hexdigest()[:16])

    def test_rejects_missing_reversed_or_duplicate_markers(self):
        valid = BEGIN + CONSTANT + END
        for source in (CONSTANT, CONSTANT + END, BEGIN + CONSTANT, END + CONSTANT + BEGIN,
                       BEGIN + valid, valid + END, valid + valid, b'prefix ' + valid):
            with self.subTest(source=source):
                self.versions.write_bytes(source)
                self.generate(error='expected exactly one BEGIN/END recorder versions block')

    def test_rejects_empty_block_or_commented_out_constant(self):
        for block in (b'', b'\n', b'// ' + CONSTANT, b'pub const\n'):
            with self.subTest(block=block):
                self.versions.write_bytes(BEGIN + block + END)
                self.generate(error='no pub const in recorder versions block')

    def test_rejects_each_missing_archive(self):
        for archive in self.archives.values():
            with self.subTest(archive=archive.name):
                missing = archive.rename(self.root / 'missing')
                self.generate(error=f'missing release archive: {archive.name}')
                missing.rename(archive)

    def test_rejects_extra_and_symlinked_archives(self):
        extra = self.dist / 'stoop-1.2.3-extra.tar.gz'
        extra.touch()
        self.generate(error=f'unexpected release archive: {extra.name}')
        extra.unlink()
        archive = self.archives[TARGETS[0]]
        archive.unlink()
        archive.symlink_to(self.archives[TARGETS[1]])
        self.generate(error=f'missing release archive: {archive.name}')


if __name__ == '__main__':
    unittest.main()
