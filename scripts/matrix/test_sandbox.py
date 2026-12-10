import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import aggregate
import gate
import report
import fixtures
import sandbox


FAKE = '''#!{python}
import json, os, subprocess, sys
from pathlib import Path
args = sys.argv[1:]
store = Path(args[args.index('--store') + 1])
command = args[args.index('--') + 1:]
path = store / 'proofs' / 'matrix.json'
if os.environ.get('FAKE_STOCK') == '1':
    print('stoop: not traced (sandbox blocked); running without a proof')
elif path.exists():
    print('stoop: skip matrix')
    sys.exit(0)
else:
    print('stoop: overlay frontend=fuse tier=fuse-userns')
result = subprocess.run(command)
if result.returncode:
    sys.exit(result.returncode)
if os.environ.get('FAKE_STOCK') != '1':
    path.parent.mkdir(parents=True, exist_ok=True)
    provenance = {{'tracer': 'overlay-nfs' if os.environ.get('FAKE_WRONG_TRACER') == '1' else 'overlay-fuse', 'contract': 2}}
    path.write_text(json.dumps({{'proofs': [{{'argv': command, 'cwd': '', 'provenance': provenance,
                                                  'inputs': [{{'path': 'd/input.txt', 'id': 'f:abc'}}],
                                                  'outputs': [], 'priors': []}}]}}))
'''


class SandboxTests(unittest.TestCase):
    @patch.object(sandbox, 'userns_restriction', side_effect=('1', '0', '0'))
    def test_stock_fallback_lifted_proof_and_wrong_frontend(self, _restriction):
        source = Path(__file__).resolve().parents[2]
        with tempfile.TemporaryDirectory() as temp:
            base = Path(temp)
            seed = base / 'seed'
            fixtures.prepare(source, seed, ('rmdir-nonempty',))
            binary = base / 'fake-stoop'
            binary.write_text(FAKE.format(python=os.sys.executable), encoding='utf-8')
            binary.chmod(0o755)
            env = {'RUNNER_TEMP': str(base), 'MATRIX_CARGO_TARGET': str(base / 'target')}
            with patch.object(sandbox, 'EXTRA_WORKLOADS', ()), patch.object(fixtures, 'WORKLOADS', ('rmdir-nonempty',)), patch.dict(os.environ, {**env, 'FAKE_STOCK': '1'}):
                stock = sandbox.phase(binary, seed, base / 'stock', 'ubuntu-24.04', 'stock')
                self.assertEqual(stock['failures'], [])
                self.assertFalse(stock['rows'][0]['overlay']['proof_recorded'])
            with patch.object(sandbox, 'EXTRA_WORKLOADS', ()), patch.object(fixtures, 'WORKLOADS', ('rmdir-nonempty',)), patch.dict(os.environ, {**env, 'FAKE_STOCK': '0'}):
                lifted = sandbox.phase(binary, seed, base / 'lifted', 'ubuntu-24.04', 'lifted')
                self.assertEqual(lifted['failures'], [])
                self.assertTrue(lifted['rows'][0]['overlay']['skipped'])
                self.assertEqual(lifted['rows'][0]['overlay']['tracer'], 'overlay-fuse')
            with patch.object(sandbox, 'EXTRA_WORKLOADS', ()), patch.object(fixtures, 'WORKLOADS', ('rmdir-nonempty',)), patch.dict(os.environ, {**env, 'FAKE_STOCK': '0', 'FAKE_WRONG_TRACER': '1'}):
                wrong = sandbox.phase(binary, seed, base / 'wrong', 'ubuntu-24.04', 'lifted')
                self.assertTrue(any('expected fuse-userns record' in failure for failure in wrong['failures']))
            artifact = base / 'artifacts' / 'matrix-linux-ubuntu-24.04'
            artifact.mkdir(parents=True)
            (artifact / 'results.json').write_text(json.dumps({
                'runner': 'ubuntu-24.04', 'measurements': {'rmdir-nonempty': {'auto': {
                    'requested_observer': 'overlay', 'requested_tier': 'auto',
                    'records': [{'tier': 'fuse-userns', 'tracer': 'overlay-fuse', 'contract': 2}]}}},
                'startup': {}, 'observations': {}, 'checks': {'reuse': [], 'file_command': [], 'teardown': []}, 'failures': []}))
            evidence = base / 'artifacts' / 'matrix-sandbox-ubuntu-24.04'
            evidence.mkdir()
            (evidence / 'sandbox.json').write_text(json.dumps({'runner': 'ubuntu-24.04', 'phases': [stock, lifted]}))
            result = aggregate.combine(base / 'artifacts', ['ubuntu-24.04'], {})[0]
            self.assertEqual(gate.inspect(result)[1], [])
            self.assertIn('fuse-userns', report.render(result))
            self.assertIn('sandbox blocked', report.render(result))


if __name__ == '__main__':
    unittest.main()
