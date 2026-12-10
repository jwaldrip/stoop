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
mode = args[args.index('--observer') + 1]
store = Path(args[args.index('--store') + 1])
command = args[args.index('--') + 1:]
path = store / 'proofs' / 'matrix.json'
if mode == 'overlay' and os.environ.get('FAKE_STOCK') == '1':
    print('stoop: not traced (sandbox blocked); running without a proof')
elif path.exists():
    print('stoop: skip matrix')
    sys.exit(0)
elif mode == 'overlay':
    print('stoop: overlay frontend=fuse tier=fuse-userns')
result = subprocess.run(command)
if result.returncode:
    sys.exit(result.returncode)
if not (mode == 'overlay' and os.environ.get('FAKE_STOCK') == '1'):
    path.parent.mkdir(parents=True, exist_ok=True)
    inputs = [] if mode == 'overlay' and os.environ.get('FAKE_MISS') == '1' else [{{'path': 'd/input.txt', 'id': 'f:abc'}}]
    provenance = {{'tracer': 'ptrace-seccomp' if mode == 'ptrace' else ('overlay-nfs' if os.environ.get('FAKE_WRONG_TRACER') == '1' else 'overlay-fuse'), 'contract': 2}}
    path.write_text(json.dumps({{'proofs': [{{'argv': command, 'cwd': '', 'provenance': provenance,
                                                  'inputs': inputs, 'outputs': [], 'priors': []}}]}}))
'''


class SandboxTests(unittest.TestCase):
    @patch.object(sandbox, "userns_restriction", side_effect=("1", "0", "0", "0"))
    def test_stock_fallback_and_lifted_dominance_with_negative_control(self, _restriction):
        source = Path(__file__).resolve().parents[2]
        with tempfile.TemporaryDirectory() as temp:
            base = Path(temp)
            seed = base / "seed"
            fixtures.prepare(source, seed, ("rmdir-nonempty",))
            binary = base / "fake-stoop"
            binary.write_text(FAKE.format(python=os.sys.executable), encoding="utf-8")
            binary.chmod(0o755)
            env = {"RUNNER_TEMP": str(base), "MATRIX_CARGO_TARGET": str(base / "target"), "FAKE_STOCK": "1"}
            with patch.object(sandbox, "EXTRA_WORKLOADS", ()), patch.object(fixtures, "WORKLOADS", ("rmdir-nonempty",)), patch.dict(os.environ, env):
                stock = sandbox.phase(binary, seed, base / "stock", "ubuntu-24.04", "stock")
                self.assertEqual(stock["failures"], [])
                self.assertEqual(stock["apparmor_userns"], "1")
                self.assertFalse(stock["rows"][0]["overlay"]["proof_recorded"])
                self.assertTrue(stock["rows"][0]["overlay"]["command_ran"])
                self.assertIn("sandbox blocked", stock["rows"][0]["overlay"]["reason"][0])
            with patch.object(sandbox, "EXTRA_WORKLOADS", ()), patch.object(fixtures, "WORKLOADS", ("rmdir-nonempty",)), patch.dict(os.environ, {**env, "FAKE_STOCK": "0"}):
                lifted = sandbox.phase(binary, seed, base / "lifted", "ubuntu-24.04", "lifted")
                self.assertEqual(lifted["failures"], [])
                self.assertEqual(lifted["apparmor_userns"], "0")
                self.assertEqual(lifted["rows"][0]["overlay"]["tier"], "fuse-userns")
                self.assertTrue(lifted["rows"][0]["overlay"]["skipped"])
                self.assertEqual(lifted["dominance"][0]["violations"], [])
            with patch.object(sandbox, "EXTRA_WORKLOADS", ()), patch.object(fixtures, "WORKLOADS", ("rmdir-nonempty",)), patch.dict(os.environ, {**env, "FAKE_STOCK": "0", "FAKE_MISS": "1"}):
                broken = sandbox.phase(binary, seed, base / "broken", "ubuntu-24.04", "lifted")
                self.assertEqual(broken["dominance"][0]["violations"][0]["kind"], "missing-or-weaker")
            artifacts = base / "artifacts"
            corpus = artifacts / "matrix-linux-ubuntu-24.04"
            corpus.mkdir(parents=True)
            (corpus / "results.json").write_text(json.dumps({
                "runner": "ubuntu-24.04", "measurements": {}, "startup": {}, "observations": {},
                "checks": {"dominance": [], "reuse": [], "file_command": [], "teardown": []}, "failures": []}))
            evidence = artifacts / "matrix-sandbox-ubuntu-24.04"
            evidence.mkdir()
            path = evidence / "sandbox.json"
            path.write_text(json.dumps({"runner": "ubuntu-24.04", "phases": [stock, lifted]}))
            result = aggregate.combine(artifacts, ["ubuntu-24.04"], {})[0]
            self.assertEqual(gate.inspect(result)[1], [])
            self.assertIn("fuse-userns", report.render(result))
            self.assertIn("sandbox blocked", report.render(result))
            self.assertIn("stock (apparmor_userns=1)", report.render(result))
            self.assertIn("lifted (apparmor_userns=0)", report.render(result))
            self.assertIn("| without sysctl line | 1 | 1/1 | 0/1 | 0/1 |", report.render(result))
            self.assertIn("| sudo -n sysctl -w kernel.apparmor_restrict_unprivileged_userns=0 | 1 | 1/1 | 1/1 | 1/1 |", report.render(result))
            path.write_text(json.dumps({"runner": "ubuntu-24.04", "phases": [stock, broken]}))
            result = aggregate.combine(artifacts, ["ubuntu-24.04"], {})[0]
            self.assertTrue(gate.inspect(result)[1])
            self.assertIn("matrix-sandbox-ubuntu-24.04", gate.inspect(result)[1][0])

            with patch.object(sandbox, "EXTRA_WORKLOADS", ()), patch.object(fixtures, "WORKLOADS", ("rmdir-nonempty",)), patch.dict(os.environ, {**env, "FAKE_STOCK": "0", "FAKE_WRONG_TRACER": "1"}):
                wrong = sandbox.phase(binary, seed, base / "wrong-tracer", "ubuntu-24.04", "lifted")
                self.assertTrue(any("expected fuse-userns record" in failure for failure in wrong["failures"]))
                self.assertEqual(lifted["rows"][0]["overlay"]["tracer"], "overlay-fuse")


if __name__ == "__main__":
    unittest.main()
