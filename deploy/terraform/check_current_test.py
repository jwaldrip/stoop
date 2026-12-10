import os
from pathlib import Path
import subprocess
import tempfile
import unittest

SCRIPT = Path(__file__).with_name("check-current.sh")


class CurrentTreeTest(unittest.TestCase):
    def run_gate(self, fetch_status=0, diff_status=0):
        with tempfile.TemporaryDirectory() as directory:
            temp = Path(directory)
            git = temp / "git"
            calls = temp / "calls"
            git.write_text('''#!/usr/bin/env python3
import os, pathlib, sys
with pathlib.Path(os.environ['GIT_CALLS']).open('a') as f: f.write(' '.join(sys.argv[1:])+'\\n')
sys.exit(int(os.environ['FETCH_STATUS'] if sys.argv[1]=='fetch' else os.environ['DIFF_STATUS']))
''')
            git.chmod(0o755)
            env = dict(os.environ, PATH=f"{temp}:{os.environ['PATH']}", GITHUB_SHA="abc123",
                       GIT_CALLS=str(calls), FETCH_STATUS=str(fetch_status), DIFF_STATUS=str(diff_status))
            result = subprocess.run(["bash", str(SCRIPT)], env=env, text=True, capture_output=True)
            return result, calls.read_text().splitlines()

    def test_identical_dns_tree_passes(self):
        result, calls = self.run_gate()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(calls, ["fetch --no-tags origin main",
                                "diff --quiet abc123 FETCH_HEAD -- deploy/terraform .github/workflows/terraform-dns.yml"])

    def test_changed_dns_tree_fails(self):
        result, _ = self.run_gate(diff_status=1)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("refusing superseded run", result.stderr)

    def test_fetch_failure_fails_closed(self):
        result, calls = self.run_gate(fetch_status=1)
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(len(calls), 1)


if __name__ == "__main__":
    unittest.main()
