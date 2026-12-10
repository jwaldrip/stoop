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
        self.assertEqual(calls, ["fetch --no-tags origin refs/heads/main",
                                 "diff --quiet abc123 FETCH_HEAD -- deploy/terraform .github/workflows/terraform-dns.yml"])

    def test_changed_dns_tree_fails(self):
        result, _ = self.run_gate(diff_status=1)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("refusing superseded run", result.stderr)

    def test_fetch_failure_fails_closed(self):
        result, calls = self.run_gate(fetch_status=1)
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(len(calls), 1)

    def test_tag_named_main_cannot_shadow_branch_head(self):
        # Real Git proof: a branch `main` and an annotated tag `main` coexist; the
        # short name resolves to the tag object while the full ref resolves to the branch.
        with tempfile.TemporaryDirectory() as directory:
            temp = Path(directory)
            origin = temp / "origin"
            origin.mkdir()
            git = ["git", "-C", str(origin)]
            subprocess.run(["git", "init", "-q", str(origin)], check=True)
            subprocess.run(git + ["config", "user.email", "test@example.invalid"], check=True)
            subprocess.run(git + ["config", "user.name", "test"], check=True)
            (origin / "file").write_text("old\n")
            subprocess.run(git + ["add", "file"], check=True)
            subprocess.run(git + ["commit", "-qm", "old"], check=True)
            old = subprocess.run(git + ["rev-parse", "HEAD"], check=True, text=True, capture_output=True).stdout.strip()
            (origin / "file").write_text("new\n")
            subprocess.run(git + ["commit", "-qam", "new"], check=True)
            new = subprocess.run(git + ["rev-parse", "HEAD"], check=True, text=True, capture_output=True).stdout.strip()
            subprocess.run(git + ["tag", "-a", "main", "-m", "tag named main", old], check=True)
            subprocess.run(git + ["update-ref", "refs/heads/main", new], check=True)
            clone = temp / "clone"
            subprocess.run(["git", "clone", "-q", str(origin), str(clone)], check=True)
            subprocess.run(["git", "-C", str(clone), "fetch", "--no-tags", "origin", "refs/heads/main"], check=True)
            fetched = subprocess.run(["git", "-C", str(clone), "rev-parse", "FETCH_HEAD"],
                                     check=True, text=True, capture_output=True).stdout.strip()
            self.assertEqual(fetched, new)
            self.assertNotEqual(fetched, old)


if __name__ == "__main__":
    unittest.main()
