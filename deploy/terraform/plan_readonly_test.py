import os
from pathlib import Path
import subprocess
import tempfile
import unittest

SCRIPT = Path(__file__).with_name("plan-readonly.sh")


class PreviewSafetyTest(unittest.TestCase):
    def test_state_access_failure_removes_only_its_override(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            source = root / "source"
            source.mkdir()
            runner = root / "runner"
            runner.mkdir()
            for name, content in (("gcloud", "#!/bin/sh\nprintf 'fixture-token\\n'\n"),
                                  ("curl", "#!/bin/sh\nprintf '403'\n")):
                path = root / name
                path.write_text(content)
                path.chmod(0o755)
            env = dict(os.environ, PATH=f"{root}:{os.environ['PATH']}", RUNNER_TEMP=str(runner))
            result = subprocess.run(["bash", str(SCRIPT), str(source), "unused"], env=env, text=True, capture_output=True)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("HTTP 403", result.stderr)
            self.assertFalse((source / "stoop_dns_backend_override.tf").exists())
            self.assertEqual(list(runner.iterdir()), [])

    def test_existing_override_is_preserved(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            source = root / "source"
            source.mkdir()
            original = source / "stoop_dns_backend_override.tf"
            original.write_text("do not replace")
            env = dict(os.environ, RUNNER_TEMP=str(root))
            result = subprocess.run(["bash", str(SCRIPT), str(source), "unused"], env=env, text=True, capture_output=True)
            self.assertNotEqual(result.returncode, 0)
            self.assertEqual(original.read_text(), "do not replace")


if __name__ == "__main__":
    unittest.main()
