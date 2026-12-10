import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest

import fixtures


class SemanticFixtureTests(unittest.TestCase):
    @unittest.skipUnless(shutil.which("sh"), "POSIX shell is unavailable")
    def test_directory_rename_and_nonempty_rmdir(self):
        source = Path(__file__).resolve().parents[2]
        with tempfile.TemporaryDirectory() as temp:
            seed = Path(temp) / "seed"
            fixtures.prepare(source, seed, ("dir-rename", "rmdir-nonempty"))
            for name in ("dir-rename", "rmdir-nonempty"):
                with self.subTest(case=name):
                    root = Path(temp) / name
                    fixtures.restore(seed, root, name)
                    for _ in range(2):
                        result = subprocess.run([sys.executable, ".matrix-workload.py", name], cwd=root,
                                                env={**os.environ, "PYTHONDONTWRITEBYTECODE": "1"},
                                                stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
                        self.assertEqual(result.returncode, 0, result.stdout)
                        self.assertIn("MATRIX_WORKLOAD_OK " + name, result.stdout)
                    if name == "dir-rename":
                        self.assertEqual((root / "y" / "input.txt").read_text(), "x input\n")
                        self.assertEqual((root / "yold" / "input.txt").read_text(), "y input\n")
                    else:
                        self.assertEqual((root / "d" / "input.txt").read_text(), "nonempty\n")


if __name__ == "__main__":
    unittest.main()
