import json
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

import portable_pair


class PortablePairTests(unittest.TestCase):
    def test_pair_uses_one_actions_environment_and_skip_step_does_not_rerun(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            binary = root / "stoop"
            binary.write_text(f'''#!{sys.executable}\nimport os\nfrom pathlib import Path\np = Path(os.environ["PAIR_COUNT"])\nn = int(p.read_text()) if p.exists() else 0\np.write_text(str(n + 1))\nwith Path(os.environ["PAIR_ACTIONS"]).open("a") as f: f.write(os.environ["GITHUB_ACTION"] + "\\n")\nprint("stoop: skip fixture" if n else "recorded")\n''')
            binary.chmod(0o755)
            env = {"MATRIX_BINARY": str(binary), "MATRIX_MARKER": str(root / "markers" / "overlay-npm"),
                   "GITHUB_ACTION": "overlay_npm_record", "PAIR_COUNT": str(root / "count"),
                   "PAIR_ACTIONS": str(root / "actions")}
            with patch.dict(os.environ, env), patch.object(sys, "argv", ["portable_pair.py", "sh", "script"]):
                self.assertEqual(portable_pair.main(), 0)
                os.environ["GITHUB_ACTION"] = "overlay_npm_skip"
                self.assertEqual(portable_pair.main(), 0)
            self.assertEqual((root / "count").read_text(), "2")
            self.assertEqual((root / "actions").read_text().splitlines(), ["overlay_npm_record"] * 2)
            pair = json.loads((root / "evidence/pairs/overlay-npm.json").read_text())
            self.assertTrue(pair["skip"]["skipped"])
            self.assertFalse(pair["record"]["skipped"])

    def test_missing_record_fails_skip(self):
        with tempfile.TemporaryDirectory() as temp:
            env = {"MATRIX_BINARY": "/unused", "MATRIX_MARKER": str(Path(temp) / "markers" / "overlay-npm"),
                   "GITHUB_ACTION": "overlay_npm_skip"}
            with patch.dict(os.environ, env), patch.object(sys, "argv", ["portable_pair.py", "sh", "script"]):
                self.assertEqual(portable_pair.main(), 1)


if __name__ == "__main__":
    unittest.main()
