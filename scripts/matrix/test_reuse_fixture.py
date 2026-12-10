import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest
from unittest.mock import patch

import reuse


class ReuseFixtureTests(unittest.TestCase):
    @unittest.skipUnless(shutil.which("cc"), "C compiler is unavailable")
    def test_compiled_command_reads_input_and_refuses_missing_input(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            helper = root / "reuse-command"
            subprocess.run([shutil.which("cc"), "-O2", str(Path(reuse.__file__).with_name("reuse_command.c")),
                            "-o", str(helper)], check=True)
            (root / "input.txt").write_text("input\n", encoding="utf-8")
            success = subprocess.run([str(helper)], cwd=root, stdout=subprocess.PIPE, text=True)
            self.assertEqual(success.returncode, 0)
            self.assertIn("REUSE_EXECUTED", success.stdout)
            (root / "input.txt").unlink()
            self.assertNotEqual(subprocess.run([str(helper)], cwd=root).returncode, 0)

    def test_runner_specific_environment_is_excluded(self):
        with patch.dict(os.environ, {"MATRIX_RUNNER": "one", "Fabric_Id": "first"}):
            first = reuse.environment()
        with patch.dict(os.environ, {"MATRIX_RUNNER": "two", "Fabric_Id": "second"}):
            second = reuse.environment()
        self.assertEqual(first, second)
        self.assertNotIn("MATRIX_RUNNER", first)
        self.assertNotIn("Fabric_Id", first)

    def test_fallback_requires_command_exit_and_every_tier(self):
        reason = ("stoop: not traced (overlay could not start: fuse-userns: x; fuse-sudo: x; "
                  "nfs-sudo: x; fuse-host: x); running without a proof")
        self.assertEqual(reuse.fallback_reason(0, reason + "\nREUSE_EXECUTED"), reason)
        self.assertIsNone(reuse.fallback_reason(1, reason + "\nREUSE_EXECUTED"))
        self.assertIsNone(reuse.fallback_reason(0, reason))
        self.assertIsNone(reuse.fallback_reason(0, reason.replace("fuse-host:", "missing") + "\nREUSE_EXECUTED"))

    def test_windows_reduced_path_keeps_discovered_git(self):
        from types import SimpleNamespace
        fake_os = SimpleNamespace(name="nt", pathsep=";", environ={"SystemRoot": "C:/Windows"})
        with patch.object(reuse, "os", fake_os), patch.object(reuse.shutil, "which", return_value="C:/Git/cmd/git.exe"):
            env = reuse.environment()
        self.assertEqual(env["PATH"].split(";"), ["C:/Windows/System32", "C:/Windows", "C:/Git/cmd"])


    @unittest.skipUnless(shutil.which("cc") and shutil.which("git"), "C compiler or Git is unavailable")
    def test_seed_and_three_replay_shapes_with_fake_observers(self):
        with tempfile.TemporaryDirectory() as temp:
            folder = Path(temp) / "matrix-reuse"
            force_run = False
            def execute(argv, cwd, env):
                mode = argv[argv.index("--observer") + 1]
                path = Path(cwd) / ".stoop" / "proofs" / ("reuse-" + mode + ".json")
                if path.exists() and not force_run:
                    return 0, "stoop: skip reuse-" + mode
                path.parent.mkdir(parents=True, exist_ok=True)
                tracer = "ptrace-seccomp" if mode == "ptrace" else "overlay-nfs"
                path.write_text(json.dumps({"proofs": [{"provenance": {"tracer": tracer, "contract": 2}}]}))
                return 0, "REUSE_EXECUTED"
            with patch.object(reuse, "execute", side_effect=execute):
                archive = reuse.seed(Path("/fake/stoop"), folder, ["ptrace", "overlay"])
                for scenario in ("fresh", "moved", "recloned"):
                    checks = reuse.replay(Path("/fake/stoop"), archive, folder, scenario, ["ptrace", "overlay"])
                    self.assertTrue(all(item["passed"] for item in checks), checks)
                force_run = True
                checks = reuse.replay(Path("/fake/stoop"), archive, folder, "fresh", ["ptrace"])
                self.assertFalse(checks[0]["passed"])


if __name__ == "__main__":
    unittest.main()
