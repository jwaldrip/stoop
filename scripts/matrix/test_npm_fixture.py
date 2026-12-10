import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest


class NpmFixtureTests(unittest.TestCase):
    @unittest.skipUnless(shutil.which("npm"), "npm is unavailable")
    def test_workload_does_not_change_npm_log_directory(self):
        script = Path(__file__).with_name("workload.py")
        with tempfile.TemporaryDirectory() as temp:
            base = Path(temp)
            project, cache = base / "project", base / "cache"
            project.mkdir()
            logs = cache / "_logs"
            logs.mkdir(parents=True)
            (logs / "existing.log").write_text("existing\n", encoding="utf-8")
            package = {"name": "matrix-logging", "version": "1.0.0", "scripts": {"test": "echo test-ok"}}
            (project / "package.json").write_text(json.dumps(package), encoding="utf-8")
            (project / "package-lock.json").write_text(json.dumps({
                "name": "matrix-logging", "version": "1.0.0", "lockfileVersion": 3,
                "requires": True, "packages": {"": {"name": "matrix-logging", "version": "1.0.0"}},
            }), encoding="utf-8")
            env = os.environ.copy()
            env.update({"npm_config_cache": str(cache), "npm_config_offline": "true",
                        "npm_config_update_notifier": "false", "npm_config_logs_max": "10"})
            control = [shutil.which("npm"), "ci", "--offline", "--no-audit", "--no-fund"]
            if os.name == "nt":
                control = [env.get("COMSPEC", "cmd.exe"), "/d", "/s", "/c", subprocess.list2cmdline(control)]
            check = subprocess.run(control, cwd=project, env=env, stdout=subprocess.PIPE,
                                   stderr=subprocess.STDOUT, text=True)
            self.assertEqual(check.returncode, 0, check.stdout)
            self.assertGreater(len(list(logs.iterdir())), 1, "npm's normal logging should change the directory")
            warm = [shutil.which("npm"), "--logs-max=0", "ci", "--offline", "--no-audit", "--no-fund"]
            if os.name == "nt":
                warm = [env.get("COMSPEC", "cmd.exe"), "/d", "/s", "/c", subprocess.list2cmdline(warm)]
            prepared = subprocess.run(warm, cwd=project, env=env, stdout=subprocess.PIPE,
                                      stderr=subprocess.STDOUT, text=True)
            self.assertEqual(prepared.returncode, 0, prepared.stdout)
            before = sorted(path.name for path in logs.iterdir())
            self.assertEqual(before, ["existing.log"])
            process = subprocess.run([sys.executable, str(script), "npm"], cwd=project, env=env,
                                     stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
            self.assertEqual(process.returncode, 0, process.stdout)
            self.assertIn("MATRIX_WORKLOAD_OK npm", process.stdout)
            self.assertEqual(sorted(path.name for path in logs.iterdir()), before)


if __name__ == "__main__":
    unittest.main()
