from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest

import rename_cases


class RenameCasesTests(unittest.TestCase):
    @unittest.skipUnless(shutil.which("git") and shutil.which("sh"), "git and sh required")
    def test_six_commands_and_between_run_mutations(self):
        expected_second = {"c1": "new\n", "c2": "new\n", "c3": "changed\n",
                           "c4": "changed\n", "c5": "changed\n", "c6": "new\n"}
        with tempfile.TemporaryDirectory() as temp:
            for name, command in rename_cases.CASES.items():
                with self.subTest(case=name):
                    root = Path(temp) / name
                    rename_cases.setup(root)
                    first = subprocess.run(["sh", "-c", command], cwd=root, capture_output=True, text=True)
                    self.assertEqual(first.returncode, 0, first.stderr)
                    self.assertEqual((root / "result").read_text(), "old\n")
                    rename_cases.prepare_second(root, name)
                    second = subprocess.run(["sh", "-c", command], cwd=root, capture_output=True, text=True)
                    self.assertEqual(second.returncode, 0, second.stderr)
                    self.assertEqual((root / "result").read_text(), expected_second[name])

    @unittest.skipUnless(shutil.which("git") and shutil.which("sh"), "git and sh required")
    def test_observation_reports_tracer_only_paths_without_a_gate(self):
        with tempfile.TemporaryDirectory() as temp:
            base = Path(temp)
            evidence = base / "evidence"
            def execute(argv, root, _env, _log):
                run = subprocess.run(argv[-3:], cwd=root, capture_output=True, text=True)
                return run.returncode, run.stdout + run.stderr, .1
            def proof_at(store, _key):
                entries = {"c3-ptrace": [{"path": "dir/file", "id": "f:old"}],
                           "c6-ptrace": [{"path": "moved.111/file", "id": "f:old"}],
                           "c6-overlay": [{"path": "moved.222/file", "id": "f:old"}]}
                inputs = entries.get(store.name, [])
                return {"inputs": inputs}, store / "proof.json"
            rows = rename_cases.observe(base / "stoop", evidence, {}, execute, proof_at)
            self.assertEqual(len(rows), 12)
            tracer = next(row for row in rows if row["case"] == "c3" and row["observer"] == "ptrace")
            self.assertEqual(tracer["tracer_only"], [{"path": "dir/file", "id": "f:old"}])
            self.assertEqual(tracer["result1"], "old\n")
            self.assertEqual(tracer["result2"], "changed\n")
            c6 = next(row for row in rows if row["case"] == "c6" and row["observer"] == "ptrace")
            self.assertEqual(c6["tracer_only"], [])


if __name__ == "__main__":
    unittest.main()
