import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from unittest.mock import patch

import hang
import linux
import workload


class WatchdogTests(unittest.TestCase):
    def test_observed_hang_does_not_replay_or_guess_a_proof(self):
        with tempfile.TemporaryDirectory() as temp:
            base = Path(temp)
            detail = {"stage": "record", "limit_s": 600, "capture_dir": "hangs/test"}
            calls = []
            def executor(*args):
                calls.append(args)
                return hang.Outcome(None, "partial output", 600, detail)
            result, proof, path = linux.observed(base / "stoop", "overlay", ["true"], base, {},
                                                  base / "store", base / "logs/case", "overlay", "auto", run=executor)
            self.assertEqual(len(calls), 1)
            self.assertIsNone(result["skip_exit"])
            self.assertEqual(result["hang"], detail)
            self.assertIsNone(proof)
            self.assertIsNone(path)

    def test_host_capture_refuses_stale_pid_identity(self):
        with tempfile.TemporaryDirectory() as temp:
            work = Path(temp)
            (work / "watch").mkdir()
            (work / "evidence/logs").mkdir(parents=True)
            log = work / "evidence/logs/case.log"
            log.write_text("debug")
            request = {"id": "001-case", "pid": 99999999, "starttime": "1", "driver_pid": os.getpid(),
                       "driver_starttime": "1", "log": str(log)}
            hang.capture(work, request)
            result = json.loads((work / "watch/001-case.captured.json").read_text())
            self.assertEqual(result["status"], "identity-mismatch")
            self.assertFalse((work / "evidence/hangs/001-case/ps.txt").exists())

    @unittest.skipUnless(sys.platform.startswith("linux"), "Linux process semantics")
    def test_host_capture_includes_process_limits_and_descriptor_count(self):
        with tempfile.TemporaryDirectory() as temp:
            work = Path(temp)
            (work / "watch").mkdir()
            (work / "evidence/logs").mkdir(parents=True)
            log = work / "evidence/logs/fd.log"
            log.write_text("STOOP_DEBUG=1\n")
            code = ("import ctypes,time; ctypes.CDLL(None).prctl(15,b'stoop-fd-test',0,0,0); "
                    "print('ready',flush=True); time.sleep(120)")
            proc = subprocess.Popen([sys.executable, "-u", "-c", code], stdout=subprocess.PIPE, text=True)
            try:
                self.assertEqual(proc.stdout.readline().strip(), "ready")
                request = {"id": "001-fd", "pid": proc.pid, "starttime": hang._starttime(proc.pid),
                           "driver_pid": os.getpid(), "driver_starttime": hang._starttime(os.getpid()),
                           "log": str(log), "observer": "overlay"}
                hang.capture(work, request)
                entries = json.loads((work / "evidence/hangs/001-fd/fd-limits.json").read_text())
                recorded = next(entry for entry in entries if entry["pid"] == proc.pid)
                self.assertEqual(recorded["role"], "overlay-host")
                self.assertEqual(len(recorded["samples"]), 2)
                self.assertGreaterEqual(recorded["samples"][1]["at"] - recorded["samples"][0]["at"], 9)
                for sample in recorded["samples"]:
                    self.assertEqual(sample["exit"], 0)
                    self.assertRegex(sample["output"], r"soft=\S+ hard=\S+")
                    self.assertRegex(sample["output"], r"ls_exit=0 open_fds=[1-9][0-9]*")
                unavailable = hang.descriptor_sample(99999999)
                self.assertIn("ls_exit=", unavailable["output"])
                self.assertIn("open_fds=not measured", unavailable["output"])
            finally:
                proc.kill()
                proc.wait()

    @unittest.skipUnless(sys.platform.startswith("linux"), "Linux process semantics")
    def test_timeout_requests_host_capture_before_killing_case(self):
        with tempfile.TemporaryDirectory() as temp:
            base = Path(temp)
            watch, evidence = base / "watch", base / "evidence"
            watch.mkdir()
            evidence.mkdir()
            captured = []
            def host():
                deadline = time.monotonic() + 5
                while time.monotonic() < deadline:
                    requests = list(watch.glob("*.request.json"))
                    if requests:
                        data = json.loads(requests[0].read_text())
                        os.kill(data["pid"], 0)
                        captured.append(data)
                        hang._atomic(watch / (data["id"] + ".captured.json"), {"status": "complete", "missing": []})
                        return
                    time.sleep(.02)
            watcher = threading.Thread(target=host)
            watcher.start()
            runner = hang.Watched(watch, evidence, limit=.3, ack_limit=3)
            result = runner([sys.executable, "-u", "-c", "import time; print('DEBUG_READY'); time.sleep(60)"],
                            base, {**os.environ, "STOOP_DEBUG": "1"}, evidence / "logs/probe-record.log")
            watcher.join()
            self.assertEqual(len(captured), 1)
            self.assertEqual(captured[0]["stoop_debug"], "1")
            self.assertEqual(result.hang["stage"], "record")
            self.assertEqual(result.hang["remaining"], [])
            self.assertIn("DEBUG_READY", (evidence / "logs/probe-record.log").read_text())
            self.assertIn("MATRIX HANG", result[1])

    def test_repo_cache_workload_runs_same_npm_commands(self):
        with tempfile.TemporaryDirectory() as temp:
            original = Path.cwd()
            try:
                os.chdir(temp)
                with patch.dict(os.environ, {}, clear=False), patch.object(sys, "argv", ["workload.py", "npm-cache-in-checkout"]), \
                     patch.object(workload, "program", return_value="npm"), patch.object(workload, "run") as run:
                    workload.main()
                    self.assertEqual(os.environ["npm_config_cache"], str(Path(temp).resolve() / ".npm-cache"))
                    self.assertEqual(run.call_args_list[0].args[0], ["npm", "--logs-max=0", "ci", "--offline", "--no-audit", "--no-fund"])
                    self.assertEqual(run.call_args_list[1].args[0], ["npm", "--logs-max=0", "test", "--", "--runInBand"])
            finally:
                os.chdir(original)


if __name__ == "__main__":
    unittest.main()
