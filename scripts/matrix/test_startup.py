import json
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch

import startup


class StartupTests(unittest.TestCase):
    def test_twenty_driver_samples_and_overlay_proofs(self):
        with tempfile.TemporaryDirectory() as temp, patch.object(startup, "BASE", Path(temp) / "matrix"), \
             patch.object(startup.sys, "platform", "darwin"):
            def run(argv, **kwargs):
                if argv[0] == "sudo":
                    return subprocess.CompletedProcess(argv, 1, stdout="dtrace unavailable")
                if "--observer" in argv:
                    store = Path(argv[argv.index("--store") + 1]) / "proofs"
                    store.mkdir(parents=True)
                    (store / "startup.json").write_text(json.dumps({"proofs": [{
                        "provenance": {"tracer": "overlay-nfs", "contract": 2}, "duration_ms": 1}]}))
                return subprocess.CompletedProcess(argv, 0, stdout="")
            with patch.object(startup.subprocess, "run", side_effect=run):
                result = startup.measure(Path("/fake/stoop"), "macos-latest")
            self.assertEqual(len(result["modes"]["native"]["samples_ms"]), 20)
            self.assertEqual(len(result["modes"]["nfs"]["samples_ms"]), 20)
            self.assertEqual(result["modes"]["nfs"]["instrument"], "driver time.perf_counter")
            self.assertIn("p95_ms", result["modes"]["nfs"])

    def test_untraced_overlay_reports_reason_without_fabricated_percentiles(self):
        with tempfile.TemporaryDirectory() as temp, patch.object(startup, "BASE", Path(temp) / "matrix"), \
             patch.object(startup.sys, "platform", "darwin"):
            def run(argv, **kwargs):
                if argv[0] == "sudo":
                    return subprocess.CompletedProcess(argv, 1, stdout="dtrace unavailable")
                if "--observer" in argv:
                    return subprocess.CompletedProcess(argv, 0, stdout="stoop: not traced (mount refused); running without a proof\n")
                return subprocess.CompletedProcess(argv, 0, stdout="")
            with patch.object(startup.subprocess, "run", side_effect=run):
                result = startup.measure(Path("/fake/stoop"), "macos-latest")
            self.assertEqual(len(result["modes"]["native"]["samples_ms"]), 20)
            self.assertEqual(result["modes"]["nfs"]["samples_ms"], [])
            self.assertNotIn("p50_ms", result["modes"]["nfs"])
            self.assertIn("not traced (mount refused)", result["modes"]["nfs"]["reason"])

    def test_overlay_with_wrong_contract_is_not_a_startup_sample(self):
        with tempfile.TemporaryDirectory() as temp, patch.object(startup, "BASE", Path(temp) / "matrix"), \
             patch.object(startup.sys, "platform", "darwin"):
            def run(argv, **kwargs):
                if argv[0] == "sudo":
                    return subprocess.CompletedProcess(argv, 1, stdout="dtrace unavailable")
                if "--observer" in argv:
                    store = Path(argv[argv.index("--store") + 1]) / "proofs"
                    store.mkdir(parents=True)
                    (store / "startup.json").write_text(json.dumps({"proofs": [{
                        "provenance": {"tracer": "overlay-nfs", "contract": 1}}]}))
                return subprocess.CompletedProcess(argv, 0, stdout="")
            with patch.object(startup.subprocess, "run", side_effect=run):
                result = startup.measure(Path("/fake/stoop"), "macos-latest")
            self.assertEqual(result["modes"]["nfs"]["samples_ms"], [])
            self.assertIn("contract 1", result["modes"]["nfs"]["reason"])


if __name__ == "__main__":
    unittest.main()
