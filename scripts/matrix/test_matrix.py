import copy
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

import gate
import report


HERE = Path(__file__).resolve().parent


def results():
    return {
        "runner": "ubuntu-24.04",
        "measurements": {
            "build": {
                "native": {"record": {"median_s": 1, "max_s": 2}},
                "ptrace": {"requested_observer": "ptrace",
                           "record": {"median_s": 3, "max_s": 4},
                           "skip": {"median_s": 0.5, "max_s": 0.6},
                           "records": [{"tracer": "ptrace-seccomp", "input_count": 3}]},
                "fuse-userns": {"requested_observer": "overlay", "requested_tier": "fuse-userns",
                                 "record": {"median_s": 5, "max_s": 6},
                                 "skip": {"median_s": 0.7, "max_s": 0.8},
                                 "records": [{"tracer": "overlay-fuse", "tier": "fuse-userns",
                                              "contract": 2, "input_count": 4}]},
            },
        },
        "startup": {"native": {"p50_ms": 10, "p95_ms": 20},
                    "ptrace": {"p50_ms": 100, "p95_ms": 200},
                    "fuse-userns": {"p50_ms": 300, "p95_ms": 400}},
        "checks": {
            "dominance": [{"name": "build / fuse-userns", "violations": []}],
            "reuse": [{"name": "fresh", "passed": True}],
            "file_command": [{"name": "output", "passed": True}],
            "teardown": [{"name": "kill", "passed": True}],
        },
        "failures": [],
    }


def run_gate(data, *args):
    with tempfile.TemporaryDirectory() as temp:
        path = Path(temp) / "results.json"
        path.write_text(json.dumps(data), encoding="utf-8")
        return subprocess.run([sys.executable, str(HERE / "gate.py"), *args, str(path)],
                              text=True, capture_output=True, check=False)


class GateTests(unittest.TestCase):
    def test_injected_dominance_violation_fails(self):
        data = results()
        self.assertEqual(run_gate(data).returncode, 0)
        data["checks"]["dominance"][0]["violations"].append({"path": "/work/input", "tracer_id": "f:old"})
        outcome = run_gate(data)
        self.assertEqual(outcome.returncode, 1)
        self.assertIn("/work/input", outcome.stdout)

    def test_unplannable_failure_blocks_dispatch_gate(self):
        data = results()
        data["checks"]["dominance"][0]["violations"] = [{
            "kind": "unplannable-parity", "case": "dir-rename",
        }]
        self.assertEqual(run_gate(data).returncode, 1)
        self.assertEqual(run_gate(data, "--report-only").returncode, 0)

    def test_slow_timings_never_gate(self):
        data = results()
        for mode in data["measurements"]["build"].values():
            mode["record"] = {"median_s": 10**30, "max_s": 10**40}
            mode["skip"] = {"median_s": 10**30, "max_s": 10**40}
        data["startup"]["fuse-userns"] = {"p50_ms": 10**30, "p95_ms": 10**40}
        self.assertEqual(run_gate(data).returncode, 0)

    def test_missing_check_is_listed_and_only_fails_when_required(self):
        data = results()
        del data["checks"]["reuse"]
        outcome = run_gate(data)
        self.assertEqual(outcome.returncode, 0)
        self.assertIn("reuse: not measured", outcome.stdout)
        outcome = run_gate(data, "--require-all")
        self.assertEqual(outcome.returncode, 1)
        self.assertIn("reuse: not measured", outcome.stdout)
        self.assertEqual(run_gate(results(), "--require-all").returncode, 0)

    def test_missing_workload_is_visible_without_a_speed_gate(self):
        data = results()
        data["not_measured_workloads"] = ["walk"]
        outcome = run_gate(data)
        self.assertEqual(outcome.returncode, 0)
        self.assertIn("walk: not measured", outcome.stdout)
        self.assertEqual(run_gate(data, "--require-all").returncode, 1)

    def test_each_correctness_failure_is_gated(self):
        for name in ("reuse", "file_command", "teardown"):
            with self.subTest(name=name):
                data = results()
                data["checks"][name][0]["passed"] = False
                outcome = run_gate(data)
                self.assertEqual(outcome.returncode, 1)
                self.assertIn(name, outcome.stdout)

    def test_every_record_must_match_requested_observer_and_contract(self):
        data = results()
        data["measurements"]["build"]["fuse-userns"]["records"].append(
            {"tracer": "ptrace-seccomp", "tier": "fuse-userns", "contract": 2})
        outcome = run_gate(data)
        self.assertEqual(outcome.returncode, 1)
        self.assertIn("expected overlay-fuse", outcome.stdout)
        data = results()
        data["measurements"]["build"]["fuse-userns"]["records"][0]["contract"] = 1
        self.assertIn("expected 2", run_gate(data).stdout)
        self.assertEqual(run_gate(data).returncode, 1)
        self.assertEqual(run_gate(results()).returncode, 0)

    def test_tracer_mode_cannot_be_relabelled_as_another_observer(self):
        data = results()
        data["measurements"]["build"]["ptrace"] = copy.deepcopy(
            data["measurements"]["build"]["fuse-userns"])
        outcome = run_gate(data)
        self.assertEqual(outcome.returncode, 1)
        self.assertIn("does not match mode", outcome.stdout)
        self.assertEqual(run_gate(results()).returncode, 0)

    def test_unmeasured_tracers_only_fail_when_required(self):
        data = results()
        data["measurements"]["build"] = {"native": {"record": {"median_s": 1, "max_s": 2}}}
        outcome = run_gate(data)
        self.assertEqual(outcome.returncode, 0)
        self.assertIn("tracer: not measured", outcome.stdout)
        self.assertEqual(run_gate(data, "--require-all").returncode, 1)

    def test_auto_tier_uses_recorded_tier_to_check_tracer(self):
        data = results()
        overlay = data["measurements"]["build"].pop("fuse-userns")
        overlay["requested_tier"] = "auto"
        data["measurements"]["build"]["auto"] = overlay
        self.assertEqual(run_gate(data).returncode, 0)
        overlay["records"][0]["tracer"] = "overlay-nfs"
        self.assertIn("expected overlay-fuse", run_gate(data).stdout)
        self.assertEqual(run_gate(data).returncode, 1)

    def test_report_only_prints_findings_but_unreadable_still_fails(self):
        data = results()
        data["checks"]["reuse"][0]["passed"] = False
        data["checks"]["teardown"][0]["passed"] = False
        outcome = run_gate(data, "--report-only", "--require-all")
        self.assertEqual(outcome.returncode, 0)
        self.assertIn("reuse / fresh: failed", outcome.stdout)
        self.assertIn("teardown / kill: failed", outcome.stdout)
        with tempfile.TemporaryDirectory() as temp:
            outcome = subprocess.run([sys.executable, str(HERE / "gate.py"), "--report-only",
                                      str(Path(temp) / "missing.json")], capture_output=True)
        self.assertNotEqual(outcome.returncode, 0)

    def test_malformed_measured_check_does_not_pass(self):
        data = results()
        data["checks"]["dominance"] = [{"name": "build"}]
        outcome = run_gate(data)
        self.assertEqual(outcome.returncode, 1)
        self.assertIn("invalid violations list", outcome.stdout)


class ReportTests(unittest.TestCase):
    def test_dominance_table_separates_untracked_and_listings(self):
        data = results()
        data["checks"]["dominance"][0].update({
            "compared": 1,
            "untracked": [{"key": "node_modules/file", "tracer_id": "f:one", "held": "ancestor"}],
            "listings": [{"key": "src"}],
        })
        rendered = report.render(data)
        self.assertIn("node_modules/file [f:one] (held: ancestor)", rendered)
        self.assertIn("src (listing on both sides; ids not comparable)", rendered)
        self.assertIn("| build / fuse-userns | 0 | 1 |", rendered)

    def test_sandbox_npm_reports_why_ptrace_was_not_compared(self):
        data = results()
        data["observations"] = {"ci-sandbox": [{"phase": "lifted", "apparmor_userns": "0", "failures": [],
            "rows": [{"workload": "npm", "ptrace": {"proof_recorded": False,
                       "reason": ["stoop: not recorded: connect to 127.0.0.53:53"]}, "overlay": {}}]}]}
        rendered = report.render(data)
        self.assertIn("lifted / npm: no ptrace comparison: stoop: not recorded: connect to 127.0.0.53:53", rendered)
        data["observations"]["ci-sandbox"][0]["rows"][0]["ptrace"]["proof_recorded"] = True
        self.assertNotIn("no ptrace comparison", report.render(data))

    def test_renders_expected_table(self):
        expected = (HERE / "report-expected.txt").read_text(encoding="utf-8")
        self.assertEqual(report.render(results()), expected)

    def test_separate_runner_tables_and_missing_measurement(self):
        first = results()
        second = copy.deepcopy(first)
        second["runner"] = "macos-latest"
        del second["measurements"]["build"]["fuse-userns"]
        self.assertIn("## ubuntu-24.04", report.render(first))
        self.assertIn("## macos-latest", report.render(second))
        self.assertNotIn("fuse-userns record", report.render(second))

    def test_network_observation_has_its_own_heading(self):
        data = results()
        data["observations"] = {"net-loopback": [
            {"mode": "ptrace-default", "recorded": False, "second_skipped": False,
             "record_messages": ["stoop: not recorded: network"], "second_messages": ["stoop: ran"]}]}
        text = report.render(data)
        self.assertIn("### Net loopback", text)
        self.assertIn("ptrace-default | False | False | stoop: not recorded: network | stoop: ran", text)
        self.assertNotIn("### Net loopback", report.render(results()))

    def test_report_shows_both_observers_unplannable_lists(self):
        data = results()
        data["measurements"]["build"]["ptrace"]["records"][0]["unplannable"] = ["renamed a directory"]
        data["measurements"]["build"]["fuse-userns"]["records"][0]["unplannable"] = []
        text = report.render(data)
        self.assertIn('["renamed a directory"]', text)
        self.assertIn("| [] |", text)
        self.assertIn("ptrace unplannable", text)
        self.assertIn("fuse-userns unplannable", text)

    def test_instrument_and_startup_refusal_are_visible(self):
        data = results()
        data["measurements"]["build"]["ptrace"]["record"]["source"] = "GitHub Actions jobs API, 1 s resolution"
        data["startup"]["ptrace"] = {"reason": "not traced: mount refused", "samples_ms": []}
        text = report.render(data)
        self.assertIn("ptrace record median / max (s; GitHub Actions jobs API, 1 s resolution)", text)
        self.assertIn("ptrace: not measured: not traced: mount refused", text)


if __name__ == "__main__":
    unittest.main()
