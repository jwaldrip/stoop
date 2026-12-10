import json
import os
import sys
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest
from unittest.mock import patch

import aggregate
import dominance
import fixtures
import gate
import report
import portable
import linux
import selection
import workload


class SelectionTests(unittest.TestCase):
    def test_pull_request_forces_one_repeat_and_fixed_slim_runner(self):
        data = selection.selection("pull_request", "19", "fuse-sudo", "private-a", "private-b")
        self.assertEqual(data["repeats"], [1])
        self.assertEqual(data["tiers"], "auto,nfs-sudo")
        self.assertIn("ubuntu-slim", data["expected"])
        self.assertNotIn("private-a", data["expected"])
        self.assertEqual(len([item for item in data["reuse"] if item["runner"] == "ubuntu-slim"]), 3)

    def test_dispatch_preserves_forced_tiers_and_optional_labels(self):
        data = selection.selection("workflow_dispatch", "2", "fuse-sudo,nfs-sudo", "extra-a", "")
        self.assertEqual(data["repeats"], [1, 2])
        self.assertEqual(data["tiers"], "auto,fuse-sudo,nfs-sudo")
        self.assertIn("extra-a", data["expected"])
        with self.assertRaises(ValueError):
            selection.selection("workflow_dispatch", "1", "unknown", "", "")


class WorkflowDependencyTests(unittest.TestCase):
    @unittest.skipUnless(shutil.which("ruby"), "Ruby YAML parser is unavailable")
    def test_linux_and_windows_jobs_do_not_depend_on_macos_builds(self):
        workflow = Path(__file__).resolve().parents[2] / ".github/workflows/overlay-matrix.yml"
        command = [shutil.which("ruby"), "-r", "yaml", "-r", "json", "-e",
                   "print JSON.generate(YAML.load_file(ARGV[0], aliases: true))", str(workflow)]
        parsed = subprocess.run(command, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, check=True)
        jobs = json.loads(parsed.stdout)["jobs"]
        def dependencies(name):
            pending = list(jobs[name].get("needs", []))
            found = set()
            while pending:
                item = pending.pop()
                if item not in found:
                    found.add(item)
                    pending.extend(jobs[item].get("needs", []))
            return found
        platform_jobs = {
            "build_linux_x86": ("linux_x86", "slim", "reuse_seed_linux_x86", "reuse_read_linux_x86"),
            "build_linux_arm": ("linux_arm", "reuse_seed_linux_arm", "reuse_read_linux_arm"),
            "build_mac_arm": ("portable_mac_arm", "startup_mac_arm", "reuse_seed_mac_arm", "reuse_read_mac_arm"),
            "build_mac_x86": ("portable_mac_x86", "startup_mac_x86"),
            "build_windows": ("portable_windows", "startup_windows", "reuse_seed_windows", "reuse_read_windows"),
        }
        for build, names in platform_jobs.items():
            for name in names:
                with self.subTest(job=name):
                    self.assertEqual(dependencies(name).intersection(platform_jobs), {build})
        jobs["linux_x86"]["needs"].append("build_mac_arm")
        self.assertIn("build_mac_arm", dependencies("linux_x86"))


class RunnerReportTests(unittest.TestCase):
    def test_slim_reports_refusal_and_unscheduled_cargo(self):
        result = {"runner": "ubuntu-slim", "measurements": {}, "startup": {},
                  "not_measured_workloads": ["cargo"],
                  "observations": {"exit-seven": [{"mode": "auto", "tier": None, "command_ran": True,
                      "proof_recorded": False, "exit": 7, "reason": ["not traced: /dev/fuse missing"]}]}}
        rendered = report.render(result)
        self.assertIn("cargo (not measured: this clean-build corpus exceeded", rendered)
        self.assertIn("| auto | none | True | 7 | False | not traced: /dev/fuse missing |", rendered)
        result["not_measured_workloads"] = []
        self.assertNotIn("15-minute job limit", report.render(result))


class WindowsRefusalTests(unittest.TestCase):
    def test_unsupported_baseline_requires_every_condition(self):
        message = "unsupported Windows build; requires build 26100 or later"
        self.assertTrue(portable.windows_refusal_matches(2, message, False))
        self.assertFalse(portable.windows_refusal_matches(7, message, False))
        self.assertFalse(portable.windows_refusal_matches(2, "unsupported", False))
        self.assertFalse(portable.windows_refusal_matches(2, message + " REFUSAL_COMMAND_RAN", False))
        self.assertFalse(portable.windows_refusal_matches(2, message, True))

    def test_collector_requires_refusal_and_preserves_native_control(self):
        with tempfile.TemporaryDirectory() as temp:
            base = Path(temp)
            (base / "evidence").mkdir()
            (base / "markers").mkdir()
            (base / "markers/native-nested").write_text("run\nrun\n")
            (base / "mounts-before.json").write_text("[]")
            observation = {"exit": 2, "output": "unsupported; requires 26100", "proof": False,
                           "command_ran": False, "passed": True}
            refusal = base / "evidence/refusal.json"
            refusal.write_text(json.dumps(observation))
            steps = {"native_nested_record": {"outcome": "success"},
                     "native_nested_skip": {"outcome": "success"},
                     "overlay_nested_record": {"outcome": "failure"},
                     "overlay_nested_skip": {"outcome": "failure"}}
            with patch.object(portable, "BASE", base), patch.object(fixtures, "WORKLOADS", ("nested",)), \
                 patch.object(portable.sys, "platform", "win32"), patch.object(portable, "mount_snapshot", return_value=[]):
                result = portable.collect("windows-2022", steps)
                self.assertEqual(result["failures"], [])
                self.assertEqual(result["measurements"]["nested"]["native"]["execution_count"], 2)
                self.assertEqual(result["measurements"]["nested"]["smb"]["records"], [])
                self.assertIn("requires 26100", report.render(result))
                observation["exit"] = 7
                refusal.write_text(json.dumps(observation))
                broken = portable.collect("windows-2022", steps)
                self.assertTrue(any("unsupported-build" in failure for failure in broken["failures"]))


class FixtureTests(unittest.TestCase):
    def test_nested_overlay_forces_the_inner_observer(self):
        env = {"MATRIX_BINARY": "/fake/stoop", "MATRIX_INNER_STORE": "/tmp/fake-store"}
        for outer in ("ptrace", "overlay"):
            with self.subTest(outer=outer), patch.dict(os.environ, {**env, "MATRIX_OBSERVER": outer}), \
                 patch.object(sys, "argv", ["workload.py", "nested_overlay"]), \
                 patch.object(workload, "run") as run:
                workload.main()
                command = run.call_args.args[0]
                self.assertEqual(command[command.index("--observer") + 1], "overlay")


    def test_only_checkout_is_a_comparison_root(self):
        with tempfile.TemporaryDirectory() as temp:
            base = Path(temp)
            root, tool = base / "checkout", base / "tool"
            root.mkdir()
            tool.mkdir()
            roots = linux.roots_for(root)
            self.assertEqual(roots, [root.absolute()])
            trace = {"argv": ["tool"], "cwd": "", "provenance": {"tracer": "ptrace-seccomp"}, "inputs": [
                {"path": str(tool / "input"), "id": "f:outside"},
                {"path": "inside", "id": "f:inside"}], "unplannable": []}
            overlay = {"argv": ["tool"], "cwd": "", "provenance": {"tracer": "overlay-nfs", "contract": 2},
                       "inputs": [{"path": "inside", "id": "f:inside"}], "unplannable": []}
            self.assertEqual(linux.root_count(trace, root, roots), 1)
            self.assertEqual(dominance.compare(trace, overlay, roots, root), [])
            overlay["inputs"] = []
            self.assertEqual(dominance.compare(trace, overlay, roots, root)[0]["kind"], "missing-or-weaker")

    def test_tool_boundary_reports_tracer_and_rejects_overlay_reexecution(self):
        with tempfile.TemporaryDirectory() as temp:
            base = Path(temp)
            home, cache = base / "home", base / "toolcache"
            (home / ".cargo").mkdir(parents=True)
            cache.mkdir()
            env = {"HOME": str(home), "RUNNER_TOOL_CACHE": str(cache)}
            bad = [False]
            seen = []
            def execute(argv, root, _env, log, timeout=5400):
                observer = argv[argv.index("--observer") + 1]
                paths = list(map(Path, argv[-2:]))
                replay = log.name.endswith("-replay.log")
                seen.append((observer, replay, [path.read_text() for path in paths], paths))
                if not replay:
                    line = "MATRIX_TOOL_READ_OK\n"
                    if observer == "overlay":
                        line += "stoop: overlay frontend=fuse tier=fuse-sudo\n"
                else:
                    line = "stoop: recorded\n" if observer == "overlay" and bad[0] else "stoop: skip tool-boundary\n"
                return 0, line, 0.1
            def proof_at(store, _key):
                mode = store.name
                tracer = "overlay-nfs" if mode == "overlay" else "ptrace-seccomp"
                return {"view": "stable", "provenance": {"tracer": tracer, "contract": 2}}, store / "proof.json"
            with patch.object(linux, "execute", side_effect=execute), patch.object(linux, "proof_at", side_effect=proof_at):
                result = {"observations": {}, "failures": []}
                linux.tool_boundary(base / "stoop", base / "good", result, env)
                self.assertEqual(result["failures"], [])
                self.assertTrue(result["observations"]["tool-boundary"][1]["view_unchanged"])
                self.assertEqual(seen[0][2], ["before\n", "before\n"])
                self.assertEqual(seen[1][2], ["after\n", "after\n"])
                self.assertTrue(seen[0][3][0].is_relative_to(home / ".cargo"))
                self.assertTrue(seen[0][3][1].is_relative_to(cache))
                bad[0] = True
                broken = {"observations": {}, "failures": []}
                linux.tool_boundary(base / "stoop", base / "bad", broken, env)
                self.assertIn("tool-boundary overlay", broken["failures"][0])
    def test_restored_fixture_matches_then_detects_changed_bytes(self):
        source = Path(__file__).resolve().parents[2]
        with tempfile.TemporaryDirectory() as temp:
            seed, target = Path(temp) / "seed", Path(temp) / "case"
            expected = fixtures.prepare(source, seed, ("nested",))["nested"]
            self.assertEqual(fixtures.restore(seed, target, "nested"), expected)
            (target / "input.txt").write_text("changed\n", encoding="utf-8")
            self.assertNotEqual(fixtures.digest(target), expected)
            self.assertEqual(fixtures.restore(seed, target, "nested"), expected)

    def test_tier_is_taken_from_the_launcher_message(self):
        self.assertEqual(linux.selected_tier("stoop: overlay frontend=fuse tier=fuse-sudo"), "fuse-sudo")
        self.assertEqual(linux.selected_tier("stoop: overlay frontend=fuse tier=fuse-host"), "fuse-host")
        self.assertEqual(linux.selected_tier("stoop: mounted NFS with mount(2)"), "nfs-sudo")
        self.assertIsNone(linux.selected_tier("stoop: recorded"))

    def test_nested_launcher_message_cannot_mask_outer_tier(self):
        start = "MATRIX_WORKLOAD_START nested_overlay\n"
        end = "MATRIX_WORKLOAD_OK nested_overlay\n"
        fuse = "stoop: overlay frontend=fuse tier=fuse-sudo\n"
        nfs = "stoop: overlay frontend=nfs tier=nfs-sudo\n"
        self.assertEqual(linux.selected_tier(start + fuse + end + nfs), "nfs-sudo")
        self.assertEqual(linux.selected_tier(fuse + start + nfs + end), "fuse-sudo")

    def test_observed_run_refuses_an_existing_store(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            store = root / "store"
            store.mkdir()
            with patch.object(linux, "execute") as execute:
                with self.assertRaises(FileExistsError):
                    linux.observed(root / "stoop", "ptrace", ["true"], root, {}, store,
                                   root / "logs" / "run", "ptrace")
                execute.assert_not_called()

    def test_recorded_proof_is_snapshotted_before_replay(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            store, log = root / "stores" / "run", root / "logs" / "run"
            proof = {"provenance": {"tracer": "ptrace-seccomp"}, "inputs": []}
            calls = 0
            def execute(*args, **kwargs):
                nonlocal calls
                calls += 1
                path = store / "proofs" / "matrix.json"
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text(json.dumps({"proofs": [proof] * calls}))
                return 0, "MATRIX_WORKLOAD_OK", 0.1
            with patch.object(linux, "execute", side_effect=execute):
                _, loaded, snapshot = linux.observed(root / "stoop", "ptrace", ["true"],
                                                     root, {}, store, log, "ptrace")
            self.assertEqual(dominance.read_proof(snapshot), loaded)
            with self.assertRaisesRegex(ValueError, "exactly one proof"):
                dominance.read_proof(store / "proofs" / "matrix.json")


class AggregateTests(unittest.TestCase):
    def test_missing_platform_is_not_run_and_fails_the_gate(self):
        with tempfile.TemporaryDirectory() as temp:
            result = aggregate.combine(Path(temp), ["macos-latest"], {})[0]
            self.assertTrue(result["not_run"])
            self.assertIn("not run", report.render(result))
            self.assertTrue(gate.inspect(result)[1])

    def test_split_slim_artifacts_retain_workloads_and_proof_origins(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            for workload in ("cargo", "make"):
                folder = root / ("matrix-slim-" + workload)
                folder.mkdir()
                data = {"runner": "ubuntu-slim", "measurements": {workload: {"ptrace": {"records": []}}},
                        "startup": {}, "observations": {}, "failures": [],
                        "checks": {"dominance": [{"name": workload, "violations": []}], "reuse": [],
                                   "file_command": [], "teardown": []}}
                (folder / "results.json").write_text(json.dumps(data), encoding="utf-8")
            result = aggregate.combine(root, ["ubuntu-slim"], {})[0]
            self.assertEqual(set(result["measurements"]), {"cargo", "make"})
            self.assertEqual({item["proof_artifact"] for item in result["checks"]["dominance"]},
                             {"matrix-slim-cargo", "matrix-slim-make"})

    def test_nested_startup_proofs_are_not_startup_results(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            corpus = root / "matrix-linux-ubuntu"
            corpus.mkdir()
            (corpus / "results.json").write_text(json.dumps({
                "runner": "ubuntu", "measurements": {}, "startup": {}, "observations": {}, "failures": [],
                "checks": {"dominance": [], "reuse": [], "file_command": [], "teardown": []}}))
            (corpus / "startup.json").write_text(json.dumps({
                "runner": "ubuntu", "modes": {"native": {"p50_ms": 2, "p95_ms": 3}}}))
            nested = corpus / "startup-stores" / "native-1" / "proofs"
            nested.mkdir(parents=True)
            (nested / "startup.json").write_text(json.dumps({"key": "startup", "proofs": [{}]}))
            result = aggregate.combine(root, ["ubuntu"], {})[0]
            self.assertEqual(result["startup"]["native"]["p50_ms"], 2)

    def test_portable_steps_use_actions_api_timestamps(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            folder = root / "matrix-portable-macos-latest-1"
            folder.mkdir()
            data = {"runner": "macos-latest", "job_name": "Portable macos-latest 1", "failures": [],
                    "startup": {}, "observations": {}, "checks": {"reuse": []},
                    "measurements": {"make": {"native": {"records": [],
                        "step_names": {"record": "native make record", "skip": "native make skip"}}}}}
            (folder / "results.json").write_text(json.dumps(data), encoding="utf-8")
            steps = [{"name": "native make record", "started_at": "2026-01-01T00:00:00Z",
                      "completed_at": "2026-01-01T00:00:03Z"},
                     {"name": "native make skip", "started_at": "2026-01-01T00:00:03Z",
                      "completed_at": "2026-01-01T00:00:04Z"}]
            result = aggregate.combine(root, ["macos-latest"], {data["job_name"]: {"steps": steps}})[0]
            self.assertEqual(result["measurements"]["make"]["native"]["record"]["median_s"], 3)
            self.assertEqual(result["measurements"]["make"]["native"]["skip"]["median_s"], 1)


if __name__ == "__main__":
    unittest.main()
