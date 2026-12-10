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
        paired = [step for step in jobs["portable_windows"]["steps"]
                  if step.get("id", "").startswith(("dtrace_", "overlay_"))
                  and step.get("id", "").endswith(("_record", "_skip"))]
        self.assertEqual(len(paired), 36)
        for step in paired:
            self.assertTrue(step["shell"].startswith("matrix-pair-shell sh --observer "))
            self.assertNotIn("${{", step["shell"])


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

    def test_slim_fallback_requires_command_exits_and_all_reasons(self):
        reason = ("stoop: not traced (overlay could not start: fuse-userns: x; fuse-sudo: x; "
                  "nfs-sudo: x; fuse-host: x); running without a proof")
        row = {"record_exit": 0, "skip_exit": 0, "command_ran": True, "replay_command_ran": True,
               "reason": [reason], "replay_reason": [reason]}
        self.assertTrue(linux.slim_fallback(row, "auto"))
        self.assertFalse(linux.slim_fallback({**row, "replay_command_ran": False}, "auto"))
        self.assertFalse(linux.slim_fallback({**row, "skip_exit": 1}, "auto"))
        self.assertFalse(linux.slim_fallback({**row, "reason": [reason.replace("fuse-host:", "missing")]}, "auto"))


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
                self.assertIn("inner-output.txt", command[-1])


    def test_nested_refusals_are_narrowly_classified(self):
        self.assertEqual(linux.nested_refusal("nested", "ptrace", ["stoop: not recorded: it traced another process"]),
                         "tracer refused, not compared")
        self.assertEqual(linux.nested_refusal("nested_overlay", "ptrace",
                                             ["stoop: not recorded: it connected to a local service"]),
                         "tracer refused, not compared")
        self.assertIsNone(linux.nested_refusal("nested_overlay", "overlay", ["stoop: not recorded: it reads .git"]))
        self.assertEqual(linux.nested_refusal("git-head", "ptrace", ["stoop: not recorded: it reads .git"]),
                         "tracer refused, not compared")
        self.assertIsNone(linux.nested_refusal("nested", "ptrace", ["stoop: not recorded: unknown failure"]))
        self.assertIsNone(linux.nested_refusal("nested", "overlay", ["it reads .git", "another failure"]))

    def test_nested_messages_distinguish_inner_from_outer(self):
        output = ("stoop: overlay frontend=fuse tier=fuse-sudo\n"
                  "MATRIX_WORKLOAD_START nested_overlay\n"
                  "stoop: overlay tier=fuse-userns unavailable: denied\n"
                  "stoop: not traced (no tier); running without a proof\n"
                  "INNER_EXECUTED nested input\nMATRIX_WORKLOAD_OK nested_overlay\n"
                  "stoop: not recorded: it reads .git\n")
        outer, inner = linux.nested_parts(output)
        self.assertIn("it reads .git", outer)
        self.assertNotIn("not traced", outer)
        self.assertIn("fuse-userns unavailable: denied", inner)
        self.assertIn("not traced", inner)
        self.assertIsNone(linux.nested_parts("ordinary command output")[1])

    def test_nested_outer_proof_and_changed_input_control(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            (root / "input.txt").write_text("nested input\n")
            (root / "inner-output.txt").write_text("nested input\n")
            proof = {"inputs": [{"path": "input.txt", "id": "f:original"}],
                     "outputs": [{"path": "inner-output.txt", "id": "f:output"}]}
            def execute(_argv, cwd, _env, _log):
                (cwd / "inner-output.txt").write_text((cwd / "input.txt").read_text())
                return 0, "INNER_EXECUTED nested input after mutation\nMATRIX_WORKLOAD_OK nested_overlay", 0.1
            with patch.object(linux, "execute", side_effect=execute):
                result = linux.nested_outer_control(root / "stoop", root, {}, root / "store", root / "case",
                                                    "auto", proof, "nested_overlay")
            self.assertTrue(all(result[name] for name in ("read_recorded", "write_recorded",
                                                         "input_change_reran", "output_reflects_change")))
            proof["inputs"] = []
            with patch.object(linux, "execute", return_value=(0, "stoop: skip matrix", 0.1)):
                broken = linux.nested_outer_control(root / "stoop", root, {}, root / "store", root / "case",
                                                    "auto", proof, "nested_overlay")
            self.assertFalse(broken["read_recorded"])
            self.assertFalse(broken["input_change_reran"])

    def test_nested_tracer_refusal_does_not_hide_overlay_control(self):
        with tempfile.TemporaryDirectory() as temp:
            base = Path(temp)
            evidence = base / "evidence"
            evidence.mkdir()
            proof = {"provenance": {"tracer": "overlay-fuse", "contract": 2}, "inputs": []}
            control = {"read_recorded": True, "write_recorded": True, "input_change_reran": True,
                       "output_reflects_change": True}
            def observed(_binary, label, _argv, _root, _env, _store, _log, observer, _tier, workload_cache=None):
                run = {"record_exit": 0, "skip_exit": 0, "command_ran": True, "skipped": observer == "overlay",
                       "record_seconds": 0.1, "skip_seconds": 0.1,
                       "tier": "fuse-sudo" if observer == "overlay" else None,
                       "reason": ["stoop: not recorded: it traced another process"] if observer == "ptrace" else []}
                return run, proof if observer == "overlay" else None, evidence / "overlay.json"
            def execute(*_args):
                return 0, "MATRIX_WORKLOAD_OK nested", 0.1
            result = {"measurements": {}, "observations": {}, "failures": [], "checks": {"dominance": []}}
            with patch.object(fixtures, "restore", return_value="fixture"), \
                 patch.object(linux, "execute", side_effect=execute), patch.object(linux, "observed", side_effect=observed), \
                 patch.object(linux, "nested_outer_control", return_value=control):
                linux.run_corpus(base / "stoop", base / "seed", evidence, result, {}, 1, ["auto"], ["nested"])
            self.assertEqual(result["failures"], [])
            self.assertEqual(result["measurements"]["nested"]["ptrace"]["runs"][0]["classification"],
                             "tracer refused, not compared")
            self.assertTrue(result["measurements"]["nested"]["auto"]["runs"][0]["outer_control"]["input_change_reran"])
            self.assertEqual(result["observations"]["not-compared"][0]["reason"], "tracer refused, not compared")

    def test_latest_proof_accepts_a_tracer_rerun(self):
        with tempfile.TemporaryDirectory() as temp:
            store = Path(temp)
            (store / "proofs").mkdir()
            path = store / "proofs/example.json"
            path.write_text(json.dumps({"proofs": [{"created": 2}, {"created": 1}]}))
            self.assertEqual(linux.proof_at(store, "example", latest=True)[0]["created"], 2)
            with self.assertRaisesRegex(ValueError, "exactly one proof"):
                linux.proof_at(store, "example")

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
                    line = ("MATRIX_TOOL_READ_OK\nstoop: recorded\n" if observer == "ptrace" or bad[0]
                            else "stoop: skip tool-boundary\n")
                return 0, line, 0.1
            def proof_at(store, _key, latest=False):
                mode = store.name
                tracer = "overlay-fuse" if mode == "overlay" else "ptrace-seccomp"
                return {"view": "stable", "provenance": {"tracer": tracer, "contract": 2}}, store / "proof.json"
            with patch.object(linux, "execute", side_effect=execute), patch.object(linux, "proof_at", side_effect=proof_at):
                result = {"observations": {}, "failures": []}
                linux.tool_boundary(base / "stoop", base / "good", result, env)
                self.assertEqual(result["failures"], [])
                self.assertEqual(result["observations"]["tool-boundary"][0]["replay_outcome"], "ran again")
                self.assertEqual(result["observations"]["tool-boundary"][1]["expected"], "skip with unchanged view")
                self.assertTrue(result["observations"]["tool-boundary"][1]["view_unchanged"])
                self.assertEqual(seen[0][2], ["before\n", "before\n"])
                self.assertEqual(seen[1][2], ["after\n", "after\n"])
                self.assertTrue(seen[0][3][0].is_relative_to(home / ".cargo"))
                self.assertTrue(seen[0][3][1].is_relative_to(cache))
                bad[0] = True
                broken = {"observations": {}, "failures": []}
                linux.tool_boundary(base / "stoop", base / "bad", broken, env)
                self.assertIn("tool-boundary overlay", broken["failures"][0])

    @unittest.skipUnless(shutil.which("git"), "git is unavailable")
    def test_git_fixtures_restore_and_exercise_requested_paths(self):
        source = Path(__file__).resolve().parents[2]
        with tempfile.TemporaryDirectory() as temp:
            base = Path(temp)
            seed = base / "seed"
            fixtures.prepare(source, seed, fixtures.GIT_CASES)
            for name in fixtures.GIT_CASES:
                with self.subTest(case=name):
                    root = base / "case"
                    fixtures.restore(seed, root, name)
                    snapshot = fixtures.tracked_snapshot(root)
                    self.assertTrue(snapshot["git"])
                    self.assertIn(".matrix-workload.py", snapshot["files"])
                    self.assertNotIn("src/scratch.txt", snapshot["files"])
                    self.assertNotIn("build/out/data.txt", snapshot["files"])
                    self.assertNotIn("pkg/untracked.txt", snapshot["files"])
                    run = subprocess.run([sys.executable, ".matrix-workload.py", name], cwd=root,
                                         stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
                    self.assertEqual(run.returncode, 0, run.stdout)
                    self.assertIn(f"MATRIX_WORKLOAD_OK {name}", run.stdout)

    def test_git_corpus_wires_snapshots_and_catches_missing_tracked_input(self):
        with tempfile.TemporaryDirectory() as temp:
            base = Path(temp)
            missing = [False]
            def observe(_binary, _label, _argv, root, _env, _store, _log, observer, _tier, workload_cache=None):
                snapshot = {"version": 1, "root": str(root), "git": True, "files": ["src/input.txt"],
                            "nested": [], "folds": False}
                run = {"record_exit": 0, "skip_exit": 0, "command_ran": True, "skipped": True,
                       "record_seconds": .1, "skip_seconds": .1, "reason": [],
                       "tier": "fuse-sudo" if observer == "overlay" else None, "tracked_snapshot": snapshot}
                inputs = [] if missing[0] and observer == "overlay" else [{"path": "src/input.txt", "id": "f:one"}]
                proof = {"argv": ["read"], "cwd": "", "inputs": inputs,
                         "provenance": {"tracer": "overlay-fuse" if observer == "overlay" else "ptrace-seccomp",
                                        "contract": 2}}
                return run, proof, base / "evidence" / "proof.json"
            def execute(*_args):
                return 0, "MATRIX_WORKLOAD_OK git-tracked", .1
            def run():
                result = {"measurements": {}, "observations": {}, "failures": [], "checks": {"dominance": []}}
                with patch.object(fixtures, "restore", return_value="fixture"), patch.object(linux, "execute", side_effect=execute), \
                     patch.object(linux, "observed", side_effect=observe):
                    linux.run_corpus(base / "stoop", base / "seed", base / "evidence", result, {}, 1, ["auto"], ["git-tracked"])
                return result
            good = run()
            self.assertEqual(good["failures"], [])
            self.assertEqual(good["checks"]["dominance"][0]["compared"], 1)
            self.assertEqual(good["checks"]["dominance"][0]["violations"], [])
            missing[0] = True
            broken = run()
            self.assertEqual(broken["checks"]["dominance"][0]["violations"][0]["kind"], "missing-or-weaker")

    def test_git_case_guard_rejects_missing_tracked_and_untracked_markers(self):
        root = Path("/matrix")
        tracked = {"inputs": [{"path": "src/input.txt", "id": "f:hash"}], "outputs": [], "priors": []}
        self.assertEqual(linux.git_case_problems("git-tracked", "overlay", tracked, root), [])
        self.assertTrue(linux.git_case_problems("git-tracked", "overlay", {"inputs": []}, root))
        untracked = {"inputs": [{"path": "build", "id": "a"}], "outputs": [], "priors": []}
        self.assertEqual(linux.git_case_problems("git-untracked-dir", "overlay", untracked, root), [])
        self.assertTrue(linux.git_case_problems("git-untracked-dir", "overlay", {"inputs": []}, root))
        untracked["outputs"] = [{"path": ".git/HEAD", "id": "f:bad"}]
        self.assertIn(".git", linux.git_case_problems("git-untracked-dir", "overlay", untracked, root)[0])

    @unittest.skipUnless(shutil.which("git"), "git is unavailable")
    def test_tracked_snapshot_distinguishes_index_changes(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            subprocess.run(["git", "init", "-q", str(root)], check=True)
            (root / "tracked.txt").write_text("tracked")
            (root / "untracked.txt").write_text("untracked")
            subprocess.run(["git", "-C", str(root), "add", "tracked.txt"], check=True)
            first = fixtures.tracked_snapshot(root)
            self.assertEqual(first["files"], ["tracked.txt"])
            (root / "untracked.txt").write_text("changed")
            self.assertEqual(fixtures.tracked_snapshot(root), first)
            subprocess.run(["git", "-C", str(root), "add", "untracked.txt"], check=True)
            self.assertNotEqual(fixtures.tracked_snapshot(root), first)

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
