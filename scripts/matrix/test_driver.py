import contextlib
import io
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
import proofs
import fixtures
import gate
import report
import portable
import linux
import selection
import workload


class SelectionTests(unittest.TestCase):
    def test_pull_request_forces_one_repeat_and_fixed_slim_runner(self):
        data = selection.selection("pull_request", "19", "fuse-sudo", "private-a", "private-b", False)
        self.assertEqual(data["repeats"], [1])
        self.assertEqual(data["tiers"], "auto,nfs-sudo")
        self.assertIn("ubuntu-slim", data["expected"])
        self.assertNotIn("private-a", data["expected"])
        self.assertEqual(len([item for item in data["reuse"] if item["runner"] == "ubuntu-slim"]), 3)

    def test_only_draft_pull_requests_omit_macos(self):
        for event, draft, skipped in (("pull_request", True, True), ("pull_request", False, False),
                                      ("push", True, False), ("workflow_dispatch", False, False)):
            with self.subTest(event=event, draft=draft):
                data = selection.selection(event, "1", "auto", "", "", draft)
                self.assertEqual(data["macos_draft_skipped"], skipped)
                for runner in ("macos-latest", "macos-15-intel"):
                    self.assertEqual(runner in data["expected"], not skipped)
                    self.assertEqual(any(item["runner"] == runner for item in data["portable"]), not skipped)
                self.assertIn("windows-2022", data["expected"])

    def test_selection_uses_event_draft_state_and_rejects_missing_state(self):
        with tempfile.TemporaryDirectory() as temp:
            output = Path(temp) / "output"
            for draft in ("true", "false"):
                output.write_text("")
                env = {"GITHUB_EVENT_NAME": "pull_request", "GITHUB_OUTPUT": str(output), "MATRIX_PR_DRAFT": draft}
                with patch.dict(os.environ, env, clear=True):
                    self.assertEqual(selection.main(), 0)
                values = dict(line.split("=", 1) for line in output.read_text().splitlines())
                self.assertEqual(json.loads(values["macos_draft_skipped"]), draft == "true")
                self.assertEqual("macos-latest" in json.loads(values["expected"]), draft == "false")
            with patch.dict(os.environ, {"GITHUB_EVENT_NAME": "pull_request"}, clear=True):
                self.assertEqual(selection.main(), 1)

    def test_dispatch_preserves_forced_tiers_and_optional_labels(self):
        data = selection.selection("workflow_dispatch", "2", "fuse-sudo,nfs-sudo", "extra-a", "", False)
        self.assertEqual(data["repeats"], [1, 2])
        self.assertEqual(data["tiers"], "auto,fuse-sudo,nfs-sudo")
        self.assertIn("extra-a", data["expected"])
        with self.assertRaises(ValueError):
            selection.selection("workflow_dispatch", "1", "unknown", "", "", False)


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
                  if step.get("id", "").startswith("overlay_")
                  and step.get("id", "").endswith(("_record", "_skip"))]
        self.assertEqual(len(paired), 18)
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
    def test_phase_controls_reject_other_phase_and_any_proof(self):
        old = "stoop: unsupported Windows build 20348; overlay requires build 26100 or later"
        new = ("stoop: not traced (overlay could not start: unsupported Windows build 20348; "
               "the overlay needs build 26100 or later); running without a proof\nREFUSAL_COMMAND_RAN")
        self.assertTrue(portable.windows_refusal_matches("pre-flip", "overlay", 2, old, False, False))
        self.assertFalse(portable.windows_refusal_matches("flip", "overlay", 2, old, False, False))
        for mode in ("default", "auto", "overlay"):
            self.assertTrue(portable.windows_refusal_matches("flip", mode, 7, new, False, False))
            self.assertFalse(portable.windows_refusal_matches("flip", mode, 7, new, True, False))
            self.assertFalse(portable.windows_refusal_matches("flip", mode, 7, new, False, True))
            self.assertFalse(portable.windows_refusal_matches("flip", mode, 2, new, False, False))
        self.assertFalse(portable.windows_refusal_matches("pre-flip", "overlay", 7, new, False, False))
        self.assertTrue(portable.windows_refusal_matches("pre-flip", "default", 7, "REFUSAL_COMMAND_RAN", False, False))

    def test_collector_exercises_each_unsupported_row(self):
        with tempfile.TemporaryDirectory() as temp:
            base = Path(temp)
            evidence = base / "evidence"
            (evidence / "pairs").mkdir(parents=True)
            (base / "markers").mkdir()
            (base / "mounts-before.json").write_text("[]")
            (base / "markers/native-make").write_text("run\nrun\n")
            old = "stoop: unsupported Windows build 20348; overlay requires build 26100 or later"
            controls = {"default": {"exit": 7, "output": "REFUSAL_COMMAND_RAN", "proof": False, "job": False},
                        "auto": {"exit": 7, "output": "REFUSAL_COMMAND_RAN", "proof": False, "job": False},
                        "overlay": {"exit": 2, "output": old, "proof": False, "job": False}}
            (evidence / "refusal.json").write_text(json.dumps(controls))
            pair = {stage: {"exit": 2, "output": old} for stage in ("record", "skip")}
            (evidence / "pairs/overlay-make.json").write_text(json.dumps(pair))
            steps = {"native_make_record": {"outcome": "success"}, "native_make_skip": {"outcome": "success"}}
            with patch.object(portable, "BASE", base), patch.object(fixtures, "WORKLOADS", ("make",)), \
                 patch.object(portable.sys, "platform", "win32"), patch.object(portable, "mount_snapshot", return_value=[]), \
                 patch.dict(os.environ, {"MATRIX_EXPECTED_PHASE": "pre-flip"}):
                result = portable.collect("windows-2022", steps)
                self.assertEqual(result["failures"], [])
                self.assertTrue(result["measurements"]["make"]["smb"]["unsupported_control"]["passed"])
                pair["skip"]["exit"] = 7
                (evidence / "pairs/overlay-make.json").write_text(json.dumps(pair))
                broken = portable.collect("windows-2022", steps)
                self.assertTrue(any("unsupported-build control failed" in failure for failure in broken["failures"]))
                (evidence / "pairs/overlay-make.json").unlink()
                supported = portable.collect("windows-2025", steps)
                self.assertEqual(supported["measurements"]["make"]["native"]["execution_count"], 2)
                self.assertTrue(any("same-step pair was not measured" in failure for failure in supported["failures"]))

    def test_nested_unsupported_control_distinguishes_code_from_execution(self):
        old = "stoop: unsupported Windows build 20348; overlay requires build 26100 or later"
        new = ("stoop: not traced (overlay could not start: unsupported Windows build 20348; "
               "the overlay needs build 26100 or later); running without a proof")
        with tempfile.TemporaryDirectory() as temp:
            base = Path(temp)
            evidence = base / "evidence"
            (evidence / "pairs").mkdir(parents=True)
            (evidence / "nested-unsupported").mkdir()
            (base / "mounts-before.json").write_text("[]")
            with patch.object(portable, "BASE", base), patch.object(fixtures, "WORKLOADS", ("nested_overlay",)), \
                 patch.object(portable.sys, "platform", "win32"), patch.object(portable, "mount_snapshot", return_value=[]):
                for phase in ("pre-flip", "flip"):
                    with self.subTest(phase=phase), patch.dict(os.environ, {"MATRIX_EXPECTED_PHASE": phase}):
                        if phase == "pre-flip":
                            refusal = {"default": (7, "REFUSAL_COMMAND_RAN"), "auto": (7, "REFUSAL_COMMAND_RAN"),
                                       "overlay": (2, old)}
                            pair_output, pair_exit = old, 2
                            nested_output = old + "\nCommand [\"print('INNER_EXECUTED ')\"] returned non-zero exit status 2"
                            nested_exit = 1
                        else:
                            refusal = {mode: (7, new + "\nREFUSAL_COMMAND_RAN") for mode in ("default", "auto", "overlay")}
                            pair_output, pair_exit = new + "\nMATRIX_WORKLOAD_START nested_overlay", 0
                            nested_output, nested_exit = new + "\nINNER_EXECUTED input", 0
                        controls = {mode: {"exit": status, "output": output, "proof": False, "job": False}
                                    for mode, (status, output) in refusal.items()}
                        (evidence / "refusal.json").write_text(json.dumps(controls))
                        pair = {stage: {"exit": pair_exit, "output": pair_output} for stage in ("record", "skip")}
                        (evidence / "pairs/overlay-nested_overlay.json").write_text(json.dumps(pair))
                        capture = {"exit": nested_exit, "output": nested_output, "proof": False, "job": False}
                        for stage in ("record", "skip"):
                            (evidence / "nested-unsupported" / f"native_nested_overlay_{stage}.json").write_text(json.dumps(capture))
                        result = portable.collect("windows-2022", {})
                        self.assertEqual(result["failures"], [])
                        capture["proof"] = True
                        (evidence / "nested-unsupported/native_nested_overlay_record.json").write_text(json.dumps(capture))
                        broken = portable.collect("windows-2022", {})
                        self.assertIn("native nested_overlay: unsupported-build inner control failed", broken["failures"])

class PortableCollectorTests(unittest.TestCase):
    def test_collect_cli_fails_on_recorded_collector_failures(self):
        argv = ["portable.py", "collect", "--runner", "macos-latest"]
        with patch.object(sys, "argv", argv), patch.object(portable, "collect", return_value={"failures": []}):
            self.assertEqual(portable.main(), 0)
        with patch.object(sys, "argv", argv), patch.object(portable, "collect", return_value={"failures": ["no proof"]}):
            self.assertEqual(portable.main(), 1)


class FixtureTests(unittest.TestCase):
    def test_nested_overlay_forces_the_inner_observer(self):
        env = {"MATRIX_BINARY": "/fake/stoop", "MATRIX_INNER_STORE": "/tmp/fake-store"}
        for outer in ("overlay",):
            with self.subTest(outer=outer), patch.dict(os.environ, {**env, "MATRIX_OBSERVER": outer}), \
                 patch.object(sys, "argv", ["workload.py", "nested_overlay"]), \
                 patch.object(workload, "run") as run:
                workload.main()
                command = run.call_args.args[0]
                self.assertEqual(command[command.index("--observer") + 1], "overlay")
                self.assertIn("inner-output.txt", command[-1])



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

    def test_nested_overlay_control_is_checked(self):
        with tempfile.TemporaryDirectory() as temp:
            base = Path(temp)
            evidence = base / "evidence"
            evidence.mkdir()
            proof = {"provenance": {"tracer": "overlay-fuse", "contract": 2}, "inputs": []}
            control = {"read_recorded": True, "write_recorded": True, "input_change_reran": True,
                       "output_reflects_change": True}
            def observed(_binary, label, _argv, _root, _env, _store, _log, observer, _tier, workload_cache=None):
                run = {"record_exit": 0, "skip_exit": 0, "command_ran": True, "skipped": True,
                       "record_seconds": .1, "skip_seconds": .1, "tier": "fuse-sudo", "reason": []}
                return run, proof, evidence / "overlay.json"
            with patch.object(fixtures, "restore", return_value="fixture"), \
                 patch.object(linux, "execute", return_value=(0, "MATRIX_WORKLOAD_OK nested", .1)), \
                 patch.object(linux, "observed", side_effect=observed), \
                 patch.object(linux, "nested_outer_control", return_value=control):
                result = {"measurements": {}, "observations": {}, "failures": [], "checks": {}}
                linux.run_corpus(base / "stoop", base / "seed", evidence, result, {}, 1, ["auto"], ["nested"])
            self.assertEqual(result["failures"], [])
            self.assertTrue(result["measurements"]["nested"]["auto"]["runs"][0]["outer_control"]["input_change_reran"])

    def test_latest_proof_accepts_a_tracer_rerun(self):
        with tempfile.TemporaryDirectory() as temp:
            store = Path(temp)
            (store / "proofs").mkdir()
            path = store / "proofs/example.json"
            path.write_text(json.dumps({"proofs": [{"created": 2}, {"created": 1}]}))
            self.assertEqual(linux.proof_at(store, "example", latest=True)[0]["created"], 2)
            with self.assertRaisesRegex(ValueError, "exactly one proof"):
                linux.proof_at(store, "example")

    def test_only_checkout_is_an_observed_root(self):
        with tempfile.TemporaryDirectory() as temp:
            base = Path(temp)
            root, tool = base / "checkout", base / "tool"
            root.mkdir()
            tool.mkdir()
            roots = linux.roots_for(root)
            self.assertEqual(roots, [root.absolute()])
            proof = {"inputs": [{"path": str(tool / "input"), "id": "f:outside"},
                                {"path": "inside", "id": "f:inside"}]}
            self.assertEqual(linux.root_count(proof, root, roots), 1)

    def test_tool_boundary_rejects_overlay_reexecution(self):
        with tempfile.TemporaryDirectory() as temp:
            base = Path(temp)
            home, cache_dir = base / "home", base / "toolcache"
            (home / ".cargo").mkdir(parents=True)
            cache_dir.mkdir()
            env = {"HOME": str(home), "RUNNER_TOOL_CACHE": str(cache_dir)}
            bad = [False]
            seen = []
            def execute(argv, root, _env, log, timeout=5400):
                paths = list(map(Path, argv[-2:]))
                replay = log.name.endswith("-replay.log")
                seen.append((replay, [path.read_text() for path in paths], paths))
                text = ("MATRIX_TOOL_READ_OK\nstoop: overlay frontend=fuse tier=fuse-sudo\n" if not replay
                        else "MATRIX_TOOL_READ_OK\n" if bad[0] else "stoop: skip tool-boundary\n")
                return 0, text, .1
            def proof_at(store, _key, latest=False):
                return {"view": "stable", "provenance": {"tracer": "overlay-fuse", "contract": 2}}, store / "proof.json"
            with patch.object(linux, "execute", side_effect=execute), patch.object(linux, "proof_at", side_effect=proof_at):
                result = {"observations": {}, "failures": []}
                linux.tool_boundary(base / "stoop", base / "good", result, env)
                self.assertEqual(result["failures"], [])
                self.assertTrue(result["observations"]["tool-boundary"][0]["view_unchanged"])
                self.assertEqual(seen[0][1], ["before\n", "before\n"])
                self.assertEqual(seen[1][1], ["after\n", "after\n"])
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

    def test_git_corpus_rejects_missing_tracked_input(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            proof = {"inputs": [{"path": "src/input.txt", "id": "f:one"}], "outputs": [], "priors": []}
            self.assertEqual(linux.git_case_problems("git-tracked", "overlay", proof, root), [])
            proof["inputs"] = []
            self.assertTrue(linux.git_case_problems("git-tracked", "overlay", proof, root))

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
                    linux.observed(root / "stoop", "overlay", ["true"], root, {}, store,
                                   root / "logs" / "run", "overlay")
                execute.assert_not_called()

    def test_recorded_proof_is_snapshotted_before_replay(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            store, log = root / "stores" / "run", root / "logs" / "run"
            proof = {"provenance": {"tracer": "overlay-fuse"}, "inputs": []}
            calls = 0
            def execute(*args, **kwargs):
                nonlocal calls
                calls += 1
                path = store / "proofs" / "matrix.json"
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text(json.dumps({"proofs": [proof] * calls}))
                return 0, "MATRIX_WORKLOAD_OK", 0.1
            with patch.object(linux, "execute", side_effect=execute):
                _, loaded, snapshot = linux.observed(root / "stoop", "overlay", ["true"],
                                                     root, {}, store, log, "overlay")
            self.assertEqual(proofs.read_proof(snapshot), loaded)
            with self.assertRaisesRegex(ValueError, "exactly one proof"):
                proofs.read_proof(store / "proofs" / "matrix.json")

    def test_observed_records_without_proof_reason_on_replay(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            store, log = root / "stores" / "run", root / "logs" / "run"
            calls = 0
            def execute(*args, **kwargs):
                nonlocal calls
                calls += 1
                if calls == 1:
                    path = store / "proofs" / "matrix.json"
                    path.parent.mkdir(parents=True)
                    path.write_text(json.dumps({"proofs": [{"provenance": {"tracer": "overlay-fuse"}, "inputs": []}]}))
                    return 0, "stoop: overlay frontend=fuse tier=fuse-sudo\nMATRIX_WORKLOAD_OK", 0.1
                return 0, "stoop: pass store unavailable; running without a proof\nMATRIX_WORKLOAD_OK", 0.1
            with patch.object(linux, "execute", side_effect=execute):
                run, _, _ = linux.observed(root / "stoop", "overlay", ["true"], root, {}, store, log, "overlay")
            self.assertEqual(run["reason"], [])
            self.assertEqual(run["replay_reason"], ["stoop: pass store unavailable; running without a proof"])


class AggregateTests(unittest.TestCase):
    def test_jobs_api_authenticates_and_surfaces_refusal(self):
        def service(request, timeout):
            if request.get_header("Authorization") != "Bearer valid":
                raise aggregate.HTTPError(request.full_url, 403, "rate limit exceeded", {}, None)
            return io.BytesIO(b'{"jobs":[{"name":"fixture","steps":[]}]}')
        with patch.object(aggregate, "urlopen", side_effect=service):
            with patch.dict(os.environ, {"GITHUB_TOKEN": "valid"}):
                self.assertEqual(aggregate.jobs_api("owner/repo", "123", "1")["fixture"]["steps"], [])
            with patch.dict(os.environ, {"GITHUB_TOKEN": "invalid"}):
                with self.assertRaisesRegex(aggregate.HTTPError, "403") as refusal:
                    aggregate.jobs_api("owner/repo", "123", "1")
                refusal.exception.close()
            with patch.dict(os.environ, {}, clear=True):
                with self.assertRaisesRegex(ValueError, "GITHUB_TOKEN"):
                    aggregate.jobs_api("owner/repo", "123", "1")

    def test_missing_platform_is_not_run_and_fails_the_gate(self):
        with tempfile.TemporaryDirectory() as temp:
            result = aggregate.combine(Path(temp), ["macos-latest"], {})[0]
            self.assertTrue(result["not_run"])
            self.assertIn("not run", report.render(result))
            self.assertTrue(gate.inspect(result)[1])

    def test_missing_macos_is_omitted_only_for_drafts(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            draft = selection.selection("pull_request", "1", "auto", "", "", True)
            ready = selection.selection("pull_request", "1", "auto", "", "", False)
            for runner in draft["expected"]:
                folder = root / f"matrix-{runner}"
                folder.mkdir()
                tier = "smb" if runner.startswith("windows-") else "fuse-userns"
                tracer = "overlay-smb" if tier == "smb" else "overlay-fuse"
                data = {"runner": runner, "measurements": {"make": {"auto": {
                            "requested_observer": "overlay", "requested_tier": "auto",
                            "records": [{"tier": tier, "tracer": tracer, "contract": 2}]}}},
                        "startup": {}, "observations": {}, "failures": [],
                        "checks": {key: [{"name": "control", "passed": True}] for key in gate.CHECKS}}
                (folder / "results.json").write_text(json.dumps(data))
                if runner in {"ubuntu-24.04", "ubuntu-24.04-arm"}:
                    (folder / "sandbox.json").write_text(json.dumps({"runner": runner, "phases": []}))
            for selected in (draft, ready):
                results = aggregate.combine(root, selected["expected"], {})
                paths = []
                for index, result in enumerate(results):
                    path = root / f"output-{index}.json"
                    path.write_text(json.dumps(result))
                    paths.append(str(path))
                output = io.StringIO()
                arguments = (["--draft-macos-skipped"] if selected["macos_draft_skipped"] else []) + paths
                with contextlib.redirect_stdout(output):
                    status = gate.main(arguments)
                if selected["macos_draft_skipped"]:
                    self.assertEqual(status, 0)
                    self.assertIn("macOS: not run because the pull request is a draft", output.getvalue())
                else:
                    self.assertEqual(status, 1)
                    self.assertIn("macos-latest: platform rows not run", output.getvalue())
                    self.assertIn("macos-15-intel: platform rows not run", output.getvalue())

    def test_split_slim_artifacts_retain_workloads_and_proof_origins(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            for workload in ("cargo", "make"):
                folder = root / ("matrix-slim-" + workload)
                folder.mkdir()
                data = {"runner": "ubuntu-slim", "measurements": {workload: {"auto": {"records": []}}},
                        "startup": {}, "observations": {}, "failures": [],
                        "checks": {"reuse": [{"name": workload, "passed": True}], "file_command": [], "teardown": []}}
                (folder / "results.json").write_text(json.dumps(data), encoding="utf-8")
            result = aggregate.combine(root, ["ubuntu-slim"], {})[0]
            self.assertEqual(set(result["measurements"]), {"cargo", "make"})
            self.assertEqual({item["proof_artifact"] for item in result["checks"]["reuse"]},
                             {"matrix-slim-cargo", "matrix-slim-make"})

    def test_nested_startup_proofs_are_not_startup_results(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            corpus = root / "matrix-linux-ubuntu"
            corpus.mkdir()
            (corpus / "results.json").write_text(json.dumps({
                "runner": "ubuntu", "measurements": {}, "startup": {}, "observations": {}, "failures": [],
                "checks": {"reuse": [], "file_command": [], "teardown": []}}))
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
