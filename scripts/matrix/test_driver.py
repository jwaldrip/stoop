import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import aggregate
import dominance
import fixtures
import linux
import selection


class SelectionTests(unittest.TestCase):
    def test_pull_request_forces_one_repeat_and_fixed_slim_runner(self):
        data = selection.selection("pull_request", "19", "fuse-sudo", "private-a", "private-b")
        self.assertEqual(data["repeats"], [1])
        self.assertEqual(data["tiers"], "auto")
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


class FixtureTests(unittest.TestCase):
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
        self.assertEqual(linux.selected_tier("stoop: overlay frontend=fuse tier=fuse-host"), "fuse-host")
        self.assertEqual(linux.selected_tier("stoop: mounted NFS with mount(2)"), "nfs-sudo")
        self.assertIsNone(linux.selected_tier("stoop: recorded"))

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
