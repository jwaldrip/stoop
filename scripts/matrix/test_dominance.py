import copy
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

import dominance


CHECKOUT = "/work/project"


def entry(path, identity):
    return {"path": path, "id": identity, "oid": None}


def proof(tracer, inputs=(), priors=(), outputs=()):
    provenance = {"os": "linux", "arch": "x86_64", "tracer": tracer, "version": 2}
    if tracer.startswith("overlay-"):
        provenance["contract"] = 2
    return {"argv": ["cat", "input"], "cwd": "", "provenance": provenance,
            "inputs": list(inputs), "priors": list(priors), "outputs": list(outputs)}


def compare(trace, overlay, roots=(CHECKOUT,), checkout=CHECKOUT, trace_checkout=None):
    return dominance.compare(trace, overlay, roots, checkout, trace_checkout)


class DominanceTests(unittest.TestCase):
    def test_d1_same_or_stronger_class(self):
        trace = proof("ptrace-seccomp", [entry("file", "fk"), entry("dir", "d"),
                                         entry("contents", "f:one"), entry("absent", "a")])
        overlay = proof("overlay-nfs", [entry("file", "f:one"), entry("dir", "dl:listing"),
                                        entry("contents", "f:one"), entry("absent", "a"),
                                        entry("extra", "x:hash")])
        self.assertEqual(compare(trace, overlay), [])

    def test_same_class_changed_content_differs(self):
        trace = proof("ptrace-seccomp", [entry("file", "f:before")])
        overlay = proof("overlay-nfs", [entry("file", "f:after")])
        failures = compare(trace, overlay)
        self.assertEqual(len(failures), 1)
        self.assertEqual(failures[0]["kind"], "differs")
        self.assertEqual(failures[0]["path"], CHECKOUT + "/file")
        self.assertEqual(failures[0]["tracer_id"], "f:before")
        self.assertEqual(failures[0]["overlay_id"], "f:after")
        self.assertEqual(failures[0]["tried"], ["D1"])

    def test_same_class_changed_directory_listing_differs(self):
        trace = proof("ptrace-seccomp", [entry("dir", "dl:before")])
        overlay = proof("overlay-nfs", [entry("dir", "dl:after")])
        failures = compare(trace, overlay)
        self.assertEqual(len(failures), 1)
        self.assertEqual(failures[0]["kind"], "differs")
        self.assertEqual(failures[0]["tracer_id"], "dl:before")
        self.assertEqual(failures[0]["overlay_id"], "dl:after")

    def test_file_kind_requires_matching_execute_bit(self):
        trace = proof("ptrace-seccomp", [entry("file", "fk")])
        self.assertEqual(compare(trace, proof("overlay-nfs", [entry("file", "f:hash")])), [])
        failures = compare(trace, proof("overlay-nfs", [entry("file", "x:hash")]))
        self.assertEqual(len(failures), 1)
        self.assertEqual(failures[0]["kind"], "differs")
        self.assertEqual(failures[0]["path"], CHECKOUT + "/file")
        self.assertEqual(failures[0]["tracer_id"], "fk")
        self.assertEqual(failures[0]["overlay_id"], "x:hash")

    def test_absent_input_and_present_overlay_are_different_states(self):
        trace = proof("ptrace-seccomp", [entry("file", "a")])
        failures = compare(trace, proof("overlay-nfs", [entry("file", "f:hash")]))
        self.assertEqual(len(failures), 1)
        self.assertEqual(failures[0]["kind"], "differs")

    def test_d1_content_weakened_to_kind_is_a_violation(self):
        trace = proof("ptrace-seccomp", [entry("file", "f:one")])
        overlay = proof("overlay-nfs", [entry("file", "fk")])
        failures = compare(trace, overlay)
        self.assertEqual(len(failures), 1)
        self.assertEqual(failures[0]["path"], CHECKOUT + "/file")
        self.assertEqual(failures[0]["tracer_id"], "f:one")
        self.assertEqual(failures[0]["overlay"]["inputs"], ["fk"])
        self.assertEqual(failures[0]["tried"], ["D1", "D2", "D3"])

    def test_missing_overlay_unplannable_reason_is_expected_failure_not_allowance(self):
        trace = proof("ptrace-seccomp", [entry("file", "f:one")])
        overlay = proof("overlay-nfs", [entry("file", "f:one")])
        trace["unplannable"] = ["renamed a directory"]
        for case in ("dir-rename", "rmdir-nonempty"):
            with self.subTest(case=case):
                failures = dominance.compare(trace, overlay, [CHECKOUT], CHECKOUT, case=case)
                self.assertEqual(len(failures), 1)
                self.assertEqual(failures[0]["kind"], "unplannable-parity")
                self.assertEqual(failures[0]["tracer_unplannable"], ["renamed a directory"])
                self.assertEqual(failures[0]["overlay_unplannable"], [])
                self.assertEqual(failures[0]["expected_failure"]["fix_pr"],
                                 "https://github.com/jwaldrip/stoop/pull/309")
        overlay["unplannable"] = ["overlay also refuses planning"]
        self.assertEqual(dominance.compare(trace, overlay, [CHECKOUT], CHECKOUT, case="dir-rename"), [])

    def test_overlay_only_unplannable_reason_is_allowed(self):
        trace = proof("ptrace-seccomp", [entry("file", "f:one")])
        overlay = proof("overlay-nfs", [entry("file", "f:one")])
        overlay["unplannable"] = ["write through a symlink"]
        self.assertEqual(dominance.compare(trace, overlay, [CHECKOUT], CHECKOUT, case="symlink"), [])

    def test_unplannable_allowance_requires_exact_case_reason_and_explanation(self):
        trace = proof("ptrace-seccomp", [entry("file", "f:one")])
        trace["unplannable"] = ["known reason"]
        overlay = proof("overlay-nfs", [entry("file", "f:one")])
        with patch.object(dominance, "UNPLANNABLE_ALLOWLIST", (("case-a", "known reason", "proof preserves input"),)):
            self.assertEqual(dominance.compare(trace, overlay, [CHECKOUT], CHECKOUT, case="case-a"), [])
            self.assertEqual(len(dominance.compare(trace, overlay, [CHECKOUT], CHECKOUT, case="case-b")), 1)
        with patch.object(dominance, "UNPLANNABLE_ALLOWLIST", (("case-a", "known reason", ""),)):
            with self.assertRaisesRegex(ValueError, "explanation"):
                dominance.compare(trace, overlay, [CHECKOUT], CHECKOUT, case="case-a")

    def test_d2_absent_ancestor_covers_absent_descendant(self):
        trace = proof("ptrace-seccomp", [entry("missing/child/file", "a")])
        overlay = proof("overlay-nfs", [entry("missing", "a")])
        self.assertEqual(compare(trace, overlay), [])

    def test_d2_removing_ancestor_is_a_violation(self):
        trace = proof("ptrace-seccomp", [entry("missing/child/file", "a")])
        overlay = proof("overlay-nfs")
        failures = compare(trace, overlay)
        self.assertEqual(len(failures), 1)
        self.assertEqual(failures[0]["path"], CHECKOUT + "/missing/child/file")

    def test_d3_prior_and_unchanged_output_cover_read(self):
        trace = proof("ptrace-seccomp", [entry("file", "f:before")])
        overlay = proof("overlay-nfs", priors=[entry("file", "f:before")],
                        outputs=[entry("file", "f:before")])
        self.assertEqual(compare(trace, overlay), [])

    def test_d3_changed_output_without_input_is_a_violation(self):
        trace = proof("ptrace-seccomp", [entry("file", "f:before")])
        overlay = proof("overlay-nfs", priors=[entry("file", "f:before")],
                        outputs=[entry("file", "f:after")])
        failures = compare(trace, overlay)
        self.assertEqual(len(failures), 1)
        self.assertEqual(failures[0]["path"], CHECKOUT + "/file")
        self.assertEqual(failures[0]["overlay"]["priors"], ["f:before"])
        self.assertEqual(failures[0]["overlay"]["outputs"], ["f:after"])

    def test_listing_does_not_cover_file_kind(self):
        trace = proof("ptrace-seccomp", [entry("file", "fk")])
        overlay = proof("overlay-nfs", [entry("file", "dl:hash")])
        self.assertEqual(len(compare(trace, overlay)), 1)

    def test_ancestor_must_be_a_component_and_inside_root(self):
        trace = proof("ptrace-seccomp", [entry("missing/file", "a")])
        sibling = proof("overlay-nfs", [entry("miss", "a")])
        above = proof("overlay-nfs", [entry("/work", "a")])
        self.assertEqual(len(compare(trace, sibling)), 1)
        self.assertEqual(len(compare(trace, above)), 1)

    def test_scope_excludes_pseudofs_and_component_prefix_siblings(self):
        trace = proof("ptrace-seccomp", [entry("/proc/1/stat", "f:one"),
                                         entry("/sys/state", "f:one"),
                                         entry("/dev/null", "fk"),
                                         entry("/work/project-other/file", "f:one"),
                                         entry("src/file", "f:one")])
        overlay = proof("overlay-nfs")
        failures = compare(trace, overlay, roots=(CHECKOUT, "/proc", "/sys", "/dev"))
        self.assertEqual([f["path"] for f in failures], [CHECKOUT + "/src/file"])

    def test_separately_recorded_checkout_paths_are_translated(self):
        trace = proof("ptrace-seccomp", [entry("/old/project/src/file", "f:one")])
        overlay = proof("overlay-nfs", [entry("src/file", "f:one")])
        self.assertEqual(compare(trace, overlay, trace_checkout="/old/project"), [])

    def test_rejects_wrong_observers_or_different_commands(self):
        trace = proof("ptrace-seccomp", [entry("file", "f:one")])
        overlay = proof("overlay-nfs", [entry("file", "f:one")])
        wrong = copy.deepcopy(overlay)
        wrong["provenance"]["tracer"] = "ptrace-seccomp"
        with self.assertRaisesRegex(ValueError, "overlay proof"):
            compare(trace, wrong)
        wrong = copy.deepcopy(overlay)
        wrong["provenance"].pop("contract")
        with self.assertRaisesRegex(ValueError, "contract 2"):
            compare(trace, wrong)
        wrong = copy.deepcopy(overlay)
        wrong["argv"] = ["true"]
        with self.assertRaisesRegex(ValueError, "commands"):
            compare(trace, wrong)

    def test_reads_a_real_stoop_proof_collection(self):
        root = Path(__file__).resolve().parents[2]
        trace = dominance.read_proof(root / "tests/fixtures/recorder/symlink/proof.json")
        checkout = "/home/runner/work/stoop/stoop"
        overlay = copy.deepcopy(trace)
        overlay["provenance"] = {"tracer": "overlay-nfs", "contract": 2}
        self.assertEqual(compare(trace, overlay, roots=(checkout,), checkout=checkout), [])
        overlay["inputs"] = [item for item in overlay["inputs"] if item["path"] != "link"]
        failures = compare(trace, overlay, roots=(checkout,), checkout=checkout)
        self.assertEqual(len(failures), 1)
        self.assertEqual(failures[0]["path"], checkout + "/link")

    def test_cli_reads_stores_and_reports_the_missing_input(self):
        trace = proof("ptrace-seccomp", [entry("input", "f:original")])
        overlay = proof("overlay-nfs", [entry("input", "f:original")])
        with tempfile.TemporaryDirectory() as directory:
            trace_path = Path(directory) / "trace.json"
            overlay_path = Path(directory) / "overlay.json"
            trace_path.write_text(json.dumps({"v": 4, "key": "t", "proofs": [trace]}))
            overlay_path.write_text(json.dumps({"v": 4, "key": "t", "proofs": [overlay]}))
            command = [sys.executable, str(Path(dominance.__file__)), str(trace_path),
                       str(overlay_path), "--checkout", CHECKOUT, "--root", CHECKOUT]
            success = subprocess.run(command, capture_output=True, text=True, check=False)
            self.assertEqual(success.returncode, 0, success.stderr)
            overlay["inputs"] = []
            overlay_path.write_text(json.dumps({"v": 4, "key": "t", "proofs": [overlay]}))
            failure = subprocess.run(command, capture_output=True, text=True, check=False)
            self.assertEqual(failure.returncode, 1, failure.stderr)
            self.assertEqual(json.loads(failure.stdout)[0]["path"], CHECKOUT + "/input")

    def test_cli_refuses_a_collection_with_two_proofs(self):
        trace = proof("ptrace-seccomp", [entry("input", "f:original")])
        overlay = proof("overlay-nfs", [entry("input", "f:original")])
        with tempfile.TemporaryDirectory() as directory:
            trace_path = Path(directory) / "trace.json"
            overlay_path = Path(directory) / "overlay.json"
            trace_path.write_text(json.dumps({"v": 4, "key": "t", "proofs": [trace]}))
            overlay_path.write_text(json.dumps({"v": 4, "key": "t", "proofs": [overlay]}))
            command = [sys.executable, str(Path(dominance.__file__)), str(trace_path),
                       str(overlay_path), "--checkout", CHECKOUT, "--root", CHECKOUT]
            self.assertEqual(subprocess.run(command, capture_output=True).returncode, 0)
            overlay_path.write_text(json.dumps({"v": 4, "key": "t", "proofs": [overlay, overlay]}))
            failure = subprocess.run(command, capture_output=True, text=True, check=False)
            self.assertEqual(failure.returncode, 2)
            self.assertIn("expected exactly one proof", failure.stderr)


if __name__ == "__main__":
    unittest.main()
