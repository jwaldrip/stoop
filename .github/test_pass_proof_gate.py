import copy
import importlib.util
import json
import os
from pathlib import Path
import re
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

path = Path(__file__).with_name("pass-proof-gate.py")
spec = importlib.util.spec_from_file_location("pass_proof_gate", path)
gate = importlib.util.module_from_spec(spec)
spec.loader.exec_module(gate)


class AdmissionTest(unittest.TestCase):
    def setUp(self):
        self.event = {"workflow_run": {
            "event": "push", "head_branch": "main", "head_repository": {"full_name": gate.REPOSITORY},
            "conclusion": "success", "id": 123, "run_attempt": 2, "head_sha": "a" * 40,
        }}
        self.identity = (gate.REPOSITORY, gate.REPOSITORY_ID, gate.OWNER_ID)
        self.version_commit = self.enterContext(patch.object(gate, "release_commit", side_effect=lambda sha: sha))
        self.jobs = [{"name": "release / deploy", "status": "completed", "conclusion": "success", "id": 5},
                     {"name": "release / proof", "status": "completed", "conclusion": "success", "id": 6}]
        self.on = b"2026-12-10T00:00:00Z Passes unauthenticated route: HTTP 401 (enabled=true)\n"

    def test_event_filters_and_malformed_identity(self):
        self.assertEqual(gate.candidate(self.event, *self.identity), ((123, 2, "a" * 40), None))
        for field, value in (("event", "pull_request"), ("head_branch", "branch"),
                             ("head_repository", {"full_name": "fork/stoop"}), ("conclusion", "failure")):
            event = copy.deepcopy(self.event)
            event["workflow_run"][field] = value
            self.assertIsNone(gate.candidate(event, *self.identity)[0], field)
        for field, value in (("id", "123"), ("run_attempt", 0), ("head_sha", "invalid")):
            event = copy.deepcopy(self.event)
            event["workflow_run"][field] = value
            with self.assertRaises(gate.EvidenceError):
                gate.candidate(event, *self.identity)
        self.assertIsNone(gate.candidate(self.event, "fork/stoop", *self.identity[1:])[0])
        self.assertIsNone(gate.candidate(self.event, self.identity[0], "0", self.identity[2])[0])
        self.assertIsNone(gate.candidate(self.event, *self.identity[:2], "0")[0])

    def test_requires_exact_successful_deploy_and_proof(self):
        self.assertEqual(gate.deployment(self.jobs), (5, None))
        for bad in (self.jobs[:1], [{**self.jobs[0], "conclusion": "skipped"}, self.jobs[1]],
                    [self.jobs[0], {**self.jobs[1], "conclusion": "failure"}]):
            self.assertIsNone(gate.deployment(bad)[0])
        with self.assertRaises(gate.EvidenceError):
            gate.deployment(self.jobs + [self.jobs[0]])

    def test_mode_and_raw_log_request(self):
        off = b"2026-12-10T00:00:00Z Passes unauthenticated route: HTTP 410 (enabled=false)\n"
        self.assertEqual(gate.mode_from_log(off), "off")
        self.assertEqual(gate.mode_from_log(b"\x1b[36m" + self.on), "on")
        for bad in (b"", off + self.on, off.replace(b"410", b"401")):
            with self.assertRaises(gate.EvidenceError):
                gate.mode_from_log(bad)
        with patch.object(gate.subprocess, "run", return_value=SimpleNamespace(stdout=self.on)) as run:
            self.assertEqual(gate.api("repos/x/jobs/1/logs", log=True), self.on)
        self.assertIn("--allow-escape-sequences", run.call_args.args[0])
        self.assertTrue(run.call_args.kwargs["capture_output"])

    def test_attempt_pages_are_complete(self):
        pages = [{"total_count": 101, "jobs": [{"id": n} for n in range(100)]},
                 {"total_count": 101, "jobs": [{"id": 100}]}]
        with patch.object(gate, "api", return_value=json.dumps(pages).encode()) as api:
            self.assertEqual(len(gate.jobs_for_attempt(123, 2)), 101)
        self.assertIn("/runs/123/attempts/2/jobs?per_page=100", api.call_args.args[0])
        self.assertTrue(api.call_args.kwargs["paginate"])
        with patch.object(gate, "api", return_value=json.dumps(pages[:1]).encode()):
            with self.assertRaises(gate.EvidenceError):
                gate.jobs_for_attempt(123, 2)
        duplicate = copy.deepcopy(pages)
        duplicate[1]["jobs"][0]["id"] = 99
        with patch.object(gate, "api", return_value=json.dumps(duplicate).encode()):
            with self.assertRaises(gate.EvidenceError):
                gate.jobs_for_attempt(123, 2)

    def run_gate(self, event=None, jobs=None, current=2, ancestor=True, log=None):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "event").write_text(json.dumps(self.event if event is None else event))
            env = {"GITHUB_EVENT_PATH": str(root / "event"), "GITHUB_OUTPUT": str(root / "output"),
                   "GITHUB_STEP_SUMMARY": str(root / "summary"), "GITHUB_REPOSITORY": gate.REPOSITORY,
                   "GITHUB_REPOSITORY_ID": gate.REPOSITORY_ID, "GITHUB_REPOSITORY_OWNER_ID": gate.OWNER_ID}
            with patch.dict(os.environ, env), patch.object(gate, "current_attempt", return_value=current), \
                 patch.object(gate, "jobs_for_attempt", side_effect=jobs if isinstance(jobs, Exception) else None,
                              return_value=self.jobs if jobs is None else jobs), \
                 patch.object(gate, "on_main", return_value=ancestor), \
                 patch.object(gate, "api", side_effect=lambda path, **kw: (self.on if log is None else log)
                              if path.endswith("/logs") else b'{"total_count":0,"workflow_runs":[]}'):
                status = gate.main()
            return status, (root / "summary").read_text(), (root / "output").read_text() if (root / "output").exists() else ""

    def test_waits_only_for_release_of_the_deployed_commit(self):
        sha = "a" * 40
        run = {"event": "push", "head_branch": "main", "id": 44, "head_sha": sha, "status": "in_progress"}

        def listing(**overrides):
            return json.dumps({"total_count": 1, "workflow_runs": [{**run, **overrides}]}).encode()

        absent = b'{"total_count":0,"workflow_runs":[]}'
        success = listing(status="completed", conclusion="success")
        with patch.object(gate, "api", side_effect=[listing(), success]) as fetch, \
             patch.object(gate.time, "sleep") as pause:
            gate.wait_for_release(sha)
        self.assertEqual(fetch.call_count, 2)
        self.version_commit.assert_not_called()
        self.assertIn("release.yml/runs?event=push&branch=main&head_sha=" + sha, fetch.call_args.args[0])
        pause.assert_called_once()
        with patch.object(gate, "api", return_value=absent), patch.object(gate.time, "sleep") as pause:
            gate.wait_for_release(sha)
            pause.assert_not_called()
        for responses in ([listing(), absent], [listing(), listing(id=45)], [listing(head_sha="b" * 40)],
                          [listing(status="completed", conclusion="failure")], [listing(status="unknown")],
                          [b'{"total_count":1,"workflow_runs":[]}']):
            with patch.object(gate, "api", side_effect=responses), patch.object(gate.time, "sleep"), \
                 self.assertRaises(gate.EvidenceError):
                gate.wait_for_release(sha)
        with patch.object(gate, "api", return_value=listing()), \
             patch.object(gate.time, "monotonic", side_effect=[0, gate.RELEASE_WAIT + 1]), \
             self.assertRaisesRegex(gate.EvidenceError, "still pending"):
            gate.wait_for_release(sha)

    def test_pages_waits_for_the_version_merge_across_a_later_push(self):
        push, version = "d" * 40, "a" * 40
        self.version_commit.side_effect = lambda sha: version
        release = {"draft": False, "prerelease": False, "tag_name": "v1.2.3"}
        old = json.dumps({**release, "tag_name": "v1.2.2"}).encode()
        absent = b'{"total_count":0,"workflow_runs":[]}'
        run = {"event": "push", "head_branch": "main", "id": 44, "head_sha": version, "status": "in_progress"}

        def listing(**overrides):
            return json.dumps({"total_count": 1, "workflow_runs": [{**run, **overrides}]}).encode()

        success = listing(status="completed", conclusion="success")
        with patch.object(gate, "api", side_effect=[old, absent, listing(), success, json.dumps(release).encode()]) as fetch, \
             patch.object(gate.time, "monotonic", side_effect=[0, 2237]), patch.object(gate.time, "sleep") as pause:
            gate.check_pages_release(push, "1.2.3")
        self.version_commit.assert_called_once_with(push)
        self.assertEqual([call.args[0].split("head_sha=")[1][:40] for call in fetch.call_args_list[1:4]],
                         [push, version, version])
        pause.assert_called_once()
        for replies in ([absent, old], [success, old], [listing(status="completed", conclusion="failure"), old],
                        [listing(), absent], [listing(), listing(id=45)], [listing(head_sha=push)]):
            with patch.object(gate, "api", side_effect=[old, absent, *replies]), patch.object(gate.time, "sleep"), \
                 self.assertRaises(gate.EvidenceError):
                gate.check_pages_release(push, "1.2.3")

    def test_pages_rechecks_publication_after_the_matching_release(self):
        sha = "d" * 40
        release = {"draft": False, "prerelease": False, "tag_name": "v1.2.3"}
        old = json.dumps({**release, "tag_name": "v1.2.2"}).encode()
        current = json.dumps(release).encode()
        with patch.object(gate, "api", return_value=current), patch.object(gate, "wait_for_release") as wait:
            gate.check_pages_release(sha, "1.2.3")
            wait.assert_not_called()
        with patch.object(gate, "api", side_effect=[old, current]), patch.object(gate, "wait_for_release") as wait:
            gate.check_pages_release(sha, "1.2.3")
            wait.assert_called_once_with(sha)
        for stale in [old, json.dumps({**release, "draft": True}).encode(), json.dumps({**release, "prerelease": True}).encode()]:
            with patch.object(gate, "api", return_value=stale), patch.object(gate, "wait_for_release"), self.assertRaises(gate.EvidenceError):
                gate.check_pages_release(sha, "1.2.3")

    def test_entrypoint_refusals_write_summary(self):
        event = copy.deepcopy(self.event)
        event["workflow_run"]["event"] = "pull_request"
        for args in ({"event": event}, {"jobs": self.jobs[:1]}, {"jobs": [self.jobs[0], {**self.jobs[1], "conclusion": "failure"}]},
                     {"ancestor": False}, {"current": 3}):
            status, summary, output = self.run_gate(**args)
            self.assertEqual(status, 0)
            self.assertIn("Not a deploy:", summary)
            self.assertIn("deploy=false", output)
        self.assertIn("superseded by attempt 3", self.run_gate(current=3)[1])

    def test_entrypoint_evidence_failures_are_red_with_summary(self):
        for args in ({"jobs": gate.EvidenceError("incomplete upstream jobs list")}, {"log": b""}):
            status, summary, output = self.run_gate(**args)
            self.assertEqual(status, 1)
            self.assertIn("Proof blocked:", summary)
            self.assertNotIn("deploy=true", output)
        status, summary, output = self.run_gate()
        self.assertEqual(status, 0)
        self.assertIn("Collector run 123, attempt 2, commit " + "a" * 40, summary)
        self.assertIn("deploy=true\nsha=" + "a" * 40 + "\nmode=on", output)

    def test_entrypoint_cut_jobs_page_is_red(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "event").write_text(json.dumps(self.event))
            env = {"GITHUB_EVENT_PATH": str(root / "event"), "GITHUB_OUTPUT": str(root / "output"),
                   "GITHUB_STEP_SUMMARY": str(root / "summary"), "GITHUB_REPOSITORY": gate.REPOSITORY,
                   "GITHUB_REPOSITORY_ID": gate.REPOSITORY_ID, "GITHUB_REPOSITORY_OWNER_ID": gate.OWNER_ID}
            cut = json.dumps([{"total_count": 2, "jobs": self.jobs[:1]}]).encode()
            with patch.dict(os.environ, env), patch.object(gate, "current_attempt", return_value=2), \
                 patch.object(gate, "api", return_value=cut), patch.object(gate.time, "sleep"):
                self.assertEqual(gate.main(), 1)
            self.assertIn("Proof blocked: incomplete upstream jobs list", (root / "summary").read_text())

    def test_malformed_event_is_red_with_summary(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "event").write_text("{")
            env = {"GITHUB_EVENT_PATH": str(root / "event"), "GITHUB_STEP_SUMMARY": str(root / "summary")}
            with patch.dict(os.environ, env):
                self.assertEqual(gate.main(), 1)
            self.assertIn("Proof blocked:", (root / "summary").read_text())

    def test_workflow_uses_published_client_only_for_admitted_enabled_service(self):
        text = Path(__file__).with_name("workflows").joinpath("pass-live-proof.yml").read_text()
        headers = list(re.finditer(r"(?m)^  (gate|route):\n", text))
        sections = {match.group(1): text[match.end():headers[index + 1].start() if index + 1 < len(headers) else len(text)]
                    for index, match in enumerate(headers)}
        self.assertIn("ref: ${{ github.sha }}", sections["gate"])
        route = sections["route"]
        self.assertIn("needs: gate", route)
        self.assertIn("needs.gate.outputs.deploy == 'true'", route)
        self.assertIn("ref: ${{ needs.gate.outputs.sha }}", route)
        self.assertIn("attestations: read", route)
        self.assertIn("id-token: write", route)
        self.assertIn("off:410)", route)
        self.assertIn("grep -qi '^cache-control: no-store'", route)
        self.assertIn("on:401)", route)
        disabled = route.split("      - name: Verify authenticated disabled admission\n", 1)[1].split(
            "      - name: Fetch and verify the published client\n", 1)[0]
        self.assertIn("needs.gate.outputs.mode == 'off'", disabled)
        self.assertIn("Authenticated lookup: HTTP 410", disabled)
        self.assertNotIn("STOOP_SECRET_KEY", disabled)
        fetch, client = route.split("      - name: Fetch and verify the published client\n", 1)[1].split(
            "      - name: Verify published managed relay read\n", 1)
        for part in (fetch, client):
            self.assertIn("needs.gate.outputs.mode == 'on'", part)
        self.assertIn("tomllib.load(source)['package']['version']", fetch)
        self.assertIn("gh release view", fetch)
        self.assertIn("gh release download", fetch)
        self.assertIn("SHA256SUMS", fetch)
        self.assertIn("gh attestation verify", fetch)
        self.assertIn("--signer-workflow", fetch)
        self.assertIn("hashlib.sha256", fetch)
        self.assertIn("'relay', 'start', '--managed'", client)
        self.assertIn("'op': 'candidates'", client)
        self.assertIn("secrets.token_bytes(32)", client)
        self.assertIn("'candidates': [], 'next_cursor': None", client)
        self.assertIn("'relay', 'stop'", client)
        self.assertNotIn("cargo build", text)
        self.assertNotIn("--url", text)
        self.assertNotIn("ref: main", text)
        self.assertNotIn('/healthz"', text)

    def test_release_embeds_origin_only_in_trusted_main_builds(self):
        text = Path(__file__).with_name("workflows").joinpath("release.yml").read_text()
        step = text.split("      - name: Configure managed passes origin for release\n", 1)[1].split(
            "      - name: Build release\n", 1)[0]
        self.assertIn("github.event_name == 'push'", step)
        self.assertIn("github.ref == 'refs/heads/main'", step)
        self.assertIn("github.repository == 'jwaldrip/stoop'", step)
        self.assertIn("${{ vars.METRICS_GCP_PROJECT_NUMBER }}", step)
        self.assertIn("^[1-9][0-9]*$", step)
        self.assertIn("STOOP_MANAGED_PASSES_ORIGIN=https://stoop-passes-", step)


if __name__ == "__main__":
    unittest.main()
