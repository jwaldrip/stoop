#!/usr/bin/env python3
"""Exercise the dormant collector deploy rail without cloud credentials."""

import json
import os
from pathlib import Path
import re
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parent.parent
WORKFLOW = ROOT / ".github/workflows/collector-deploy.yml"
TEXT = WORKFLOW.read_text()
OLD = "a" * 40
NEW = "b" * 40


def step_script(name):
    lines = TEXT.splitlines()
    first = lines.index(f"      - name: {name}")
    run = lines.index("        run: |", first)
    result = []
    for line in lines[run + 1 :]:
        if line and not line.startswith("          "):
            break
        result.append(line[10:] if line else "")
    return "\n".join(result) + "\n"


class WorkflowTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.directory = Path(self.tmp.name)
        self.output = self.directory / "output"
        self.env = os.environ.copy()
        self.env.update(
            PATH=f"{self.directory}{os.pathsep}{self.env['PATH']}",
            GITHUB_OUTPUT=str(self.output),
            GITHUB_REPOSITORY="jwaldrip/stoop",
            GITHUB_REPOSITORY_ID="1461965814",
            GITHUB_REPOSITORY_OWNER_ID="43164",
            GITHUB_EVENT_NAME="push",
            GITHUB_REF="refs/heads/main",
            GITHUB_WORKFLOW_REF="jwaldrip/stoop/.github/workflows/collector.yml@refs/heads/main",
            GITHUB_SHA=NEW,
            METRICS_GCP_PROJECT="stoop-example",
            METRICS_WIF_PROVIDER="projects/123456/locations/global/workloadIdentityPools/github/providers/stoop",
            METRICS_DEPLOYER="deployer@stoop-example.iam.gserviceaccount.com",
            METRICS_TF_STATE_BUCKET="stoop-state-example",
            MOCK_HEAD=NEW,
            MOCK_APIS="run.googleapis.com",
            MOCK_SERVICES="[]",
            MOCK_KNOWN="true",
            MOCK_LIVE=OLD,
            MOCK_RELATION="older",
            MOCK_SERVICE="{}",
            MOCK_REVISION="{}",
        )
        self._fake(
            "git",
            r'''#!/usr/bin/env bash
set -eu
case "$1" in
  rev-parse) printf '%s\n' "$MOCK_HEAD" ;;
  cat-file) [[ "$MOCK_KNOWN" == true ]] ;;
  merge-base)
    if [[ "$3" == "$4" ]]; then exit 0; fi
    if [[ "$MOCK_RELATION" == newer && "$3" == "$GITHUB_SHA" && "$4" == "$MOCK_LIVE" ]]; then exit 0; fi
    if [[ "$MOCK_RELATION" == older && "$3" == "$MOCK_LIVE" && "$4" == "$GITHUB_SHA" ]]; then exit 0; fi
    exit 1 ;;
  *) echo "unexpected git command" >&2; exit 90 ;;
esac
''',
        )
        self._fake(
            "gcloud",
            r'''#!/usr/bin/env bash
set -eu
if [[ "$1 $2" == "services list" ]]; then
  [[ "${MOCK_APIS_ERROR:-false}" != true ]] || exit 9
  printf '%s\n' "$MOCK_APIS"
elif [[ "$1 $2 $3" == "run services list" ]]; then
  [[ "${MOCK_LIST_ERROR:-false}" != true ]] || exit 9
  printf '%s\n' "$MOCK_SERVICES"
elif [[ "$1 $2 $3" == "run services describe" ]]; then
  printf '%s\n' "$MOCK_SERVICE"
elif [[ "$1 $2 $3" == "run revisions describe" ]]; then
  printf '%s\n' "$MOCK_REVISION"
elif [[ "$1 $2 $3 $4" == "firestore fields ttls list" ]]; then
  printf '%s\n' "$MOCK_TTLS"
else
  echo "unexpected gcloud command" >&2
  exit 90
fi
''',
        )

    def _fake(self, name, text):
        path = self.directory / name
        path.write_text(text)
        path.chmod(0o755)

    def run_step(self, name, **variables):
        env = self.env | variables
        return subprocess.run(
            ["bash", "-c", step_script(name)],
            cwd=ROOT,
            env=env,
            capture_output=True,
            text=True,
            timeout=5,
            check=False,
        )

    def output_text(self):
        return self.output.read_text() if self.output.exists() else ""

    @staticmethod
    def service_list(label):
        labels = {} if label is None else {"stoop-commit": label}
        return json.dumps([{"metadata": {"name": "stoop-metrics", "labels": labels}}])

    def test_dormant_and_guarded(self):
        self.assertRegex(TEXT, r"(?m)^on:\n  workflow_call:\n")
        for event in ("push", "pull_request", "workflow_dispatch", "schedule"):
            self.assertNotRegex(TEXT, rf"(?m)^  {event}:")
        for path in WORKFLOW.parent.glob("*.yml"):
            if path != WORKFLOW:
                self.assertNotIn("./.github/workflows/collector-deploy.yml", path.read_text())
        self.assertIn("permissions: {}", TEXT)
        self.assertIn("group: stoop-metrics-deploy", TEXT)
        self.assertIn("cancel-in-progress: false", TEXT)
        guards = re.findall(r"(?ms)^  (?:deploy|proof):\n.*?^    if: >-\n(.*?)(?=^    [a-z])", TEXT)
        self.assertEqual(len(guards), 2)
        for guard in guards:
            for expected in (
                "github.repository == 'jwaldrip/stoop'",
                "github.repository_id == '1461965814'",
                "github.repository_owner_id == '43164'",
                "github.event_name == 'push'",
                "github.ref == 'refs/heads/main'",
                "github.workflow_ref == 'jwaldrip/stoop/.github/workflows/collector.yml@refs/heads/main'",
            ):
                self.assertIn(expected, guard)

    def test_plan_and_proof_contract(self):
        self.assertEqual(
            set(re.findall(r"\bMETRICS_[A-Z_]+\b", TEXT)),
            {"METRICS_GCP_PROJECT", "METRICS_WIF_PROVIDER", "METRICS_DEPLOYER", "METRICS_TF_STATE_BUCKET"},
        )
        for action in re.findall(r"(?m)^      - uses: ([^\s#]+)", TEXT):
            self.assertRegex(action, r"^[^@]+@[0-9a-f]{40}$")
        for root in ("bootstrap", "runtime"):
            with self.subTest(root=root):
                script = step_script(f"Apply {root} plan")
                self.assertIn(f"root=collector/terraform/{root}", script)
                self.assertIn(f"-backend-config=prefix=collector/{root}", script)
                self.assertLess(script.index(" show -json "), script.index(f"check-plan.py {root} -"))
                self.assertLess(script.index(f"check-plan.py {root} -"), script.index(" apply "))
                self.assertGreater(script.index("-detailed-exitcode"), script.index(" apply "))
        runtime = step_script("Apply runtime plan")
        for argument in (
            '-var="project_id=$METRICS_GCP_PROJECT"',
            '-var="image=$IMAGE"',
            '-var="commit_sha=$GITHUB_SHA"',
        ):
            self.assertIn(argument, runtime)
        self.assertNotIn("reports_accepted", runtime)
        self.assertNotIn("developer_reports_accepted", runtime)
        proof = step_script("Exercise public endpoints")
        self.assertIn('collector/scripts/live-proof.sh -origin "$HOSTING_ORIGIN" -reports-accepted "$REPORTS_ACCEPTED"', proof)
        self.assertIn('collector/scripts/live-proof.sh -origin "$PUBLIC_ORIGIN" -reports-accepted "$REPORTS_ACCEPTED" -claim -claim-audience "$PUBLIC_ORIGIN"', proof)
        self.assertNotIn("/v1/totals", TEXT)

    def test_ttl_policy_check_requires_both_active(self):
        self._fake("sleep", "#!/bin/sh\nexit 0\n")
        fields = [
            {"name": f"projects/p/databases/(default)/collectionGroups/{group}/fields/expire_at", "ttlConfig": {"state": "ACTIVE"}}
            for group in ("jobs", "projects")
        ]
        name = "Verify Firestore TTL policies"
        result = self.run_step(name, MOCK_TTLS=json.dumps(fields))
        self.assertEqual(result.returncode, 0, result.stderr)
        fields[1]["ttlConfig"]["state"] = "NEEDS_REPAIR"
        self.assertNotEqual(self.run_step(name, MOCK_TTLS=json.dumps(fields)).returncode, 0)
        self.assertNotEqual(self.run_step(name, MOCK_TTLS="null").returncode, 0)

    def test_scripts_do_not_interpolate_expressions(self):
        names = re.findall(r"(?m)^      - name: (.+)$", TEXT)
        self.assertGreater(len(names), 5)
        for name in names:
            with self.subTest(step=name):
                self.assertNotIn("${{", step_script(name))

    def test_identity_validation_fails_closed(self):
        name = "Validate identity and configuration"
        self.assertEqual(self.run_step(name).returncode, 0)
        for variable, value in (
            ("GITHUB_REPOSITORY", "other/stoop"),
            ("GITHUB_REPOSITORY_ID", "123"),
            ("GITHUB_REPOSITORY_OWNER_ID", "123"),
            ("GITHUB_EVENT_NAME", "pull_request"),
            ("GITHUB_REF", "refs/heads/other"),
            ("GITHUB_WORKFLOW_REF", "other/stoop/.github/workflows/collector.yml@refs/heads/main"),
            ("MOCK_HEAD", OLD),
            ("METRICS_GCP_PROJECT", ""),
            ("METRICS_WIF_PROVIDER", "invalid"),
            ("METRICS_DEPLOYER", "person@example.com"),
            ("METRICS_TF_STATE_BUCKET", "../bad"),
        ):
            with self.subTest(variable=variable):
                self.assertNotEqual(self.run_step(name, **{variable: value}).returncode, 0)
        marker = self.directory / "injected"
        result = self.run_step(name, METRICS_GCP_PROJECT=f"$(touch {marker})")
        self.assertNotEqual(result.returncode, 0)
        self.assertFalse(marker.exists())

    def test_first_bootstrap_and_failures(self):
        name = "Check deployed revision age"
        result = self.run_step(name, MOCK_APIS="serviceusage.googleapis.com", MOCK_LIST_ERROR="true")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("deploy=true", self.output_text())
        self.output.unlink()
        result = self.run_step(name, MOCK_SERVICES="[]")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("deploy=true", self.output_text())
        for variables in (
            {"MOCK_APIS_ERROR": "true"},
            {"MOCK_LIST_ERROR": "true"},
            {"MOCK_SERVICES": "not json"},
            {"MOCK_SERVICES": self.service_list(None)},
            {"MOCK_SERVICES": self.service_list("not-a-commit")},
            {"MOCK_SERVICES": self.service_list(OLD), "MOCK_KNOWN": "false"},
            {"MOCK_SERVICES": self.service_list(OLD), "MOCK_RELATION": "diverged"},
            {"MOCK_SERVICES": json.dumps([{"metadata": {"name": "stoop-metrics"}}] * 2)},
        ):
            with self.subTest(variables=variables):
                self.assertNotEqual(self.run_step(name, **variables).returncode, 0)

    def test_stale_deploy_is_skipped(self):
        name = "Check deployed revision age"
        result = self.run_step(name, MOCK_SERVICES=self.service_list(OLD))
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("deploy=true", self.output_text())
        self.output.unlink()
        result = self.run_step(name, MOCK_SERVICES=self.service_list(OLD), MOCK_RELATION="newer")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("deploy=false", self.output_text())
        self.output.unlink()
        result = self.run_step(name, MOCK_SERVICES=self.service_list(NEW), MOCK_LIVE=NEW)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("deploy=true", self.output_text())

    def test_serving_revision_must_match_commit_digest_and_traffic(self):
        name = "Verify serving revision"
        revision = "stoop-metrics-00001-abc"
        digest = "sha256:" + "c" * 64
        image = f"us-central1-docker.pkg.dev/stoop-example/collector/stoop-metrics@{digest}"
        service = {
            "metadata": {"labels": {"stoop-commit": NEW}},
            "status": {
                "latestReadyRevisionName": revision,
                "latestCreatedRevisionName": revision,
                "conditions": [{"type": "Ready", "status": "True"}],
                "traffic": [{"revisionName": revision, "percent": 100}],
            },
        }
        described = {"metadata": {"name": revision}, "spec": {"containers": [{"image": image}]}}

        def run():
            return self.run_step(
                name,
                IMAGE_DIGEST=digest,
                MOCK_SERVICE=json.dumps(service),
                MOCK_REVISION=json.dumps(described),
            )

        result = run()
        self.assertEqual(result.returncode, 0, result.stderr)
        service["metadata"]["labels"]["stoop-commit"] = OLD
        self.assertNotEqual(run().returncode, 0)
        service["metadata"]["labels"]["stoop-commit"] = NEW
        service["status"]["latestCreatedRevisionName"] = "other"
        self.assertNotEqual(run().returncode, 0)
        service["status"]["latestCreatedRevisionName"] = revision
        service["status"]["traffic"][0]["revisionName"] = "other"
        self.assertNotEqual(run().returncode, 0)
        service["status"]["traffic"][0]["revisionName"] = revision
        described["spec"]["containers"][0]["image"] = image.replace("c" * 64, "d" * 64)
        self.assertNotEqual(run().returncode, 0)


if __name__ == "__main__":
    unittest.main()
