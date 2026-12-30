#!/usr/bin/env python3
"""Exercise the dormant collector deploy rail without cloud credentials."""

import importlib.util
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parent.parent
WORKFLOW = ROOT / ".github/workflows/collector-deploy.yml"
TEXT = WORKFLOW.read_text()
OLD = "a" * 40
NEW = "b" * 40
APPROVED_REPOSITORIES = """
1044537650 1059768518 1098704958 1100192477 1177403904 1184547912
1203344744 1205090572 1254061823 1255563392 1256629994 1264092232
1268478308 1272905058 1278135054 1301215327 1301215394 1302227774
1314515180 1316636189 1316834728 1322529003 1326204869 1330751402
1331735891 1336565393 1336596422 1347500111 1362169433 1374019569
1384376389 1385920304 1388127493 1408025489 1409674176 1420160816
1427644698 1446061616 1461001280 1461965814 1477116421 1477117594
1479398351 1479398443 1481549366 1483913266 1502220993 1503579584
1517696711 1517696797
gitlab:gitlab.com:90899395
gitlab:gitlab.com:90899400
circleci:55dd8c25-dc83-4de6-bb9a-2a2cf2f549c5:8fc14b7d-7e84-486c-942d-3dbc5859b79f:github.com~jwaldrip~stoop-proof
circleci:55dd8c25-dc83-4de6-bb9a-2a2cf2f549c5:9d1f5c97-984b-4209-ab43-a82ca530b621:github.com~jwaldrip~stoop-proof-private
buildkite:01a2c575-6743-465c-94bb-04d6b89a7a84:01a2c5b5-48f3-4969-929c-b6a0d7bbf984
buildkite:01a2c575-6743-465c-94bb-04d6b89a7a84:01a2c5b7-10db-4438-a2ed-a1e413a5cfab
""".split()


def step_script(name):
    lines = TEXT.splitlines()
    first = lines.index(f"      - name: {name}")
    for run in range(first + 1, len(lines)):
        line = lines[run]
        if line.startswith("      - "):
            break
        if line.startswith("        run: "):
            value = line[len("        run: ") :]
            if value != "|":
                return value + "\n"
            result = []
            for item in lines[run + 1 :]:
                if item and not item.startswith("          "):
                    break
                result.append(item[10:] if item else "")
            return "\n".join(result) + "\n"
    raise ValueError(f"step has no run command: {name}")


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
            METRICS_GCP_PROJECT_NUMBER="123456",
            METRICS_WIF_PROVIDER="projects/123456/locations/global/workloadIdentityPools/stoop-github/providers/stoop-main",
            METRICS_TF_STATE_BUCKET="stoop-state-example",
            STOOP_PASSES_PROVISIONED="false",
            STOOP_PASSES_ENABLED="false",
            TF_VAR_reports_provisioned="false",
            PREVIEW_REPORTS_ACTIVE="false",
            TF_VAR_reports_owners="",
            TF_VAR_reports_repositories="",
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
  diff) [[ "${MOCK_DIFF_ERROR:-false}" != true ]] || exit 2; [[ "${MOCK_BOOTSTRAP_CHANGED:-false}" != true ]] ;;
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
            timeout=20,
            check=False,
        )

    def output_text(self):
        return self.output.read_text() if self.output.exists() else ""

    @staticmethod
    def service_list(label):
        labels = {} if label is None else {"stoop-commit": label}
        return json.dumps([{"metadata": {"name": "stoop-metrics", "labels": labels}}])

    def test_active_and_guarded(self):
        self.assertRegex(TEXT, r"(?m)^on:\n  workflow_call:\n")
        for event in ("push", "pull_request", "workflow_dispatch", "schedule"):
            self.assertNotRegex(TEXT, rf"(?m)^  {event}:")
        caller = WORKFLOW.parent / "collector.yml"
        for path in WORKFLOW.parent.glob("*.yml"):
            if path != WORKFLOW and path != caller:
                self.assertNotIn("./.github/workflows/collector-deploy.yml", path.read_text())
        caller_text = caller.read_text()
        self.assertEqual(caller_text.count("./.github/workflows/collector-deploy.yml"), 1)
        self.assertNotIn("false && !cancelled()", caller_text)
        self.assertIn("!cancelled() && github.event_name == 'push'", caller_text)
        ci_text = (WORKFLOW.parent / "ci.yml").read_text()
        for workflow, job, steps in ((caller_text, "test", "collector_test_steps"), (ci_text, "lint", "lint_steps")):
            def variant(suffix):
                return re.search(rf"(?ms)^  {job}{suffix}:\n(.*?)(?=^  \w|\Z)", workflow).group(1)
            plain, reporting, main = variant(""), variant("_pr"), variant("_main")
            self.assertNotIn("id-token:", plain)
            self.assertIn('STOOP_REPORT: "off"', plain)
            self.assertIn(f"steps: &{steps}", plain)
            for key, value in (
                ("github.repository_id", "'1461965814'"),
                ("github.event.pull_request.head.repo.full_name", "github.repository"),
                ("github.actor", "'dependabot[bot]'"),
                ("github.event.pull_request.user.login", "'dependabot[bot]'"),
                ("vars.METRICS_CI_REPORT", "'off'"),
            ):
                positive = "==" if key.endswith(("repository_id", "full_name")) else "!="
                self.assertIn(f"{key} {positive} {value}", reporting)
                self.assertIn(f"{key} {'!=' if positive == '==' else '=='} {value}", plain)
            for pr_job in (plain, reporting):
                self.assertIn("github.event_name == 'pull_request' &&", pr_job)
            self.assertIn("if: github.event_name == 'push' && github.ref == 'refs/heads/main'", main)
            self.assertIn("vars.METRICS_CI_REPORT != 'off' && 'end' || 'off'", reporting)
            self.assertIn("env: *reporting", main)
            for enabled in (reporting, main):
                self.assertIn("permissions:\n      contents: read\n      id-token: write", enabled)
                self.assertIn(f"steps: *{steps}", enabled)
            self.assertIn("continue-on-error: true\n        timeout-minutes: 1\n        run: stoop report", plain)
        self.assertIn("needs.test_main.outputs.ran == 'true' && needs.terraform.outputs.ran == 'true'", caller_text)
        self.assertIn("STOOP_FULL: ${{ github.event_name == 'push' && '1' || '0' }}", caller_text)
        self.assertIn("cancel-in-progress: ${{ github.event_name == 'pull_request' }}", caller_text)
        self.assertIn("permissions: {}", TEXT)
        self.assertIn("group: stoop-metrics-release", TEXT)
        self.assertIn("cancel-in-progress: false", TEXT)
        self.assertIn("queue: max", TEXT)
        self.assertIn("environment: production-bootstrap", TEXT)
        self.assertIn("environment: production", TEXT)
        for identity in ("bootstrap-apply", "deploy-apply", "plan"):
            self.assertIn(f"service_account: stoop-metrics-{identity}@", TEXT)
        guards = re.findall(r"(?ms)^  (?:preflight|proof):\n.*?^    if: >-\n(.*?)(?=^    [a-z])", TEXT)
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

    def test_read_only_plans_gate_both_protected_applies(self):
        def job(name):
            match = re.search(rf"(?ms)^  {name}:\n(.*?)(?=^  [a-z_]+:\n|\Z)", TEXT)
            self.assertIsNotNone(match, name)
            return match.group(1)

        for root in ("bootstrap", "runtime"):
            with self.subTest(root=root):
                preview = job(f"plan_{root}")
                self.assertIn("service_account: stoop-metrics-plan@", preview)
                self.assertNotIn("environment: production", preview)
                self.assertIn(f"collector/scripts/plan-readonly.sh {root}", preview)
                apply = job("bootstrap" if root == "bootstrap" else "deploy")
                self.assertIn(f"needs.plan_{root}.result == 'success'", apply)
                identity = "bootstrap-apply" if root == "bootstrap" else "deploy-apply"
                other = "deploy-apply" if root == "bootstrap" else "bootstrap-apply"
                self.assertIn(f"service_account: stoop-metrics-{identity}@", apply)
                self.assertNotIn(f"service_account: stoop-metrics-{other}@", apply)
                self.assertIn("environment: production", apply)
                script = step_script(f"Apply {root} plan")
                self.assertIn('> "$runlog" 2>&1', script)
                self.assertIn('> "$planjson"', script)
                self.assertIn('tee -a "$GITHUB_STEP_SUMMARY"', script)

        plan_script = (ROOT / "collector/scripts/plan-readonly.sh").read_text()
        self.assertIn("backend \"local\" {}", plan_script)
        self.assertIn("default.tfstate?alt=media", plan_script)
        self.assertIn("-lock=false", plan_script)
        self.assertIn('for key in "${!TF_LOG@}"; do unset "$key"; done', plan_script)
        self.assertIn("404) rm -f \"$state\"", plan_script)
        self.assertIn("*) echo", plan_script)
        self.assertIn("sentinel image digest", plan_script)
        self.assertNotIn("upload-artifact", TEXT)

    def test_runtime_apply_refuses_changed_preview_actions(self):
        spec = importlib.util.spec_from_file_location(
            "plan_fixtures", ROOT / "collector/terraform/check_plan_test.py"
        )
        fixtures = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(fixtures)
        plan_file = self.directory / "fixture.json"
        plan_file.write_text(json.dumps(fixtures.plan("runtime")))
        marker = self.directory / "applied"
        summary = self.directory / "summary"
        self._fake(
            "terraform",
            r'''#!/usr/bin/env bash
set -eu
case "$2" in
  init|plan) exit 0 ;;
  show) cat "$MOCK_PLAN" ;;
  apply) touch "$MARKER" ;;
  *) exit 9 ;;
esac
''',
        )
        variables = {
            "MOCK_PLAN": str(plan_file), "MARKER": str(marker),
            "RUNNER_TEMP": str(self.directory), "GITHUB_STEP_SUMMARY": str(summary),
            "IMAGE": "ignored-by-fake-terraform",
        }
        changed = "actions: create=0, update=0, replace=0, delete=0, no-op=5"
        result = self.run_step("Apply runtime plan", **(variables | {"PREVIEW_ACTIONS": changed}))
        self.assertNotEqual(result.returncode, 0)
        self.assertFalse(marker.exists())
        self.assertIn("changed since approval", result.stderr)
        matching = "actions: create=5, update=0, replace=0, delete=0, no-op=0"
        for activation in ("true", "", "unknown"):
            result = self.run_step("Apply runtime plan", **variables, PREVIEW_ACTIONS=matching,
                                   PREVIEW_REPORTS_ACTIVE=activation)
            self.assertNotEqual(result.returncode, 0)
            self.assertFalse(marker.exists())
            self.assertIn("Reports activation differs", result.stderr)
        result = self.run_step("Apply runtime plan", **(variables | {"PREVIEW_ACTIONS": matching}))
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertTrue(marker.exists())

    def test_runtime_rechecks_reports_domain_before_active_apply(self):
        spec = importlib.util.spec_from_file_location("plan_fixtures", ROOT / "collector/terraform/check_plan_test.py")
        fixtures = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(fixtures)
        plan = fixtures.HostedReportsPlanGuardTest().candidate(publish=True, views=True, actions=["update"])
        plan_file = self.directory / "active-plan.json"
        plan_file.write_text(json.dumps(plan))
        applied = self.directory / "applied"
        self._fake("terraform", r'''#!/usr/bin/env bash
set -eu
case "$2" in
  init|plan) exit 0 ;;
  show) cat "$MOCK_PLAN" ;;
  apply) touch "$MARKER" ;;
  *) exit 9 ;;
esac
''')
        self._fake("gcloud", '#!/usr/bin/env bash\n[[ "$*" == "auth print-access-token" ]] && echo test\n')
        self._fake("curl", r'''#!/usr/bin/env bash
set -eu
[[ "$*" == *"/sites/stoop-example-reports/customDomains/reports.stoop.build" ]]
printf '%s\n' "$MOCK_DOMAIN"
''')
        for state in ("CERT_PROPAGATING", "CERT_ACTIVE"):
            with self.subTest(state=state):
                applied.unlink(missing_ok=True)
                result = self.run_step(
                    "Apply runtime plan", MOCK_PLAN=str(plan_file), MARKER=str(applied),
                    RUNNER_TEMP=str(self.directory), GITHUB_STEP_SUMMARY=str(self.directory / "summary"),
                    IMAGE="ignored", TF_VAR_reports_provisioned="true", TF_VAR_reports_owners="1,2",
                    PREVIEW_REPORTS_ACTIVE="true",
                    PREVIEW_ACTIONS="actions: create=2, update=1, replace=0, delete=0, no-op=5",
                    MOCK_DOMAIN=json.dumps(self.ready_domain(cert={"state": state})),
                )
                if state == "CERT_ACTIVE":
                    self.assertEqual(result.returncode, 0, result.stderr)
                    self.assertTrue(applied.exists())
                else:
                    self.assertNotEqual(result.returncode, 0)
                    self.assertIn("CERT_PROPAGATING", result.stderr)
                    self.assertFalse(applied.exists())

    def test_runtime_apply_reports_failures_and_post_apply_drift(self):
        spec = importlib.util.spec_from_file_location(
            "plan_fixtures", ROOT / "collector/terraform/check_plan_test.py"
        )
        fixtures = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(fixtures)
        plan = self.directory / "plan.json"
        plan.write_text(json.dumps(fixtures.plan("runtime")))
        drift = self.directory / "drift.json"
        drift.write_text(json.dumps({
            "resource_changes": [{
                "address": "google_artifact_registry_repository.collector",
                "change": {"actions": ["update"], "before": {"docker_config": [False]},
                           "after": {"docker_config": []}},
            }],
            "output_changes": {"required_dns_updates": {"actions": ["update"]}},
        }))
        self._fake("terraform", r'''#!/usr/bin/env bash
set -eu
case "$2" in
  init) exit 0 ;;
  plan)
    if [[ " $* " == *" -detailed-exitcode "* ]]; then
      if [[ "$POST_RC" == 1 ]]; then
        printf '%s\n' '{"diagnostic":{"severity":"error","summary":"Error creating resource stoop-example 123456","detail":"secret-detail"}}'
      fi
      exit "$POST_RC"
    fi
    exit 0 ;;
  show)
    if [[ "$*" == *post.tfplan* ]]; then phase=post; else phase=pre; fi
    if [[ "${SHOW_FAIL:-}" == "$phase" ]]; then
      echo 'Failed to load plugin schemas: stoop-example 123456 private-token' >&2
      exit 1
    fi
    if [[ "$phase" == post ]]; then cat "$DRIFT"; else cat "$MOCK_PLAN"; fi ;;
  apply) exit 0 ;;
  *) exit 9 ;;
esac
''')
        summary = self.directory / "step-summary"
        variables = {
            "MOCK_PLAN": str(plan), "DRIFT": str(drift),
            "RUNNER_TEMP": str(self.directory), "GITHUB_STEP_SUMMARY": str(summary),
            "IMAGE": "ignored", "PREVIEW_ACTIONS": "actions: create=5, update=0, replace=0, delete=0, no-op=0",
        }
        for code in (0, 1, 2):
            with self.subTest(code=code):
                summary.unlink(missing_ok=True)
                result = self.run_step("Apply runtime plan", **(variables | {"POST_RC": str(code)}))
                self.assertEqual(result.returncode == 0, code == 0, result.stderr)
                if code == 2:
                    expected = "change: google_artifact_registry_repository.collector update attributes=docker_config"
                    self.assertIn(expected, summary.read_text())
                    self.assertIn(expected, result.stderr)
                    self.assertIn("output: required_dns_updates update", result.stderr)
                if code == 1:
                    self.assertIn("<project>", result.stderr)
                    self.assertIn("<project-number>", result.stderr)
                    self.assertNotIn("stoop-example", result.stderr)
                    self.assertNotIn("123456", result.stderr)
                    self.assertNotIn("secret-detail", result.stderr)
        for phase in ("pre", "post"):
            with self.subTest(show_failure=phase):
                result = self.run_step("Apply runtime plan", **(variables | {"POST_RC": "2", "SHOW_FAIL": phase}))
                self.assertNotEqual(result.returncode, 0)
                self.assertIn("Terraform plan inspection failed (provider schema or dependency)", result.stderr)
                for value in ("stoop-example", "123456", "private-token"):
                    self.assertNotIn(value, result.stderr)


    def runtime_fixture(self):
        spec = importlib.util.spec_from_file_location("plan_fixtures", ROOT / "collector/terraform/check_plan_test.py")
        fixtures = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(fixtures)
        path = self.directory / "runtime-plan.json"
        path.write_text(json.dumps(fixtures.plan("runtime")))
        return path

    def record_terraform_plans(self):
        self._fake("terraform", r'''#!/usr/bin/env python3
import json, os, sys
from pathlib import Path
args = sys.argv[1:]
if args[1] == "plan":
    files = {arg.partition("=")[2]: Path(arg.partition("=")[2]).read_text() for arg in args if arg.startswith("-var-file=")}
    with open(os.environ["TF_CALLS"], "a") as calls:
        calls.write(json.dumps({"args": args, "files": files,
                                "reports_owners": os.environ.get("TF_VAR_reports_owners"),
                                "reports_repositories": os.environ.get("TF_VAR_reports_repositories")}) + "\n")
elif args[1] == "show":
    sys.stdout.write(Path(os.environ["MOCK_PLAN"]).read_text())
elif args[1] not in ("init", "apply"):
    sys.exit(9)
''')

    def assert_boolean_var_files(self, calls, value, count, *, reports=False, enabled=False):
        recorded = [json.loads(line) for line in calls.read_text().splitlines()]
        self.assertEqual(len(recorded), count)
        for call in recorded:
            self.assertFalse(any("_provisioned=" in arg for arg in call["args"]))
            self.assertEqual(len(call["files"]), 1, call["args"])
            [(path, text)] = call["files"].items()
            self.assertTrue(Path(path).is_absolute(), path)
            values = json.loads(text)
            if not reports:
                self.assertIs(values.pop("reports_publish_accepted"), False)
                self.assertIs(values.pop("reports_views_accepted"), False)
            self.assertEqual(set(values), {"passes_provisioned", "passes_enabled", "reports_provisioned"})
            self.assertIs(values["passes_enabled"], enabled)
            self.assertIs(values["passes_provisioned"], value == "true")
            self.assertIs(values["reports_provisioned"], reports)
            self.assertEqual(call["reports_owners"], "1,2" if reports else "")
            self.assertEqual(call["reports_repositories"], "43/9" if reports else "")
            self.assertNotIn("43/9", " ".join(call["args"]))

    def test_runtime_apply_plans_take_boolean_provisioning_var_file(self):
        calls = self.directory / "terraform-calls"
        self.record_terraform_plans()
        provisioning = self.directory / "stoop-runtime-provisioning.tfvars.json"
        variables = {"MOCK_PLAN": str(self.runtime_fixture()), "TF_CALLS": str(calls),
                     "RUNNER_TEMP": str(self.directory), "GITHUB_STEP_SUMMARY": str(self.directory / "step-summary"),
                     "IMAGE": "ignored", "PREVIEW_ACTIONS": "actions: create=5, update=0, replace=0, delete=0, no-op=0"}
        for value in ("true", "false"):
            with self.subTest(value=value):
                calls.unlink(missing_ok=True)
                result = self.run_step("Apply runtime plan", **(variables | {"STOOP_PASSES_PROVISIONED": value, "STOOP_PASSES_ENABLED": value}))
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assert_boolean_var_files(calls, value, count=2, enabled=value == "true")
                self.assertFalse(provisioning.exists())
        for value in ("True", "1", "yes", "", "true "):
            with self.subTest(value=value):
                calls.unlink(missing_ok=True)
                result = self.run_step("Apply runtime plan", **(variables | {"STOOP_PASSES_PROVISIONED": value}))
                self.assertNotEqual(result.returncode, 0)
                self.assertIn("Invalid passes provisioning switch.", result.stderr)
                self.assertFalse(calls.exists())
                self.assertFalse(provisioning.exists())

    def test_runtime_rejects_invalid_reports_provisioning(self):
        variables = {"RUNNER_TEMP": str(self.directory)}
        for provisioned, owners, message in (
            ("True", "", "Invalid reports provisioning switch."),
        ):
            with self.subTest(provisioned=provisioned):
                result = self.run_step("Apply runtime plan", **(variables | {
                    "TF_VAR_reports_provisioned": provisioned,
                    "TF_VAR_reports_owners": owners,
                }))
                self.assertNotEqual(result.returncode, 0)
                self.assertIn(message, result.stderr)
                self.assertNotIn("1,2", result.stderr)

    def test_reports_allowlist_is_masked_and_step_scoped(self):
        caller = (WORKFLOW.parent / "collector.yml").read_text()
        workflows = [path.read_text() for path in WORKFLOW.parent.iterdir() if path.suffix in (".yml", ".yaml")]
        for key in ("owners", "repositories"):
            secret = f"METRICS_REPORTS_{key.upper()}"
            value = "${{ secrets." + secret + " }}"
            self.assertIn(f"      {secret}:\n        required: false", TEXT)
            self.assertIn(f"      {secret}: {value}", caller)
            for name in ("Preview runtime plan", "Apply runtime plan"):
                step = re.search(rf"(?ms)^      - name: {name}\n(.*?)(?=^      - |\Z)", TEXT)
                self.assertIn(f"          TF_VAR_reports_{key}: {value}", step.group(1))
            self.assertEqual(sum(secret in line for workflow in workflows for line in workflow.splitlines()), 4)
            for workflow in workflows:
                self.assertNotIn(f"vars.STOOP_REPORTS_{key.upper()}", workflow)

    def test_staged_reports_secret_is_not_passed_when_unprovisioned(self):
        calls = self.directory / "terraform-calls"
        self.record_terraform_plans()
        variables = {"MOCK_PLAN": str(self.runtime_fixture()), "TF_CALLS": str(calls),
                     "RUNNER_TEMP": str(self.directory), "GITHUB_STEP_SUMMARY": str(self.directory / "step-summary"),
                     "IMAGE": "ignored", "PREVIEW_ACTIONS": "actions: create=5, update=0, replace=0, delete=0, no-op=0",
                     "TF_VAR_reports_provisioned": "false", "TF_VAR_reports_owners": "1,2",
                     "TF_VAR_reports_repositories": "43/9"}
        result = self.run_step("Apply runtime plan", **variables)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertNotIn("1,2", result.stdout + result.stderr)
        self.assertNotIn("43/9", result.stdout + result.stderr)
        self.assert_boolean_var_files(calls, "false", count=2)

    def test_provisioned_reports_secret_reaches_the_runtime_plans(self):
        calls = self.directory / "terraform-calls"
        self.record_terraform_plans()
        spec = importlib.util.spec_from_file_location("reports_fixtures", ROOT / "collector/terraform/check_plan_test.py")
        fixtures = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(fixtures)
        plan = self.directory / "reports-plan.json"
        plan.write_text(json.dumps(fixtures.HostedReportsPlanGuardTest().candidate(repositories="43/9")))
        variables = {"MOCK_PLAN": str(plan), "TF_CALLS": str(calls),
                     "RUNNER_TEMP": str(self.directory), "GITHUB_STEP_SUMMARY": str(self.directory / "step-summary"),
                     "IMAGE": "ignored", "PREVIEW_ACTIONS": "actions: create=3, update=0, replace=0, delete=0, no-op=5",
                     "TF_VAR_reports_provisioned": "true", "TF_VAR_reports_owners": "1,2",
                     "TF_VAR_reports_repositories": "43/9"}
        result = self.run_step("Apply runtime plan", **variables)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertNotIn("1,2", result.stdout + result.stderr)
        self.assertNotIn("43/9", result.stdout + result.stderr + Path(variables["GITHUB_STEP_SUMMARY"]).read_text())
        self.assert_boolean_var_files(calls, "false", count=2, reports=True)

    def test_readonly_runtime_preview_takes_boolean_provisioning_var_file(self):
        repo = self.directory / "repo"
        for name in ("collector/scripts/plan-readonly.sh", "collector/scripts/validate-ci-context.sh",
                     "collector/scripts/runtime-inputs.sh",
                     "collector/terraform/check-plan.py", "collector/terraform/plan-report.py",
                     "collector/internal/store/firestore/indexes.json"):
            (repo / name).parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(ROOT / name, repo / name)
        for name in ("bootstrap", "runtime", "contract", "passes", "reports"):
            shutil.copytree(ROOT / "collector/terraform" / name, repo / "collector/terraform" / name,
                            ignore=shutil.ignore_patterns(".terraform"))
        self._fake("gcloud", r'''#!/usr/bin/env bash
set -eu
case "$1 $2" in
  "storage buckets") printf '{}\n' ;;
  "auth print-access-token") printf 'token\n' ;;
  *) exit 90 ;;
esac
''')
        self._fake("curl", "#!/usr/bin/env bash\nprintf 404\n")
        calls = self.directory / "terraform-calls"
        self.record_terraform_plans()
        temp = self.directory / "runner-temp"
        temp.mkdir()
        env = self.env | {"MOCK_PLAN": str(self.runtime_fixture()), "TF_CALLS": str(calls),
                          "TF_VAR_reports_owners": "1,2", "TF_VAR_reports_repositories": "43/9",
                          "RUNNER_TEMP": str(temp), "GITHUB_STEP_SUMMARY": str(self.directory / "step-summary")}

        def preview(value, reports="false", root="runtime"):
            calls.unlink(missing_ok=True)
            self.output.unlink(missing_ok=True)
            return subprocess.run(["bash", "collector/scripts/plan-readonly.sh", root], cwd=repo,
                                  env=env | {"STOOP_PASSES_PROVISIONED": value, "STOOP_PASSES_ENABLED": value, "TF_VAR_reports_provisioned": reports},
                                  capture_output=True, text=True, timeout=20, check=False)

        for value in ("true", "false"):
            for reports in ("true", "false"):
                with self.subTest(value=value, reports=reports):
                    result = preview(value, reports)
                    self.assertEqual(result.returncode, 0, result.stderr)
                    self.assert_boolean_var_files(calls, value, count=1, reports=reports == "true", enabled=value == "true")
                    self.assertIn("reports_active=false\n", self.output_text())
                    self.assertNotIn("43/9", result.stdout + result.stderr + self.output_text()
                                     + Path(env["GITHUB_STEP_SUMMARY"]).read_text())
                    self.assertEqual(list(temp.iterdir()), [])
        invalid = preview("false", "False")
        self.assertNotEqual(invalid.returncode, 0)
        self.assertIn("Invalid reports provisioning switch.", invalid.stderr)
        self.assertFalse(calls.exists())
        for value in ("True", "1", "yes"):
            with self.subTest(value=value):
                result = preview(value)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn("Invalid passes provisioning switch.", result.stderr)
                self.assertFalse(calls.exists())
                self.assertEqual(list(temp.iterdir()), [])

        gate = repo / "collector/scripts/check-domain-ready.sh"
        gate.write_text('#!/bin/bash\nprintf "%s\\n" "$*" >> "$GATE_CALLS"\nexit "$GATE_RC"\n')
        gate.chmod(0o755)
        log = self.directory / "gate-calls"
        env.update(GATE_CALLS=str(log), GATE_RC="0")
        guard = repo / "collector/terraform/check-plan.py"
        def mock_summary(state):
            guard.write_text(f"print({state!r})\nprint('actions: create=0, update=0, replace=0, delete=0, no-op=0')\n")

        mock_summary("")
        result = preview("false", root="bootstrap")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertNotIn("reports_active", self.output_text())
        for state in ("", "reports_active=yes", "reports_active=false\nreports_active=false",
                      "reports_active=true\nreports_active=false", "reports_active=true "):
            with self.subTest(state=state):
                mock_summary(state)
                self.assertNotEqual(preview("false", "true").returncode, 0)
                self.assertFalse(self.output.exists())
        self.assertFalse(log.exists())
        mock_summary("reports_active=true")
        for rc in ("1", "0"):
            env["GATE_RC"] = rc
            result = preview("false", "true")
            self.assertEqual(result.returncode, int(rc), result.stderr)
            self.assertEqual(log.read_text(), "stoop-example reports\n")
            log.unlink()
            if rc == "0":
                self.assertIn("reports_active=true\n", self.output_text())
            else:
                self.assertFalse(self.output.exists())

    def test_plan_and_proof_contract(self):
        self.assertEqual(
            set(re.findall(r"\bMETRICS_[A-Z_0-9]+\b", TEXT)),
            {"METRICS_GCP_PROJECT", "METRICS_GCP_PROJECT_NUMBER", "METRICS_WIF_PROVIDER", "METRICS_TF_STATE_BUCKET",
             "METRICS_OWNER_PRINCIPAL_SHA256", "METRICS_REPORT_DENIED", "METRICS_REPORTS_OWNERS", "METRICS_REPORTS_REPOSITORIES"},
        )
        for action in re.findall(r"(?m)^      - uses: ([^\s#]+)", TEXT):
            self.assertRegex(action, r"^[^@]+@[0-9a-f]{40}$")
        for root in ("bootstrap", "runtime"):
            with self.subTest(root=root):
                script = step_script(f"Apply {root} plan")
                self.assertIn(f"root=collector/terraform/{root}", script)
                self.assertIn(f"-backend-config=prefix=collector/{root}", script)
                apply = script.index(' -chdir="$root" apply ')
                self.assertLess(script.index(" show -json "), script.index(f"check-plan.py {root} "))
                self.assertLess(script.index(f"check-plan.py {root} "), apply)
                self.assertGreater(script.index("-detailed-exitcode"), apply)
                if root == "bootstrap":
                    self.assertLess(script.index("check-secret-version.py"), apply)
                    self.assertIn('for key in "${!TF_LOG@}"; do unset "$key"; done', script)
        runtime = step_script("Apply runtime plan")
        for argument in (
            '-var="project_id=$METRICS_GCP_PROJECT"',
            '-var="image=$IMAGE"',
            '-var="commit_sha=$GITHUB_SHA"',
        ):
            self.assertIn(argument, runtime)
        self.assertNotIn("reports_accepted", runtime)
        self.assertNotIn("developer_reports_accepted", runtime)
        self.assertNotIn("auth_routes_accepted", runtime)
        reusable = TEXT.partition("\npermissions: {}")[0]
        self.assertIn(
            "      auth_routes_accepted:\n"
            "        description: Whether authenticated delete requests are accepted\n"
            "        value: ${{ jobs.deploy.outputs.auth_routes_accepted }}",
            reusable,
        )
        deploy = re.search(r"(?ms)^  deploy:\n(.*?)(?=^  proof:\n)", TEXT)
        self.assertIsNotNone(deploy)
        self.assertIn("      auth_routes_accepted: ${{ steps.publish.outputs.auth_routes_accepted }}", deploy.group(1))
        proof_section = TEXT.partition("      - name: Exercise public endpoints\n")[2].partition("      - name: ")[0]
        self.assertIn("          SERVICE_URI: ${{ needs.deploy.outputs.service_uri }}", proof_section)
        self.assertIn("          AUTH_ROUTES_ACCEPTED: ${{ needs.deploy.outputs.auth_routes_accepted }}", proof_section)
        self.assertIn("          CLAIM_ROUTE_ACCEPTED: ${{ needs.deploy.outputs.claim_route_accepted }}", proof_section)
        self.assertEqual(TEXT.count("TF_VAR_report_denied: ${{ secrets.METRICS_REPORT_DENIED }}"), 2)
        proof = step_script("Exercise public endpoints")
        commands = [line.strip() for line in proof.splitlines() if line.strip().startswith("collector/scripts/live-proof.sh ")]
        self.assertEqual(commands, [
            'collector/scripts/live-proof.sh -origin "$SERVICE_URI" -reports-accepted "$REPORTS_ACCEPTED" -reads-accepted "$READS_ACCEPTED" -badge-reads-accepted "$BADGE_READS_ACCEPTED" -auth-routes-accepted "$AUTH_ROUTES_ACCEPTED" -claim-route-accepted "$CLAIM_ROUTE_ACCEPTED"',
            'collector/scripts/live-proof.sh -origin "$HOSTING_ORIGIN" -reports-accepted "$REPORTS_ACCEPTED" -reads-accepted "$READS_ACCEPTED" -badge-reads-accepted "$BADGE_READS_ACCEPTED" -auth-routes-accepted "$AUTH_ROUTES_ACCEPTED" -claim-route-accepted "$CLAIM_ROUTE_ACCEPTED"',
            'collector/scripts/live-proof.sh -origin "$PUBLIC_ORIGIN" -reports-accepted "$REPORTS_ACCEPTED" -reads-accepted "$READS_ACCEPTED" -badge-reads-accepted "$BADGE_READS_ACCEPTED" -auth-routes-accepted "$AUTH_ROUTES_ACCEPTED" -claim-route-accepted "$CLAIM_ROUTE_ACCEPTED" -report-token -report-audience "$REPORT_AUDIENCE" -claim -claim-audience "$PUBLIC_ORIGIN"',
        ])
        self.assertNotIn("/v1/totals", TEXT)

    def test_publish_validates_and_exports_auth_route_output(self):
        self._fake(
            "terraform",
            r'''#!/usr/bin/env bash
set -eu
[[ "$2" == output && "$3" == -raw ]] || exit 90
case "$4" in
  hosting_origin) printf '%s' 'https://stoop-example-metrics.web.app' ;;
  public_origin) printf '%s' 'https://metrics.stoop.build' ;;
  service_uri) printf '%s' 'https://stoop-metrics-test.run.app' ;;
  reports_accepted|developer_reports_accepted|reads_accepted) printf '%s' 'false' ;;
  badge_reads_accepted) printf '%s' "${MOCK_BADGE_VALUE-false}" ;;
  report_audience) printf '%s' "${MOCK_REPORT_AUDIENCE-https://metrics.stoop.build/v1/reports}" ;;
  auth_routes_accepted)
    [[ "${MOCK_AUTH_MISSING:-false}" != true ]] || exit 91
    printf '%s' "${MOCK_AUTH_VALUE-false}" ;;
  claim_route_accepted) printf '%s' "${MOCK_CLAIM_VALUE-false}" ;;
  *) exit 92 ;;
esac
''',
        )
        common = {"SHOULD_DEPLOY": "true", "IMAGE_DIGEST": "sha256:" + "a" * 64}
        for value in ("false", "true"):
            with self.subTest(value=value):
                self.output.unlink(missing_ok=True)
                result = self.run_step("Publish deployment outputs", **(common | {"MOCK_AUTH_VALUE": value}))
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertIn("deployed=true\n", self.output_text())
                self.assertIn(f"auth_routes_accepted={value}\n", self.output_text())

        for value in ("", "FALSE", "1", "null", "false\ntrue"):
            with self.subTest(invalid=value):
                self.output.unlink(missing_ok=True)
                result = self.run_step("Publish deployment outputs", **(common | {"MOCK_AUTH_VALUE": value}))
                self.assertNotEqual(result.returncode, 0)
                self.assertEqual(self.output_text(), "")
                self.assertNotIn("deployed=true", result.stdout)

        self.output.unlink(missing_ok=True)
        result = self.run_step("Publish deployment outputs", **(common | {"MOCK_AUTH_MISSING": "true"}))
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(self.output_text(), "")
        self.assertNotIn("deployed=true", result.stdout)
        for env in ({"MOCK_BADGE_VALUE": "yes"}, {"MOCK_CLAIM_VALUE": "yes"}, {"MOCK_REPORT_AUDIENCE": "https://example.com/v1/reports"}):
            self.output.unlink(missing_ok=True)
            result = self.run_step("Publish deployment outputs", **(common | env))
            self.assertNotEqual(result.returncode, 0)
            self.assertEqual(self.output_text(), "")


    def test_all_proof_commands_receive_deployed_auth_switch(self):
        self._fake(
            "proof",
            r'''#!/usr/bin/env bash
set -eu
printf '%s\n' "$*" >> "$PROOF_CALLS"
''',
        )
        calls = self.directory / "proof-calls"
        script = step_script("Exercise public endpoints").replace("collector/scripts/live-proof.sh", '"$PROOF_STUB"')
        for value in ("false", "true"):
            with self.subTest(value=value):
                calls.unlink(missing_ok=True)
                env = self.env | {
                    "SERVICE_URI": "https://stoop-metrics-test.run.app",
                    "HOSTING_ORIGIN": "https://stoop-example-metrics.web.app",
                    "PUBLIC_ORIGIN": "https://metrics.stoop.build",
                    "REPORTS_ACCEPTED": "false",
                    "READS_ACCEPTED": "false",
                    "BADGE_READS_ACCEPTED": "false",
                    "REPORT_AUDIENCE": "https://metrics.stoop.build/v1/reports",
                    "AUTH_ROUTES_ACCEPTED": value,
                    "CLAIM_ROUTE_ACCEPTED": value,
                    "PROOF_STUB": str(self.directory / "proof"),
                    "PROOF_CALLS": str(calls),
                }
                result = subprocess.run(["bash", "-c", script], cwd=ROOT, env=env, capture_output=True,
                                        text=True, timeout=20, check=False)
                self.assertEqual(result.returncode, 0, result.stderr)
                common = f"-reports-accepted false -reads-accepted false -badge-reads-accepted false -auth-routes-accepted {value} -claim-route-accepted {value}"
                self.assertEqual(calls.read_text().splitlines(), [
                    f"-origin https://stoop-metrics-test.run.app {common}",
                    f"-origin https://stoop-example-metrics.web.app {common}",
                    f"-origin https://metrics.stoop.build {common} -report-token -report-audience https://metrics.stoop.build/v1/reports -claim -claim-audience https://metrics.stoop.build",
                ])

    def test_environment_identity_pairing(self):
        for job, account, environment in (
            ("preflight", "plan", None),
            ("plan_bootstrap", "plan", None),
            ("bootstrap", "bootstrap-apply", "production-bootstrap"),
            ("plan_runtime", "plan", None),
            ("deploy", "deploy-apply", "production"),
            ("proof", "plan", None),
        ):
            with self.subTest(job=job):
                match = re.search(rf"(?ms)^  {job}:\n(.*?)(?=^  [a-z_]+:|\Z)", TEXT)
                self.assertIsNotNone(match)
                block = match.group(1)
                accounts = re.findall(r"service_account: stoop-metrics-([^@]+)@", block)
                self.assertEqual(accounts, [account])
                self.assertLess(block.index("Mask collector principals"), block.index("google-github-actions/auth@"))
                self.assertIn("::add-mask::stoop-metrics-%s@%s.iam.gserviceaccount.com", block)
                if environment:
                    self.assertRegex(block, rf"(?m)^    environment: {environment}$")
                else:
                    self.assertNotRegex(block, r"(?m)^    environment:")

    def test_ttl_policy_check_requires_both_active(self):
        self._fake("sleep", "#!/bin/sh\nexit 0\n")
        fields = [
            {"name": f"projects/p/databases/(default)/collectionGroups/{group}/fields/expire_at", "ttlConfig": {"state": "ACTIVE"}}
            for group in ("jobs", "projects", "passes", "pathsets", "reservations")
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
            ("METRICS_GCP_PROJECT_NUMBER", "not-a-number"),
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
        result = self.run_step(name, MOCK_SERVICES="[]")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("deploy=true", self.output_text())
        for variables in (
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

    def test_preflight_selects_bootstrap_and_rejects_uncertainty(self):
        name = "Compare serving revision with requested revision"
        cases = (
            ({"MOCK_SERVICES": "[]"}, "deploy=true\nbootstrap=true\n"),
            ({"MOCK_SERVICES": self.service_list(OLD)}, "deploy=true\nbootstrap=false\n"),
            ({"MOCK_SERVICES": self.service_list(OLD), "MOCK_BOOTSTRAP_CHANGED": "true"}, "deploy=true\nbootstrap=true\n"),
            ({"MOCK_SERVICES": self.service_list(OLD), "MOCK_RELATION": "newer"}, "deploy=false\nbootstrap=false\n"),
        )
        for variables, expected in cases:
            with self.subTest(variables=variables):
                self.output.unlink(missing_ok=True)
                result = self.run_step(name, **variables)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(self.output_text(), expected)
        for variables in (
            {"MOCK_LIST_ERROR": "true"},
            {"MOCK_SERVICES": "not json"},
            {"MOCK_SERVICES": self.service_list(None)},
            {"MOCK_SERVICES": self.service_list(OLD), "MOCK_KNOWN": "false"},
            {"MOCK_SERVICES": self.service_list(OLD), "MOCK_RELATION": "diverged"},
            {"MOCK_SERVICES": self.service_list(OLD), "MOCK_DIFF_ERROR": "true"},
        ):
            with self.subTest(variables=variables):
                self.assertNotEqual(self.run_step(name, **variables).returncode, 0)

    def test_owner_secret_is_explicitly_wired(self):
        declaration = re.search(r"(?ms)^  workflow_call:\n(.*?)(?=^[^ ]|\Z)", TEXT)
        self.assertIsNotNone(declaration)
        self.assertRegex(
            declaration.group(1),
            r"(?m)^    secrets:\n      METRICS_OWNER_PRINCIPAL_SHA256:\n        required: true$",
        )
        caller = (WORKFLOW.parent / "collector.yml").read_text()
        release = re.search(r"(?ms)^  release:\n(.*?)(?=^  [a-z_]+:\n|\Z)", caller)
        self.assertIsNotNone(release)
        self.assertIn("uses: ./.github/workflows/collector-deploy.yml", release.group(1))
        self.assertIn(
            "    secrets:\n      METRICS_OWNER_PRINCIPAL_SHA256: ${{ secrets.METRICS_OWNER_PRINCIPAL_SHA256 }}",
            release.group(1),
        )
        self.assertNotIn("secrets: inherit", release.group(1))
        self.assertNotIn("vars.METRICS_OWNER_PRINCIPAL_SHA256", TEXT + caller)
        self.assertNotRegex(
            TEXT + caller,
            r"(?m)^\s*METRICS_OWNER_PRINCIPAL_SHA256:\s*['\"]?[0-9a-f]{64}['\"]?\s*$",
        )
        step = re.search(
            r"(?ms)^      - name: Verify cloud identity boundaries\n(.*?)(?=^      - |\Z)",
            TEXT,
        )
        self.assertIsNotNone(step)
        self.assertIn(
            "METRICS_OWNER_PRINCIPAL_SHA256: ${{ secrets.METRICS_OWNER_PRINCIPAL_SHA256 }}",
            step.group(1),
        )
        self.assertNotIn("gh api", step_script("Verify cloud identity boundaries"))
        self.assertNotIn("actions/variables", step.group(1))
        script = step_script("Verify cloud identity boundaries")
        self.assertIn('"${METRICS_OWNER_PRINCIPAL_SHA256:-}"', script)
        self.assertIn('"$METRICS_OWNER_PRINCIPAL_SHA256"', script)
        self.assertNotRegex(script, r"(?<![a-z0-9])[0-9a-f]{64}(?![a-z0-9])")

    def test_owner_secret_validation_refuses_missing_and_malformed(self):
        spec = importlib.util.spec_from_file_location(
            "owner_setup_fixtures", ROOT / "collector/terraform/owner_setup_test.py"
        )
        helpers = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(helpers)
        rail = helpers.FakeRail(self.directory)
        self.env.pop("METRICS_OWNER_PRINCIPAL_SHA256", None)
        variables = dict(rail.env)
        variables.pop("METRICS_OWNER_PRINCIPAL_SHA256", None)
        variables.update(METRICS_GCP_PROJECT=rail.data["project"],
                         METRICS_GCP_PROJECT_NUMBER=rail.data["number"],
                         METRICS_TF_STATE_BUCKET=rail.data["bucket"])
        marker = self.directory / "injected"
        invalid = (None, "", "a" * 63, "a" * 65, "A" * 64, "g" * 64,
                   "a" * 63 + "é", "١" * 64, "a" * 64 + "\n", f"$(touch {marker})")
        for value in invalid:
            with self.subTest(value=value):
                supplied = variables.copy()
                if value is not None:
                    supplied["METRICS_OWNER_PRINCIPAL_SHA256"] = value
                result = self.run_step("Verify cloud identity boundaries", **supplied)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn("Invalid pinned owner token.", result.stderr)
                if value:
                    self.assertNotIn(value, result.stdout + result.stderr)
                self.assertFalse(rail.calls(), "invalid input must fail before any cloud or GitHub lookup")
        self.assertFalse(marker.exists())

    def test_cloud_trust_preflight_checks_every_account(self):
        spec = importlib.util.spec_from_file_location(
            "owner_setup_fixtures", ROOT / "collector/terraform/owner_setup_test.py"
        )
        helpers = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(helpers)
        rail = helpers.FakeRail(self.directory)
        data = rail.data
        variables = dict(rail.env)
        variables.update(METRICS_GCP_PROJECT=data["project"],
                         METRICS_GCP_PROJECT_NUMBER=data["number"],
                         METRICS_TF_STATE_BUCKET=data["bucket"],
                         METRICS_OWNER_PRINCIPAL_SHA256=data["owner_sha256"])
        name = "Verify cloud identity boundaries"
        result = self.run_step(name, **variables)
        self.assertEqual(result.returncode, 0, result.stderr)
        calls = rail.calls()
        self.assertTrue(any(c[:3] == ["gcloud", "projects", "get-ancestors-iam-policy"] for c in calls))
        self.assertEqual(len([c for c in calls if c[:4] == ["gcloud", "iam", "service-accounts", "get-iam-policy"]]), len(data["accounts"]))
        self.assertTrue(any(c[:3] == ["gcloud", "org-policies", "describe"] and c[3].endswith("KeyCreation") for c in calls))
        self.assertTrue(any(c[:3] == ["gcloud", "org-policies", "describe"] and c[3].endswith("KeyUpload") for c in calls))
        self.assertFalse(any(c[0] == "gh" for c in calls))
        self.assertFalse(any("actions/variables" in arg for call in calls for arg in call))
        self.assertNotIn(helpers.fixtures.OWNER.casefold(), (result.stdout + result.stderr).casefold())
        self.assertNotIn(data["owner_sha256"], result.stdout + result.stderr + json.dumps(calls))
        variables["METRICS_OWNER_PRINCIPAL_SHA256"] = "0" * 64
        result = self.run_step(name, **variables)
        self.assertNotEqual(result.returncode, 0)
        self.assertNotIn("0" * 64, result.stdout + result.stderr + json.dumps(rail.calls()))
        variables["METRICS_OWNER_PRINCIPAL_SHA256"] = data["owner_sha256"]
        data["keys"][data["accounts"][0]["email"]] = [{"name": "key"}]
        rail.save()
        self.assertNotEqual(self.run_step(name, **variables).returncode, 0)
        data["keys"][data["accounts"][0]["email"]] = []
        data["proof_role"]["includedPermissions"].append("datastore.entities.delete")
        rail.save()
        self.assertNotEqual(self.run_step(name, **variables).returncode, 0)

    def test_log_inventory_precedes_first_deploy_with_negative_controls(self):
        document = (ROOT / "collector/OPERATIONS.md").read_text()
        heading = "#### STOOP-LOGS-01: prerequisite before first deploy"
        activation = "### 7. Activate, verify deployment and read back DNS"
        required = (
            "Before the main push that starts the first deploy, inventory and read back",
            "The direct Cloud Run and Firebase Hosting routes are public on first deploy.",
            "After bootstrap creates the site, verify Firebase Hosting `webrequests` logging before re-running the runtime jobs that the readiness gate stopped.",
            'gcloud logging sinks list --project="$project"',
            'gcloud logging sinks list --folder="$folder"',
            'gcloud logging sinks list --organization="$org"',
            'gcloud logging buckets list --project="$project"',
            "`_Default` bucket retention",
            'logName:"firebasehosting.googleapis.com%2Fwebrequests"',
            "Cloud Logging integration",
            "An empty request-log sample does not prove requests are unlogged.",
            "If any scope, inventory, destination or retention cannot be verified, do not start the runtime deploy.",
        )

        def require_gate(text):
            start = text.find(heading)
            end = text.find(activation)
            self.assertGreaterEqual(start, 0)
            self.assertGreater(end, start)
            section = text[start:end]
            for marker in required:
                self.assertIn(marker, section)
            self.assertIn(
                "Before the main push that starts the first deploy, complete the budget, available log inventory, trust and independent review gates.",
                text[end:],
            )
            return start, end, section

        start, end, section = require_gate(document)
        with self.assertRaises(AssertionError):
            require_gate(document[:start] + document[end:] + section)
        for marker in required:
            with self.subTest(missing=marker), self.assertRaises(AssertionError):
                require_gate(document[:start] + section.replace(marker, "", 1) + document[end:])

    def test_runbook_binds_approval_to_reviewed_merge_and_proof(self):
        document = (ROOT / "collector/OPERATIONS.md").read_text()
        self.assertIn('gh pr view "$rollout_pr" --repo "$repo" --json state,mergeCommit', document)
        self.assertIn("main_sha=$(jq -r '.mergeCommit.oid'", document)
        self.assertNotIn('main_sha=$(gh api "$api/commits/main"', document)
        for job in ("release / deploy", "release / proof"):
            self.assertIn(f'.name == "{job}" and .conclusion == "success"', document)
        self.assertIn("100% of traffic serves the revision", document)
        self.assertIn("Track that expiry separately", document)

    def test_build_image_uses_pinned_mirror_and_fails_closed(self):
        calls = self.directory / "docker-calls"
        config = self.directory / "buildkit-config"
        digest = "sha256:" + "c" * 64
        pinned = "sha256:b2498ea62630c147e98f96145c2988a74720700b250e4cf7a4328e14f5b99fc3"
        image = "us-central1-docker.pkg.dev/stoop-example/collector/stoop-metrics"
        self._fake(
            "docker",
            r'''#!/usr/bin/env python3
import json, os, pathlib, sys
args = sys.argv[1:]
with open(os.environ["DOCKER_CALLS"], "a") as log:
    log.write(json.dumps(args) + "\n")
if args[0] == "pull":
    if os.environ.get("FAIL_MIRROR") and args[1].startswith("mirror.gcr.io/"):
        sys.exit(1)
    if os.environ.get("FAIL_HUB") and not args[1].startswith("mirror.gcr.io/"):
        sys.exit(1)
elif args[:2] == ["buildx", "create"]:
    pathlib.Path(os.environ["CONFIG_CAPTURE"]).write_text(
        pathlib.Path(args[args.index("--buildkitd-config") + 1]).read_text())
    if os.environ.get("FAIL_CREATE"):
        sys.exit(1)
elif args[:2] == ["buildx", "build"]:
    if os.environ.get("FAIL_BUILD"):
        sys.exit(1)
    metadata = pathlib.Path(args[args.index("--metadata-file") + 1])
    metadata.write_text(json.dumps({"containerimage.digest": os.environ.get("BUILD_DIGEST", os.environ["DIGEST"])}))
elif args[:2] != ["buildx", "rm"]:
    sys.exit(90)
''',
        )
        self._fake(
            "gcloud",
            r'''#!/usr/bin/env python3
import json, os, sys
args = sys.argv[1:]
if args[:2] == ["auth", "configure-docker"]:
    pass
elif args[:4] == ["artifacts", "docker", "images", "describe"]:
    print(os.environ.get("REMOTE_DIGEST", os.environ["DIGEST"]))
elif args[:4] == ["artifacts", "docker", "tags", "list"]:
    if os.environ.get("FAIL_TAG_LIST"):
        sys.exit(1)
    digest = os.environ["DIGEST"]
    print(json.dumps([{"tag": "packages/p/tags/candidate-" + digest[7:],
                       "version": "packages/p/versions/" + digest}]))
else:
    sys.exit(90)
''',
        )
        variables = dict(
            DOCKER_CALLS=str(calls), CONFIG_CAPTURE=str(config), DIGEST=digest,
            RUNNER_TEMP=str(self.directory), GITHUB_RUN_ID="123", GITHUB_RUN_ATTEMPT="1",
        )

        def run(**extra):
            calls.unlink(missing_ok=True)
            config.unlink(missing_ok=True)
            self.output.unlink(missing_ok=True)
            result = self.run_step("Build and push image", **(variables | extra))
            entries = [json.loads(line) for line in calls.read_text().splitlines()] if calls.exists() else []
            return result, entries

        for fallback in (False, True):
            with self.subTest(fallback=fallback):
                result, entries = run(**({"FAIL_MIRROR": "1"} if fallback else {}))
                self.assertEqual(result.returncode, 0, result.stderr)
                pulls = [entry[1] for entry in entries if entry[0] == "pull"]
                mirror = f"mirror.gcr.io/moby/buildkit:v0.17.3@{pinned}"
                hub = f"moby/buildkit:v0.17.3@{pinned}"
                self.assertEqual(pulls, [mirror, hub] if fallback else [mirror])
                create = next(entry for entry in entries if entry[:2] == ["buildx", "create"])
                self.assertIn(f"image={hub if fallback else mirror}", create)
                self.assertEqual(config.read_text(), '[registry."docker.io"]\n  mirrors = ["mirror.gcr.io"]\n')
                build = next(entry for entry in entries if entry[:2] == ["buildx", "build"])
                self.assertIn(f"type=image,name={image},push-by-digest=true,name-canonical=true,push=true", build)
                self.assertIn(f"image={image}@{digest}\n", self.output_text())

        for failure in (
            {"FAIL_MIRROR": "1", "FAIL_HUB": "1"},
            {"FAIL_CREATE": "1"},
            {"FAIL_BUILD": "1"},
            {"BUILD_DIGEST": "sha256:short"},
            {"REMOTE_DIGEST": "sha256:" + "d" * 64},
            {"FAIL_TAG_LIST": "1"},
        ):
            with self.subTest(failure=failure):
                result, entries = run(**failure)
                self.assertNotEqual(result.returncode, 0)
                self.assertEqual(self.output_text(), "")
                if "FAIL_HUB" in failure:
                    self.assertFalse(any(entry[:2] == ["buildx", "create"] for entry in entries))

    def test_registry_protection_tag_is_created_once_and_never_moved(self):
        package = "projects/stoop-example/locations/us-central1/repositories/collector/packages/stoop-metrics"
        state = self.directory / "tags.json"
        calls = self.directory / "gcloud-calls"
        # Models the registry for the deploy identity (roles/artifactregistry.writer): a tag can be created,
        # but `docker tags add` on an existing tag deletes it first, which needs tags.delete and is denied.
        self._fake(
            "gcloud",
            r'''#!/usr/bin/env python3
import json, os, sys
args = sys.argv[1:]
with open(os.environ["CALLS"], "a") as log:
    log.write(json.dumps(args) + "\n")
tags = json.load(open(os.environ["STATE"]))
package = os.environ["PACKAGE"]
if args[:4] == ["artifacts", "docker", "tags", "list"]:
    if os.environ.get("LIST_FAIL"):
        sys.exit(1)
    print(os.environ.get("LIST_RAW") or json.dumps(tags))
elif args[:4] == ["artifacts", "docker", "tags", "add"]:
    name = args[5].split(":")[1]
    if any(t["tag"].endswith("/tags/" + name) for t in tags):
        sys.stderr.write("PERMISSION_DENIED: artifactregistry.tags.delete\n")
        sys.exit(1)
    if not os.environ.get("NOOP_ADD"):
        tags.append({"image": package, "tag": package + "/tags/" + name,
                     "version": package + "/versions/" + args[4].split("@")[1]})
        json.dump(tags, open(os.environ["STATE"], "w"))
else:
    sys.exit(9)
''',
        )
        old = "sha256:" + "a" * 64
        digest = "sha256:" + "c" * 64
        repo = "us-central1-docker.pkg.dev/stoop-example/collector/stoop-metrics"

        def entry(name, version):
            # Real `gcloud artifacts docker tags list --format=json` entry: image, tag, version (no `name`).
            return {"image": package, "tag": f"{package}/tags/{name}", "version": f"{package}/versions/{version}"}

        def run(tags, image=repo, kind="candidate", target=digest, **extra):
            state.write_text(json.dumps(tags))
            calls.unlink(missing_ok=True)
            result = subprocess.run(
                ["collector/scripts/protect-image.sh", image, target, kind], cwd=ROOT,
                env=self.env | {"STATE": str(state), "CALLS": str(calls), "PACKAGE": package} | extra,
                capture_output=True, text=True, timeout=10, check=False,
            )
            added = [json.loads(line) for line in calls.read_text().splitlines()
                     if json.loads(line)[:4] == ["artifacts", "docker", "tags", "add"]] if calls.exists() else []
            return result, added

        name = "candidate-" + "c" * 64
        result, added = run([])
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual([a[4:] for a in added], [[f"{repo}@{digest}", f"{repo}:{name}", "--quiet"]])
        self.assertIn(f"{package}/tags/{name}", state.read_text())
        for kind in ("serving", "rollback"):
            with self.subTest(kind=kind):
                result, added = run([], kind=kind)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(added[0][5], f"{repo}:{kind}-{'c' * 64}")
        # The first failed deploy left a mutable `candidate` on the old image: it is neither read as a match nor moved.
        legacy = [entry("candidate", old), entry("serving-" + "a" * 64, old)]
        result, added = run(legacy)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(len(added), 1)
        self.assertIn(f"{package}/tags/candidate\"", state.read_text())
        # Already protected: no write at all.
        result, added = run([entry(name, digest)])
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(added, [])
        # Fail closed: the same-named tag points at a different image; it must not be moved.
        result, added = run([entry(name, old)])
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("different image", result.stderr)
        self.assertEqual(added, [])
        # Fail closed: the write is accepted but the readback does not show the digest.
        result, _ = run([], NOOP_ADD="1")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("readback failed", result.stderr)
        # Fail closed: unreadable or unexpected listings and invalid input.
        self.assertNotEqual(run([], LIST_FAIL="1")[0].returncode, 0)
        self.assertNotEqual(run([], LIST_RAW="not json")[0].returncode, 0)
        self.assertNotEqual(run([], LIST_RAW='{"tag": "x"}')[0].returncode, 0)
        self.assertNotEqual(run([], LIST_RAW=json.dumps([entry(name, digest), entry(name, digest)]))[0].returncode, 0)
        legacy_shape = [{"name": f"{package}/tags/{name}", "version": f"{package}/versions/{digest}"}]
        self.assertNotEqual(run(legacy_shape)[0].returncode, 0)
        self.assertNotEqual(run([], LIST_RAW=json.dumps(legacy_shape))[0].returncode, 0)
        self.assertEqual(run([], image="other/repo")[0].returncode, 2)
        self.assertEqual(run([], kind="unexpected")[0].returncode, 2)
        self.assertEqual(run([], target="sha256:short")[0].returncode, 2)
        # Negative control: the registry model denies re-pointing, which is what the former mutable tag needed.
        state.write_text(json.dumps([entry("candidate", old)]))
        moved = subprocess.run(["gcloud", "artifacts", "docker", "tags", "add", f"{repo}@{digest}", f"{repo}:candidate"],
                               env=self.env | {"STATE": str(state), "CALLS": str(calls), "PACKAGE": package},
                               capture_output=True, text=True, timeout=10, check=False)
        self.assertNotEqual(moved.returncode, 0)
        self.assertIn("tags.delete", moved.stderr)

    def test_runtime_deploy_needs_the_readiness_gate(self):
        def job(text, name):
            match = re.search(rf"(?ms)^  {name}:\n(.*?)(?=^  [a-z_]+:\n|\Z)", text)
            self.assertIsNotNone(match, name)
            return match.group(1)

        def gated(text):
            plan = job(text, "plan_runtime")
            gate = plan.find("- name: Require ready DNS and certificate")
            preview = plan.find("- name: Preview runtime plan")
            self.assertGreaterEqual(gate, 0)
            self.assertGreater(preview, gate)
            self.assertIn('collector/scripts/check-domain-ready.sh "$METRICS_GCP_PROJECT"', plan[gate:preview])
            self.assertIn("service_account: stoop-metrics-plan@", plan[:gate])
            self.assertIn("needs.plan_runtime.result == 'success'", job(text, "deploy"))

        gated(TEXT)
        step = re.search(r"(?ms)^      - name: Require ready DNS and certificate\n.*?(?=^      - )", TEXT)
        self.assertIsNotNone(step)
        with self.assertRaises(AssertionError):
            gated(TEXT.replace(step.group(0), "", 1))
        with self.assertRaises(AssertionError):
            gated(TEXT.replace("needs.plan_runtime.result == 'success'", "true", 1))
        self.assertNotIn("required_reviewers", TEXT)
        self.assertEqual(TEXT.count("python3 collector/terraform/check-trust.py environment"), 3)

    def domain_gate(self, domain, curl_rc=0, token="tok-secret", script=None, site=None):
        self._fake("gcloud", r'''#!/usr/bin/env bash
set -eu
if [[ "$*" == "auth print-access-token" ]]; then
  [[ -n "${MOCK_TOKEN_OK-1}" ]] || exit 9
  printf '%s\n' "$MOCK_TOKEN"
else
  echo "unexpected gcloud command" >&2
  exit 90
fi
''')
        self._fake("curl", r'''#!/usr/bin/env bash
set -eu
printf '%s\n' "$*" > "$CURL_ARGS"
while [[ $# -gt 0 ]]; do
  if [[ "$1" == --config ]]; then cat "$2" > "$CURL_CONFIG"; shift; fi
  shift
done
[[ "${CURL_RC:-0}" == 0 ]] || exit "$CURL_RC"
printf '%s\n' "$MOCK_DOMAIN"
''')
        args = self.directory / "curl-args"
        config = self.directory / "curl-config"
        env = self.env | {
            "MOCK_DOMAIN": domain if isinstance(domain, str) else json.dumps(domain),
            "MOCK_TOKEN": token or "", "MOCK_TOKEN_OK": "" if token is None else "1",
            "CURL_RC": str(curl_rc), "CURL_ARGS": str(args), "CURL_CONFIG": str(config),
            "TMPDIR": str(self.directory),
        }
        result = subprocess.run(
            [str(script or ROOT / "collector/scripts/check-domain-ready.sh"), "stoop-example"] + ([site] if site else []), cwd=ROOT, env=env,
            capture_output=True, text=True, timeout=10, check=False,
        )
        return result, args, config

    @staticmethod
    def ready_domain(**changes):
        domain = {"hostState": "HOST_ACTIVE", "ownershipState": "OWNERSHIP_ACTIVE",
                  "cert": {"state": "CERT_ACTIVE"}, "issues": []}
        domain.update(changes)
        return domain

    def test_domain_readiness_gate_passes_only_when_everything_is_active(self):
        result, args, config = self.domain_gate(self.ready_domain())
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout.strip(), "DNS and certificate ready")
        self.assertIn("/projects/stoop-example/sites/stoop-example-metrics/customDomains/metrics.stoop.build", args.read_text())
        self.assertIn("Authorization: Bearer tok-secret", config.read_text())
        self.assertNotIn("tok-secret", args.read_text() + result.stdout + result.stderr)
        absent_issues = self.ready_domain()
        absent_issues.pop("issues")
        self.assertEqual(self.domain_gate(absent_issues)[0].returncode, 0)
        not_ready = {
            "host not active": self.ready_domain(hostState="HOST_UNHEALTHY"),
            "ownership pending": self.ready_domain(ownershipState="OWNERSHIP_PENDING"),
            "cert pending": self.ready_domain(cert={"state": "CERT_PROPAGATING"}),
            "cert missing": {k: v for k, v in self.ready_domain().items() if k != "cert"},
            "host missing": {k: v for k, v in self.ready_domain().items() if k != "hostState"},
            "issues present": self.ready_domain(issues=[{"code": 3, "message": "DNS mismatch"}]),
            "issues not a list": self.ready_domain(issues="none"),
            "cert not an object": self.ready_domain(cert="CERT_ACTIVE"),
            "not an object": [self.ready_domain()],
            "empty object": {},
            "not json": "<html>not json</html>",
            "empty body": "",
        }
        for label, domain in not_ready.items():
            with self.subTest(label=label):
                result, _, _ = self.domain_gate(domain)
                self.assertEqual(result.returncode, 1, result.stdout)
                self.assertIn("STOP:", result.stderr)
                self.assertNotIn("DNS and certificate ready", result.stdout)
                self.assertNotIn("DNS mismatch", result.stdout + result.stderr)
                self.assertNotIn("tok-secret", result.stdout + result.stderr)

    def test_reports_domain_readiness_uses_the_isolated_site(self):
        result, args, _ = self.domain_gate(self.ready_domain(), site="reports")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("/projects/stoop-example/sites/stoop-example-reports/customDomains/reports.stoop.build", args.read_text())
        result, _, _ = self.domain_gate(self.ready_domain(hostState="HOST_UNVERIFIED"), site="reports")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("reports.stoop.build", result.stderr)

    def test_domain_readiness_gate_fails_closed_when_unreadable(self):
        for label, kwargs in {
            "read refused": {"curl_rc": 22},
            "read network error": {"curl_rc": 7},
            "no token": {"token": None},
            "empty token": {"token": ""},
        }.items():
            with self.subTest(label=label):
                result, _, _ = self.domain_gate(self.ready_domain(), **kwargs)
                self.assertEqual(result.returncode, 1, result.stdout)
                self.assertIn("STOP:", result.stderr)
                self.assertNotIn("DNS and certificate ready", result.stdout)
        result = subprocess.run([str(ROOT / "collector/scripts/check-domain-ready.sh")], cwd=ROOT, env=self.env,
                                capture_output=True, text=True, timeout=5, check=False)
        self.assertEqual(result.returncode, 2)
        result = subprocess.run([str(ROOT / "collector/scripts/check-domain-ready.sh"), "Bad Project"], cwd=ROOT, env=self.env,
                                capture_output=True, text=True, timeout=5, check=False)
        self.assertEqual(result.returncode, 2)

    def test_passes_verification_checks_sealed_state_and_route(self):
        name = "Verify passes service and route"
        # Independent of the plan fixture, with the keys in reverse order.
        allowlist = dict.fromkeys(reversed(APPROVED_REPOSITORIES))
        quotas = json.dumps(allowlist)
        old_quotas = json.dumps(dict.fromkeys(allowlist, 50_000_000_000))
        revision = "stoop-passes-00001-abc"
        digest = "sha256:" + "c" * 64
        image = f"us-central1-docker.pkg.dev/stoop-example/collector/stoop-metrics@{digest}"
        service = {"metadata": {"labels": {"stoop-commit": NEW}},
                   "status": {"latestReadyRevisionName": revision, "latestCreatedRevisionName": revision,
                              "conditions": [{"type": "Ready", "status": "True"}],
                              "traffic": [{"latestRevision": True, "percent": 100, "revisionName": revision}]}}
        described = {"metadata": {"name": revision}, "spec": {"containers": [{"image": image, "env": [
            {"name": "PASSES_ENABLED", "value": "false"},
            {"name": "PASSES_SEALED", "value": "true"},
            {"name": "PASSES_REPOSITORIES", "value": quotas},
            {"name": "PASSES_IDLE_DAYS", "value": "5"},
        ]}]}}
        self._fake("terraform", r'''#!/usr/bin/env bash
set -eu
[[ "$*" == "-chdir=collector/terraform/runtime output -raw passes_enabled" ]] || exit 9
printf '%s' "$MOCK_ENABLED"
''')
        # Google Frontend reserves /healthz on run.app and answers with its own 404 page; the container answers
        # every other route, 410 with Cache-Control no-store while disabled.
        self._fake("curl", r'''#!/usr/bin/env bash
set -eu
url="" headers=""
while [[ $# -gt 0 ]]; do
  case "$1" in -D) headers=$2; shift ;; http*) url=$1 ;; esac
  shift
done
printf '%s\n' "$url" >> "$CURL_URLS"
if [[ "$url" == */healthz ]]; then
  [[ -z "$headers" ]] || printf 'HTTP/2 404\r\ncontent-type: text/html; charset=UTF-8\r\n\r\n' > "$headers"
  printf '404'
else
  [[ -z "$headers" ]] || printf 'HTTP/2 %s\r\n%b\r\n' "$MOCK_STATUS" "$MOCK_HEADERS" > "$headers"
  printf '%s' "$MOCK_STATUS"
fi
''')
        urls = self.directory / "curl-urls"
        summary = self.directory / "step-summary"

        def run(script=None, enabled="false", status="410", headers="cache-control: no-store\\r\\n"):
            urls.unlink(missing_ok=True)
            env = self.env | {
                "MOCK_SERVICE": json.dumps(service), "MOCK_REVISION": json.dumps(described),
                "STOOP_PASSES_ENABLED": enabled, "MOCK_ENABLED": enabled, "MOCK_STATUS": status, "MOCK_HEADERS": headers,
                "CURL_URLS": str(urls), "IMAGE_DIGEST": digest, "RUNNER_TEMP": str(self.directory),
                "GITHUB_STEP_SUMMARY": str(summary),
            }
            return subprocess.run(["bash", "-c", script or step_script(name)], cwd=ROOT, env=env,
                                  capture_output=True, text=True, timeout=20, check=False)

        result = run()
        self.assertEqual(result.returncode, 0, result.stderr)
        requested = urls.read_text().split()
        self.assertEqual(requested, ["https://stoop-passes-123456.us-central1.run.app/v1/pathsets"])
        self.assertIn("enabled=false", summary.read_text())
        env = described["spec"]["containers"][0]["env"]
        env[2]["value"] = old_quotas
        result = run()
        self.assertEqual(result.returncode, 0, result.stderr)
        env[2]["value"] = quotas
        env[0]["value"] = "true"
        result = run(enabled="true", status="401")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("enabled=true", summary.read_text())
        self.assertNotEqual(run(enabled="true", status="410").returncode, 0)
        env[1]["value"] = "false"
        self.assertNotEqual(run(enabled="true", status="401").returncode, 0)
        env[1]["value"] = "true"
        for wrong in (
            '{"123":null}',
            '{"1278135054":null,"123":null}',
            json.dumps({**allowlist, "123": None}),
            json.dumps({key: value for key, value in allowlist.items() if key != "1044537650"}),
            json.dumps({**{key: value for key, value in allowlist.items() if key != "1044537650"}, "123": None}),
            json.dumps({**allowlist, "1461965814": 2147483648}),
            old_quotas,
        ):
            with self.subTest(quotas=wrong):
                env[2]["value"] = wrong
                result = run(enabled="true", status="401")
                self.assertNotEqual(result.returncode, 0)
                self.assertIn("Unexpected passes allowlist or quotas.", result.stderr)
                self.assertFalse(urls.exists())
        env[2]["value"] = quotas
        for rate in ("30", "10", "0", ""):
            with self.subTest(rate=rate):
                env.append({"name": "PASSES_REQUESTS_PER_SECOND", "value": rate})
                result = run(enabled="true", status="401")
                env.pop()
                self.assertNotEqual(result.returncode, 0)
                self.assertFalse(urls.exists())
        idle = env.pop()
        self.assertNotEqual(run(enabled="true", status="401").returncode, 0)
        env.append(idle | {"value": "7"})
        self.assertNotEqual(run(enabled="true", status="401").returncode, 0)
        env[-1] = idle
        env[0]["value"] = "false"
        for label, kwargs in {
            "route not gone": {"status": "401"},
            "route missing": {"status": "404", "headers": ""},
            "gone from the frontend, not the container": {"headers": ""},
        }.items():
            with self.subTest(label=label):
                self.assertNotEqual(run(**kwargs).returncode, 0)
        original = json.dumps(service)
        for label, mutate in {
            "stale commit label": lambda: service["metadata"]["labels"].update({"stoop-commit": OLD}),
            "older created revision": lambda: service["status"].update({"latestCreatedRevisionName": "other"}),
            "split traffic": lambda: service["status"]["traffic"][0].update({"percent": 50}),
            "not ready": lambda: service["status"].update({"conditions": [{"type": "Ready", "status": "False"}]}),
            "other image": lambda: described["spec"]["containers"][0].update({"image": image.replace("c" * 64, "d" * 64)}),
        }.items():
            with self.subTest(label=label):
                mutate()
                self.assertNotEqual(run().returncode, 0)
                service.clear()
                service.update(json.loads(original))
                described["spec"]["containers"][0]["image"] = image
        # Negative control: reinstating the /healthz probe fails against the real run.app behavior.
        script = step_script(name)
        marker = '          headers="$(mktemp'.lstrip()
        self.assertIn(marker, script)
        old = script.replace(marker, '[[ "$(curl --silent --show-error --max-time 20 -o /dev/null -w \'%{http_code}\' "$origin/healthz")" == 200 ]]\n' + marker, 1)
        self.assertNotEqual(run(script=old).returncode, 0)

    def test_reports_verification_checks_applied_routes(self):
        name = "Verify reports service and routes"
        revision = "stoop-reports-00001-abc"
        digest = "sha256:" + "c" * 64
        image = f"us-central1-docker.pkg.dev/stoop-example/collector/stoop-metrics@{digest}"
        service = {"metadata": {"labels": {"stoop-commit": NEW}},
                   "status": {"latestReadyRevisionName": revision, "latestCreatedRevisionName": revision,
                              "conditions": [{"type": "Ready", "status": "True"}],
                              "traffic": [{"percent": 100, "revisionName": revision}]}}
        self._fake("terraform", r'''#!/usr/bin/env bash
set -eu
case "$*" in
  *hosted_reports_publish_accepted) printf %s "$PUBLISH" ;;
  *hosted_reports_views_accepted) printf %s "$VIEWS" ;;
  *hosted_reports_uri) printf 'https://stoop-reports-test.a.run.app' ;;
  *) exit 9 ;;
esac
''')
        self._fake("curl", r'''#!/usr/bin/env bash
set -eu
url="" headers="" method=GET
[[ $1 == -q ]]
while [[ $# -gt 0 ]]; do
  case "$1" in
    -D) headers=$2; shift ;;
    -X) method=$2; shift ;;
    -L|--location*|-d|--data*|-H|--header) exit 91 ;;
    http*) url=$1 ;;
  esac
  shift
done
printf '%s %s\n' "$method" "$url" >> "$CURL_URLS"
path=${url#https://}; path=/${path#*/}
status=410 location=""
if [[ $path == /v1/runs ]]; then
  if [[ $PUBLISH == true ]]; then status=401; fi
elif [[ $VIEWS == true ]]; then
  case "$path" in
    /) status=200 ;;
    /github/example/example) status=308; location=/example/example ;;
    /example/example) status=200 ;;
    /example/example/data.json) status=401 ;;
    *) exit 92 ;;
  esac
fi
cache=no-store
if [[ $url == "$BAD_URL" ]]; then
  case "$FAULT" in
    status) status=503 ;;
    cache) cache=no-store-invalid ;;
    redirect) location=//other.invalid/private ;;
    duplicate) location=$location$'\r\nLocation: //other.invalid/private' ;;
    network) exit 7 ;;
  esac
fi
printf 'HTTP/2 %s\r\ncache-control: %s\r\n' "$status" "$cache" > "$headers"
if [[ -n "$location" ]]; then printf 'Location: %s\r\n' "$location" >> "$headers"; fi
printf '%s' "$status"
''')
        urls = self.directory / "reports-urls"
        env = self.env | {
            "MOCK_SERVICE": json.dumps(service), "BAD_URL": "", "FAULT": "status",
            "IMAGE_DIGEST": digest, "RUNNER_TEMP": str(self.directory),
            "GITHUB_STEP_SUMMARY": str(self.directory / "summary"), "CURL_URLS": str(urls),
        }
        def run(publish="false", views="false", **changes):
            urls.unlink(missing_ok=True)
            flags = [{"name": "PUBLISH_ACCEPTED", "value": publish}, {"name": "VIEWS_ACCEPTED", "value": views}]
            described = {"spec": {"containers": [{"image": image, "env": flags}]}}
            state = {"PUBLISH": publish, "VIEWS": views, "MOCK_REVISION": json.dumps(described)}
            result = self.run_step(name, **(env | state | changes))
            self.assertNotIn("other.invalid", result.stdout + result.stderr)
            return result

        custom = "https://reports.stoop.build"
        direct = "https://stoop-reports-test.a.run.app"
        paths = ("/v1/runs", "/", "/example/example", "/github/example/example", "/example/example/data.json")
        for publish in ("false", "true"):
            for views in ("false", "true"):
                origins = [direct, "https://stoop-example-reports.web.app"]
                if "true" in (publish, views):
                    origins.append(custom)
                result = run(publish, views)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertCountEqual(urls.read_text().splitlines(), [
                    ("POST " if path == "/v1/runs" else "GET ") + origin + path
                    for origin in origins for path in paths])
                if publish == views:
                    for origin in origins:
                        for path in paths:
                            with self.subTest(origin=origin, path=path, publish=publish):
                                self.assertNotEqual(run(publish, views, BAD_URL=origin + path).returncode, 0)
        for path in ("/github/example/example", "/example/example"):
            for fault in ("redirect", "duplicate"):
                self.assertNotEqual(run(views="true", BAD_URL=custom + path, FAULT=fault).returncode, 0)
        for state in ("false", "true"):
            for fault in ("cache", "network", "redirect"):
                self.assertNotEqual(run(state, state, BAD_URL=direct + "/", FAULT=fault).returncode, 0)
        for changes in ({"PUBLISH": "yes"}, {"VIEWS": ""}, {"VIEWS": "true"}, {"PUBLISH": "true"},
                        {"GITHUB_SHA": OLD}, {"IMAGE_DIGEST": "sha256:" + "d" * 64},
                        {"MOCK_SERVICE": json.dumps(service).replace('"percent": 100', '"percent": 99')}):
            self.assertNotEqual(run(**changes).returncode, 0)
            self.assertFalse(urls.exists())

    def test_domain_readiness_tests_detect_a_weakened_gate(self):
        source = (ROOT / "collector/scripts/check-domain-ready.sh").read_text()
        cases = {
            '.hostState == "HOST_ACTIVE"': self.ready_domain(hostState="HOST_UNHEALTHY"),
            '.ownershipState == "OWNERSHIP_ACTIVE"': self.ready_domain(ownershipState="OWNERSHIP_PENDING"),
            '.cert.state == "CERT_ACTIVE"': self.ready_domain(cert={"state": "CERT_PROPAGATING"}),
            '((.issues // []) | type == "array" and length == 0)': self.ready_domain(issues=[{"code": 3}]),
        }
        for clause, domain in cases.items():
            with self.subTest(clause=clause):
                self.assertIn(clause, source)
                weakened = self.directory / "weakened-domain-check.sh"
                weakened.write_text(source.replace(clause, "true", 1))
                weakened.chmod(0o755)
                self.assertNotEqual(self.domain_gate(domain)[0].returncode, 0)
                self.assertEqual(self.domain_gate(domain, script=weakened)[0].returncode, 0)

    def test_serving_image_rejects_split_traffic(self):
        revision = "stoop-metrics-00001-abc"
        digest = "sha256:" + "c" * 64
        image = f"us-central1-docker.pkg.dev/stoop-example/collector/stoop-metrics@{digest}"
        service = {"status": {"latestReadyRevisionName": revision, "latestCreatedRevisionName": revision,
                              "conditions": [{"type": "Ready", "status": "True"}],
                              "traffic": [{"revisionName": revision, "percent": 100}]}}
        described = {"metadata": {"name": revision}, "spec": {"containers": [{"image": image}]}}

        def run():
            return subprocess.run(
                ["collector/scripts/serving-image.sh", "stoop-example"], cwd=ROOT,
                env=self.env | {"MOCK_SERVICES": self.service_list(OLD), "MOCK_SERVICE": json.dumps(service),
                                "MOCK_REVISION": json.dumps(described)},
                capture_output=True, text=True, timeout=5, check=False,
            )

        result = run()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout.strip(), digest)
        service["status"]["traffic"][0]["percent"] = 50
        self.assertNotEqual(run().returncode, 0)
        service["status"]["traffic"][0]["percent"] = 100
        described["spec"]["containers"][0]["image"] = image.replace("stoop-example", "other-project")
        self.assertNotEqual(run().returncode, 0)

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
