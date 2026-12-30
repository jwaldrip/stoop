import copy
import importlib.util
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile
import unittest

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent.parent
SPEC = importlib.util.spec_from_file_location("collector_trust_fixtures", HERE / "check_trust_test.py")
fixtures = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(fixtures)

# Every cloud and GitHub command in these tests is handled by this local fake.
FAKE = r'''#!/usr/bin/env python3
import json
import os
from pathlib import Path
import sys
from urllib.parse import unquote

name = Path(sys.argv[0]).name
args = sys.argv[1:]
dir = Path(os.environ["FAKE_DIR"])
data = json.loads((dir / "data.json").read_text())
with (dir / "calls.jsonl").open("a") as stream:
    stream.write(json.dumps([name] + args) + "\n")

if name == "gcloud" and os.environ.get("FAKE_FAIL_PROJECT") == "1" and args[:2] == ["projects", "describe"]:
    print("sensitive owner@example.invalid project secret", file=sys.stderr)
    sys.exit(37)

def emit(value):
    print(json.dumps(value))

def value(flag):
    for arg in args:
        if arg.startswith(flag + "="):
            return arg[len(flag) + 1:]
    return None

if name == "curl":
    output = Path(args[args.index("--output") + 1])
    url = next(arg for arg in args if arg.startswith("https://"))
    if url.startswith("https://orgpolicy.googleapis.com/v2/"):
        if os.environ.get("FAKE_POLICY_PAGE_ERROR") == "1":
            sys.exit(22)
        scope = url.removeprefix("https://orgpolicy.googleapis.com/v2/").removesuffix("/policies")
        policies = data.get("source_policies", {}).get(scope, [])
        page = next((x for x in args if x.startswith("pageToken=")), "pageToken=").split("=", 1)[1]
        if os.environ.get("FAKE_PAGINATION") == "1" and not page and len(policies) > 1:
            result = {"policies": policies[:1], "nextPageToken": "second-page"}
        elif page:
            result = {"policies": policies[1:]}
        else:
            result = {"policies": policies}
        output.write_text(json.dumps(result))
    elif url in (f"https://storage.googleapis.com/storage/v1/b/{data['bucket']}/managedFolders",
                 f"https://storage.googleapis.com/storage/v1/projects/{data['project']}/hmacKeys"):
        kind = "managed_folders" if url.endswith("/managedFolders") else "hmac_keys"
        if "maxResults=100" not in args or any(arg.startswith("pageSize=") for arg in args):
            sys.exit(22)
        if os.environ.get("FAKE_STORAGE_LIST_ERROR") in ("all", kind):
            sys.exit(22)
        page = next((x for x in args if x.startswith("pageToken=")), "pageToken=").split("=", 1)[1]
        if page not in ("", "second-page"):
            sys.exit(22)
        items = data[kind]
        if os.environ.get("FAKE_PAGINATION") == "1" and items and not page:
            result = {"items": [], "nextPageToken": "second-page"}
        else:
            result = {"items": items} if items else {}
        result["kind"] = "storage#managedFolders" if kind == "managed_folders" else "storage#hmacKeysMetadata"
        if os.environ.get("FAKE_STORAGE_MALFORMED") == "items":
            result["items"] = None
        elif os.environ.get("FAKE_STORAGE_MALFORMED") == "token":
            result["nextPageToken"] = None
        elif os.environ.get("FAKE_STORAGE_MALFORMED") == "repeated-token":
            result["nextPageToken"] = "second-page"
        elif os.environ.get("FAKE_STORAGE_MALFORMED") == "kind":
            result["kind"] = "unexpected"
        elif os.environ.get("FAKE_STORAGE_MALFORMED") == "missing-kind":
            del result["kind"]
        output.write_text(json.dumps(result))
    elif (url.startswith(f"https://storage.googleapis.com/storage/v1/b/{data['bucket']}/managedFolders/")
          and url.endswith("/iam")):
        if os.environ.get("FAKE_FOLDER_IAM_ERROR") == "1":
            sys.exit(22)
        folder = unquote(url.split("/managedFolders/", 1)[1].removesuffix("/iam"))
        policies = data.get("folder_policies", {})
        if folder not in policies:
            sys.exit(22)
        if os.environ.get("FAKE_FOLDER_IAM_ERROR") == "malformed":
            output.write_text('{"bindings": null}')
        else:
            policy = dict(policies[folder])
            policy.update(kind="storage#policy", resourceId=f"projects/_/buckets/{data['bucket']}/managedFolders/{folder}",
                          version=3, etag="fake-etag")
            output.write_text(json.dumps(policy))
    elif url == f"https://firebase.googleapis.com/v1beta1/projects/{data['project']}:addFirebase" and "--request" in args and args[args.index("--request") + 1] == "POST":
        (dir / "firebase-initialized").touch()
        output.write_text(json.dumps({"name": "operations/fake"}))
        print("200", end="")
    elif url == "https://firebase.googleapis.com/v1beta1/operations/fake":
        output.write_text(json.dumps({"done": True, "response": {}}))
        print("200", end="")
    elif url == f"https://firebase.googleapis.com/v1beta1/projects/{data['project']}":
        if os.environ.get("FAKE_FIREBASE_404") == "1" and not (dir / "firebase-initialized").exists():
            output.write_text("{}")
            print("404", end="")
        else:
            output.write_text(json.dumps({"projectId": data["project"]}))
            print("200", end="")
    else:
        sys.exit(22)
    sys.exit(0)
if name == "gh":
    if args[:2] == ["secret", "list"]:
        if os.environ.get("FAKE_SECRET_LIST_ERROR") == "1":
            sys.exit(1)
        path = dir / "secrets.json"
        calls = dir / "secret-list-count"
        count = int(calls.read_text()) if calls.exists() else 0
        calls.write_text(str(count + 1))
        if os.environ.get("FAKE_SECRET_RACE") == "1" and count >= 1:
            path.write_text(json.dumps([{"name": "METRICS_OWNER_PRINCIPAL_SHA256"}]))
        emit(json.loads(path.read_text()))
        sys.exit(0)
    if args[:2] == ["secret", "set"]:
        payload = sys.stdin.read()
        if args[2] == "METRICS_OWNER_PRINCIPAL_SHA256" and payload == data["owner_sha256"]:
            pass
        elif args[2] == "METRICS_REPORTS_OWNERS" and payload == (dir / "expected-owners").read_text():
            pass
        else:
            sys.exit(1)
        path = dir / "secrets.json"
        entries = [entry for entry in json.loads(path.read_text()) if entry["name"] != args[2]]
        entries.append({"name": args[2]})
        path.write_text(json.dumps(entries))
        sys.exit(0)
    if args[:2] == ["variable", "set"]:
        var = args[2]
        val = args[args.index("--body") + 1] if "--body" in args else sys.stdin.read()
        path = dir / "variables.json"
        variables = json.loads(path.read_text())
        variables = [entry for entry in variables if entry["name"] != var]
        variables.append({"name": var, "value": val})
        path.write_text(json.dumps(variables))
        sys.exit(0)
    if args[:1] == ["api"]:
        path = next((x for x in args[1:] if x.startswith("repos/")), "")
        if "--method" in args:
            emit({})
        elif path.endswith("/actions/oidc/customization/sub"):
            emit({"use_default": True, "use_immutable_subject": True,
                  "sub_claim_prefix": "repo:jwaldrip@43164/stoop@1461965814"})
        elif "/actions/workflows/collector.yml/runs?" in path:
            busy = os.environ.get("FAKE_COLLECTOR_ACTIVE")
            active = busy == "1" and "status=queued" in path
            if busy == "during-preflight" and "status=queued" in path:
                checked = dir / "collector-checked"
                active = checked.exists()
                checked.touch()
            emit({"total_count": int(active), "workflow_runs": [{"status": "queued"}] if active else []})
        elif "/actions/variables?" in path:
            variables = json.loads((dir / "variables.json").read_text())
            emit({"total_count": len(variables), "variables": variables})
        elif "/actions/variables/" in path:
            variables = json.loads((dir / "variables.json").read_text())
            variable = next((v for v in variables if v["name"] == path.rsplit("/", 1)[-1]), None)
            if variable is None:
                sys.exit(1)
            print(variable["value"] if "--jq" in args else json.dumps(variable))
        elif "/environments?" in path:
            emit({"total_count": 2, "environments": [{"name": "production-bootstrap"}, {"name": "production"}]})
        elif "/deployment-branch-policies" in path:
            emit(data["branches"])
        elif "/environments/" in path:
            environment = dict(data["environment"])
            environment["name"] = path.split("/environments/")[1].split("/")[0]
            emit(environment)
        else:
            sys.exit(91)
        sys.exit(0)
    sys.exit(92)
if name != "gcloud":
    sys.exit(93)
if os.environ.get("FAKE_FAIL_LIST") == " ".join(args[:3]) or os.environ.get("FAKE_FAIL_LIST") == " ".join(args[:2]):
    sys.exit(8)
if args[:2] == ["auth", "list"]:
    print(os.environ.get("FAKE_ACTIVE", "Owner@Example.invalid"))
elif args[:2] == ["config", "get"]:
    print(os.environ.get("FAKE_IMPERSONATION", ""))
elif args[:2] == ["auth", "print-access-token"]:
    print("fake-token")
elif args[:2] == ["projects", "describe"]:
    emit({"projectId": data["project"], "projectNumber": data["number"]})
elif args[:2] == ["projects", "add-iam-policy-binding"] and any("reports-run@" in a for a in args):
    complete = json.loads((dir / "reports-complete.json").read_text())
    data["project_policy"] = complete["project_policy"]
    data["ancestors"][0]["policy"] = complete["ancestors"][0]["policy"]
    (dir / "data.json").write_text(json.dumps(data))
elif args[:2] == ["projects", "get-iam-policy"]:
    emit(data["project_policy"])
elif args[:2] == ["projects", "get-ancestors-iam-policy"]:
    emit(data["ancestors"])
elif args[:2] == ["org-policies", "describe"]:
    emit(data["key_creation_policy"] if args[2].endswith("KeyCreation") else data["key_upload_policy"])
elif args[:3] == ["storage", "buckets", "list"]:
    emit([data["bucket_metadata"], data["passes_bucket_metadata"]] if "passes_bucket_metadata" in data else [data["bucket_metadata"]])
elif args[:3] == ["storage", "buckets", "describe"]:
    emit(data["passes_bucket_metadata"] if args[3] == "gs://" + data["project"] + "-passes" else data["bucket_metadata"])
elif args[:3] == ["storage", "buckets", "get-iam-policy"]:
    emit(data["passes_bucket_policy"] if args[3] == "gs://" + data["project"] + "-passes" else data["bucket_policy"])
elif args[:3] == ["iam", "service-accounts", "list"]:
    emit([] if os.environ.get("FAKE_EMPTY") == "1" else data["accounts"])
elif args[:3] == ["iam", "service-accounts", "create"] and args[3] == "stoop-metrics-reports-run":
    complete = json.loads((dir / "reports-complete.json").read_text())
    email = next(entry["email"] for entry in complete["accounts"] if "reports-run@" in entry["email"])
    data["accounts"].append({"email": email})
    data["account_policies"][email] = {"bindings": []}
    data["keys"][email] = []
    (dir / "data.json").write_text(json.dumps(data))
elif args[:3] == ["iam", "service-accounts", "add-iam-policy-binding"] and "reports-run@" in args[3]:
    complete = json.loads((dir / "reports-complete.json").read_text())
    data["account_policies"][args[3]] = complete["account_policies"][args[3]]
    (dir / "data.json").write_text(json.dumps(data))
elif args[:3] == ["iam", "service-accounts", "get-iam-policy"]:
    emit(data["account_policies"][args[3]])
elif args[:4] == ["iam", "service-accounts", "keys", "list"]:
    emit(data["keys"][value("--iam-account")])
elif args[:3] == ["iam", "roles", "list"]:
    emit([] if os.environ.get("FAKE_EMPTY") == "1" else [{"name": data["proof_role"]["name"], "stage": "GA"}])
elif args[:3] == ["iam", "roles", "describe"]:
    target = args[3]
    if target == "stoopMetricsProofReader" and value("--project") == data["project"]:
        emit(data["proof_role"])
    else:
        if value("--project"):
            target = "projects/" + value("--project") + "/roles/" + target
        elif value("--organization"):
            target = "organizations/" + value("--organization") + "/roles/" + target
        emit(next(role for role in data["role_definitions"] if role["name"] == target))
elif args[:2] == ["secrets", "list"]:
    names = ["stoop-metrics-pkey"] + json.loads((dir / "reports-containers.json").read_text())
    emit([] if os.environ.get("FAKE_EMPTY") == "1" else [{"name": f"projects/{data['number']}/secrets/{n}"} for n in names])
elif args[:2] == ["secrets", "create"]:
    path = dir / "reports-containers.json"
    names = json.loads(path.read_text())
    if args[2] in names or "--replication-policy=automatic" not in args:
        sys.exit(1)
    path.write_text(json.dumps(names + [args[2]]))
elif args[:2] == ["secrets", "describe"]:
    emit({"replication": {"automatic": {}}})
elif args[:2] == ["secrets", "add-iam-policy-binding"] and args[2].startswith("stoop-reports-"):
    complete = json.loads((dir / "reports-complete.json").read_text())
    data.setdefault("reports_policies", {})[args[2]] = complete["reports_policies"].get(
        args[2], {"bindings": [{"role": "roles/secretmanager.secretAccessor",
                                "members": [f"serviceAccount:stoop-metrics-reports-run@{data['project']}.iam.gserviceaccount.com"]}]})
    (dir / "data.json").write_text(json.dumps(data))
elif args[:2] == ["secrets", "get-iam-policy"]:
    if args[2].startswith("stoop-reports-"):
        emit(data.get("reports_policies", {}).get(args[2], {"bindings": []}))
    else:
        emit(data["secret_policy"])
elif args[:3] == ["secrets", "versions", "describe"]:
    if os.environ.get("FAKE_REPORTS_TRUST_FAIL") == "1":
        sys.exit(1)
    secret = next(a.split("=", 1)[1] for a in args if a.startswith("--secret="))
    emit({"name": f"projects/{data['project']}/secrets/{secret}/versions/1",
          "state": os.environ.get("FAKE_REPORTS_VERSION_STATE", "ENABLED")})
elif args[:3] == ["secrets", "versions", "list"]:
    base = args[3] in ("stoop-reports-app-key", "stoop-reports-oauth-secret", "stoop-reports-session-key")
    bitbucket = args[3] in ("stoop-reports-bitbucket-secret", "stoop-reports-signing-key")
    if (base and os.environ.get("FAKE_REPORTS_VERSIONS") == "1") or (bitbucket and os.environ.get("FAKE_BITBUCKET_VERSIONS") == "1"):
        if os.environ.get("FAKE_REPORTS_MISSING_VERSION") == args[3]:
            emit([])
        else:
            emit([{"name": f"projects/{data['project']}/secrets/{args[3]}/versions/1",
                   "state": os.environ.get("FAKE_REPORTS_VERSION_STATE", "ENABLED")}])
    else:
        emit([])
elif args[:3] == ["iam", "workload-identity-pools", "list"]:
    emit([] if os.environ.get("FAKE_EMPTY") == "1" else [data["pool"]])
elif args[:3] == ["iam", "workload-identity-pools", "describe"]:
    emit(data["pool"])
elif args[:4] == ["iam", "workload-identity-pools", "providers", "list"]:
    emit(data["providers"])
elif args[:4] == ["iam", "workload-identity-pools", "providers", "describe"]:
    emit(data["provider"])
elif args[:2] == ["services", "list"]:
    names = "artifactregistry cloudresourcemanager cloudscheduler firebase firebasehosting firebaserules firestore iam iamcredentials logging orgpolicy run secretmanager serviceusage sts".split()
    emit([{"config": {"name": n + ".googleapis.com"}} for n in names])
elif args[:2] == ["services", "enable"]:
    pass
elif "add-iam-policy-binding" in args:
    print("user:Owner@Example.invalid")
else:
    print("unexpected fake gcloud command", file=sys.stderr)
    sys.exit(94)
'''


class FakeRail:
    def __init__(self, directory):
        self.directory = Path(directory)
        self.data = copy.deepcopy(fixtures.fixture())
        for name, permissions in (
            ("roles/iam.workloadIdentityUser", ["iam.serviceAccounts.getAccessToken", "iam.serviceAccounts.getOpenIdToken"]),
            ("roles/iam.serviceAccountUser", ["iam.serviceAccounts.actAs"]),
        ):
            if not any(role["name"] == name for role in self.data["role_definitions"]):
                self.data["role_definitions"].append({"name": name, "includedPermissions": permissions})
        self.data["environment"], self.data["branches"] = fixtures.environment()
        self.save()
        (self.directory / "variables.json").write_text("[]")
        (self.directory / "secrets.json").write_text("[]")
        (self.directory / "reports-containers.json").write_text("[]")
        for name in ("gcloud", "gh", "curl"):
            fake = self.directory / name
            fake.write_text(FAKE)
            fake.chmod(0o755)
        self.env = os.environ.copy()
        self.env.pop("CLOUDSDK_AUTH_IMPERSONATE_SERVICE_ACCOUNT", None)
        self.env.pop("CLOUDSDK_AUTH_ACCESS_TOKEN_FILE", None)
        self.env.update(PATH=f"{self.directory}{os.pathsep}{self.env['PATH']}", FAKE_DIR=str(self.directory),
                        TMPDIR=str(self.directory), RUNNER_TEMP=str(self.directory))

    def save(self):
        (self.directory / "data.json").write_text(json.dumps(self.data))

    def variables(self, entries):
        (self.directory / "variables.json").write_text(json.dumps(entries))

    def calls(self):
        path = self.directory / "calls.jsonl"
        return [json.loads(line) for line in path.read_text().splitlines()] if path.exists() else []

    def run(self, mode="apply", input_text=None, **overrides):
        return subprocess.run(["bash", str(HERE / "owner-setup.sh"), mode,
                               self.data["project"], self.data["number"], self.data["bucket"]],
                              cwd=ROOT, env=self.env | overrides, input=input_text,
                              capture_output=True, text=True, timeout=60)

    def trust(self, mode="gcp", **overrides):
        return subprocess.run(["bash", str(ROOT / "collector/scripts/verify-cloud-trust.sh"), mode,
                               self.data["project"], self.data["number"], self.data["bucket"], self.data["owner_sha256"]],
                              cwd=ROOT, env=self.env | overrides, capture_output=True, text=True, timeout=30)


def writes(calls):
    verbs = {"add-iam-policy-binding", "remove-iam-policy-binding", "create", "create-oidc", "update", "update-oidc", "set-policy", "delete"}
    return [c for c in calls if c[0] == "gcloud" and (any(arg in verbs for arg in c[1:]) or c[1:3] == ["services", "enable"]) or
            c[:3] == ["gh", "variable", "set"] or c[:3] == ["gh", "secret", "set"] or
            (c[:2] == ["gh", "api"] and "--method" in c) or
            (c[0] == "curl" and "--request" in c and c[c.index("--request") + 1] == "POST")]


class OwnerSetupTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.rail = FakeRail(self.tmp.name)

    def assert_no_owner_disclosure(self, result):
        text = result.stdout + result.stderr + json.dumps(self.rail.calls())
        self.assertNotIn("owner@example.invalid", text.casefold())
        self.assertNotIn(self.rail.data["owner_sha256"], text)

    def test_provisioned_reports_trust_checks_secret_metadata_and_bindings(self):
        self.rail.data.update(fixtures.HostedReportsTrustTest().candidate())
        self.rail.save()
        result = self.rail.trust(TF_VAR_reports_provisioned="true")
        self.assertEqual(result.returncode, 0, result.stderr)
        result = self.rail.trust(TF_VAR_reports_provisioned="true", FAKE_REPORTS_VERSION_STATE="DISABLED")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("malformed or incomplete", result.stderr)
        self.rail.data["reports_policies"]["stoop-reports-app-key"] = fixtures.policy(set())
        self.rail.save()
        result = self.rail.trust(TF_VAR_reports_provisioned="true")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("Cloud trust check failed", result.stderr)

    def test_failed_trust_read_names_safe_label_and_exit_without_cloud_stderr(self):
        result = self.rail.trust(FAKE_FAIL_PROJECT="1")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("Cloud trust read failed: project.json (exit 37).", result.stderr)
        self.assertIn("Cloud trust evidence is incomplete or could not be read.", result.stderr)
        self.assertNotIn("sensitive", result.stderr)
        self.assertNotIn("owner@example.invalid", result.stderr)

    def test_print_is_read_only_and_orders_the_full_rail(self):
        result = self.rail.run("print")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.rail.calls(), [])
        output = result.stdout
        for forbidden in ("roles update", "update-oidc", "variable delete", "stoop-metrics-apply@"):
            self.assertNotIn(forbidden, output)
        self.assertLess(output.index("actions/variables"), output.index("services enable"))
        preflights = [i for i in range(len(output)) if output.startswith("preflight ", i)]
        grants = output.index("add-iam-policy-binding")
        self.assertEqual(len(preflights), 2)
        self.assertLess(preflights[-1], grants)
        self.assertGreater(output.index("roles/iam.workloadIdentityUser"), output.index("roles/storage.objectViewer"))
        self.assertGreater(output.index("variable set METRICS_GCP_PROJECT"), output.index("roles/iam.workloadIdentityUser"))
        self.assertIn("METRICS_OWNER_PRINCIPAL_SHA256", output)
        self.assert_no_owner_disclosure(result)
        runbook = (ROOT / "collector/OPERATIONS.md").read_text()
        grants = runbook.split("### 5. Grant the reviewed roles", 1)[1].split("### Ancestor access", 1)[0]
        role_names = lambda text: set(re.findall(r"roles/[A-Za-z0-9_.]+", text))
        self.assertEqual(role_names(output), role_names(grants))

    def test_refuses_legacy_conflicting_owner_or_impersonation_before_writes(self):
        for entries, env in [
            ([{"name": "METRICS_DEPLOYER", "value": "obsolete"}], {}),
            ([{"name": "METRICS_GCP_PROJECT", "value": "other-project"}], {}),
            ([{"name": "METRICS_OWNER_PRINCIPAL_SHA256", "value": "0" * 64}], {}),
            ([], {"CLOUDSDK_AUTH_IMPERSONATE_SERVICE_ACCOUNT": "other"}),
            ([], {"CLOUDSDK_AUTH_ACCESS_TOKEN_FILE": "/tmp/not-used"}),
            ([], {"FAKE_IMPERSONATION": "a-service-account"}),
            ([], {"FAKE_ACTIVE": "one@example.invalid\ntwo@example.invalid"}),
        ]:
            with self.subTest(entries=entries, env=env):
                with tempfile.TemporaryDirectory() as directory:
                    self.rail = FakeRail(directory)
                    self.rail.variables(entries)
                    result = self.rail.run(**env)
                    self.assertNotEqual(result.returncode, 0)
                    self.assertEqual(writes(self.rail.calls()), [])
                    self.assert_no_owner_disclosure(result)

    def test_drift_and_unsafe_bindings_stop_before_setup_writes(self):
        def role(data):
            data["proof_role"]["includedPermissions"].append("datastore.entities.delete")
        def provider(data):
            data["provider"]["oidc"]["issuerUri"] = "https://wrong.invalid"
        def other_owner(data):
            data["project_policy"]["bindings"].append({"role": "roles/owner", "members": ["user:other@example.invalid"]})
        def creation(data):
            data["key_creation_policy"]["spec"]["rules"][0]["enforce"] = False
        def upload(data):
            data["key_upload_policy"]["spec"]["rules"][0]["enforce"] = False
        def sdk(data):
            data["project_policy"]["bindings"].append({"role": "roles/iam.serviceAccountTokenCreator", "members": [f"serviceAccount:firebase-adminsdk-abc@{data['project']}.iam.gserviceaccount.com"]})
            data["role_definitions"].append({"name": "roles/iam.serviceAccountTokenCreator", "includedPermissions": ["iam.serviceAccounts.getAccessToken"]})
        def conditional_source(data):
            scope = "projects/" + data["project"]
            data["source_policies"] = {scope: [{
                "name": scope + "/policies/iam.disableServiceAccountKeyUpload",
                "spec": {"rules": [{"enforce": True, "condition": {"expression": "true"}}]},
            }]}
        def project_role_drift(data):
            next(role for role in data["role_definitions"] if role["name"] == "roles/run.admin")["includedPermissions"].append("iam.serviceAccounts.actAs")
        def wif_role_drift(data):
            next(role for role in data["role_definitions"] if role["name"] == "roles/iam.workloadIdentityUser")["includedPermissions"].append("iam.serviceAccounts.signBlob")
        cases = (role, provider, other_owner, creation, upload, sdk, conditional_source, project_role_drift, wif_role_drift)
        for mutate in cases:
            with self.subTest(case=mutate.__name__):
                with tempfile.TemporaryDirectory() as directory:
                    self.rail = FakeRail(directory)
                    mutate(self.rail.data)
                    self.rail.save()
                    result = self.rail.run()
                    self.assertNotEqual(result.returncode, 0)
                    self.assertTrue(all(c[:3] == ["gcloud", "services", "enable"] for c in writes(self.rail.calls())))
                    self.assertTrue(any(c[:3] == ["gcloud", "services", "enable"] for c in self.rail.calls()))
                    self.assertFalse(any(c[0] == "curl" and any("firebase.googleapis.com/v1beta1/projects/" in x for x in c) for c in self.rail.calls()))
                    self.assert_no_owner_disclosure(result)

    def test_unbound_planned_roles_are_checked_before_any_grant(self):
        for role_name, permission in (("roles/run.admin", "iam.serviceAccounts.actAs"),
                                      ("roles/iam.workloadIdentityUser", "iam.serviceAccounts.signBlob")):
            with self.subTest(role=role_name), tempfile.TemporaryDirectory() as directory:
                self.rail = FakeRail(directory)
                data = self.rail.data
                owner = [b for b in data["project_policy"]["bindings"] if b["role"] == "roles/owner"]
                data["project_policy"] = {"bindings": owner}
                data["ancestors"][0]["policy"] = data["project_policy"]
                data["secret_policy"] = {"bindings": []}
                data["bucket_policy"] = {"bindings": []}
                for email in data["account_policies"]:
                    data["account_policies"][email] = {"bindings": []}
                next(r for r in data["role_definitions"] if r["name"] == role_name)["includedPermissions"].append(permission)
                self.rail.save()
                result = self.rail.run()
                self.assertNotEqual(result.returncode, 0)
                self.assertTrue(all(c[:3] == ["gcloud", "services", "enable"] for c in writes(self.rail.calls())))
                self.assertTrue(any(c[:3] == ["gcloud", "services", "enable"] for c in self.rail.calls()))

    def test_preflight_accepts_absence_but_not_inaccessible_inventories(self):
        data = self.rail.data
        owner = [b for b in data["project_policy"]["bindings"] if b["role"] == "roles/owner"]
        data["project_policy"] = {"bindings": owner}
        data["ancestors"][0]["policy"] = data["project_policy"]
        data["bucket_policy"] = {"bindings": []}
        self.rail.save()
        result = self.rail.trust("preflight", FAKE_EMPTY="1")
        self.assertEqual(result.returncode, 0, result.stderr)
        for command in ("iam service-accounts list", "iam roles list", "secrets list", "iam workload-identity-pools list"):
            with self.subTest(command=command):
                result = self.rail.trust("preflight", FAKE_EMPTY="1", FAKE_FAIL_LIST=command)
                self.assertNotEqual(result.returncode, 0)

    def test_first_preflight_precedes_firebase_initialization(self):
        result = self.rail.run(FAKE_FIREBASE_404="1")
        self.assertEqual(result.returncode, 0, result.stderr)
        calls = self.rail.calls()
        providers = [i for i, c in enumerate(calls) if c[:5] == ["gcloud", "iam", "workload-identity-pools", "providers", "describe"]]
        posts = [i for i, c in enumerate(calls) if c[0] == "curl" and "--request" in c and c[c.index("--request") + 1] == "POST"]
        self.assertGreaterEqual(len(providers), 2)
        self.assertEqual(len(posts), 1)
        self.assertLess(providers[0], posts[0])
        self.assertLess(posts[0], providers[1])

    def test_policy_inventory_is_paginated_and_fails_closed(self):
        scope = "projects/" + self.rail.data["project"]
        self.rail.data["source_policies"] = {scope: [
            {"name": scope + "/policies/example.unrelated", "spec": {"rules": [{"enforce": True}]}},
            {"name": scope + "/policies/iam.disableServiceAccountKeyCreation",
             "spec": {"rules": [{"enforce": True, "condition": {"expression": "true"}}]}},
        ]}
        self.rail.save()
        result = self.rail.trust(FAKE_PAGINATION="1")
        self.assertNotEqual(result.returncode, 0)
        requests = [c for c in self.rail.calls() if c[0] == "curl" and any("orgpolicy.googleapis.com" in x for x in c)]
        self.assertEqual(len(requests), 2)
        self.assertTrue(any("pageToken=second-page" in c for c in requests))
        self.assertNotEqual(self.rail.trust(FAKE_POLICY_PAGE_ERROR="1").returncode, 0)

    def test_collects_all_account_and_ancestor_policy_scopes(self):
        data = self.rail.data
        fixtures.add_ancestor_chain(data)
        email = "unrelated@" + data["project"] + ".iam.gserviceaccount.com"
        data["accounts"].append({"email": email})
        data["account_policies"][email] = {"bindings": []}
        data["keys"][email] = []
        self.rail.save()
        result = self.rail.trust()
        self.assertEqual(result.returncode, 0, result.stderr)
        calls = self.rail.calls()
        self.assertTrue(any(c[:4] == ["gcloud", "iam", "service-accounts", "get-iam-policy"] and c[4] == email for c in calls))
        self.assertTrue(any(c[:5] == ["gcloud", "iam", "service-accounts", "keys", "list"] and "--iam-account=" + email in c for c in calls))
        urls = {arg for c in calls if c[0] == "curl" for arg in c if arg.startswith("https://orgpolicy.googleapis.com/")}
        for scope in (f"projects/{data['project']}", "folders/11", "organizations/22"):
            self.assertIn("https://orgpolicy.googleapis.com/v2/" + scope + "/policies", urls)
        data["account_policies"][email] = {"bindings": [{"role": "roles/iam.serviceAccountUser", "members": ["allUsers"]}]}
        self.rail.save()
        self.assertNotEqual(self.rail.trust().returncode, 0)
        data["account_policies"][email] = {"bindings": [{"role": "roles/iam.serviceAccountUser", "members": ["user:other@example.invalid"]}]}
        self.rail.save()
        self.assertNotEqual(self.rail.trust().returncode, 0)

    def test_exact_provider_precedes_grants_wif_and_variables_are_last(self):
        result = self.rail.run()
        self.assertEqual(result.returncode, 0, result.stderr)
        calls = self.rail.calls()
        provider_reads = [i for i, c in enumerate(calls) if c[:5] == ["gcloud", "iam", "workload-identity-pools", "providers", "describe"]]
        grants = [i for i, c in enumerate(calls) if "add-iam-policy-binding" in c]
        wif = [i for i in grants if "--role=roles/iam.workloadIdentityUser" in calls[i]]
        variables = [i for i, c in enumerate(calls) if c[:3] == ["gh", "variable", "set"]]
        self.assertGreaterEqual(len(provider_reads), 2)
        firebase_read = next(i for i, c in enumerate(calls) if c[0] == "curl" and any("firebase.googleapis.com/v1beta1/projects/" in x for x in c))
        self.assertLess(provider_reads[0], firebase_read)
        self.assertLess(firebase_read, provider_reads[1])
        self.assertLess(provider_reads[1], grants[0])
        self.assertEqual(len(wif), 3)
        self.assertGreater(min(wif), max(i for i in grants if i not in wif))
        self.assertEqual(len(variables), 4)
        self.assertEqual(sum(c[:3] == ["gh", "secret", "set"] for c in calls), 1)
        self.assertGreater(min(variables), max(wif))
        self.assertFalse(any("update-oidc" in c or c[:4] == ["gcloud", "iam", "roles", "update"] for c in calls))
        self.assert_no_owner_disclosure(result)

        def grant(call):
            role = next(x.removeprefix("--role=") for x in call if x.startswith("--role="))
            member = next(x.removeprefix("--member=") for x in call if x.startswith("--member="))
            raw = next(x.removeprefix("--condition=") for x in call if x.startswith("--condition="))
            if raw == "None":
                condition = None
            else:
                expression, title = raw.removeprefix("expression=").split(",title=", 1)
                condition = (title, expression)
            return role, member, condition

        def entries(policy):
            return {
                (binding["role"], member,
                 (binding["condition"]["title"], binding["condition"]["expression"]) if "condition" in binding else None)
                for binding in policy["bindings"] for member in binding["members"]
            }

        project_grants = [c for c in calls if c[:3] == ["gcloud", "projects", "add-iam-policy-binding"]]
        bucket_grants = [c for c in calls if c[:4] == ["gcloud", "storage", "buckets", "add-iam-policy-binding"]]
        secret_grants = [c for c in calls if c[:3] == ["gcloud", "secrets", "add-iam-policy-binding"]]
        account_grants = [c for c in calls if c[:4] == ["gcloud", "iam", "service-accounts", "add-iam-policy-binding"]]
        self.assertEqual({grant(c) for c in project_grants}, fixtures.trust.expected_project_bindings(self.rail.data["project"]))
        self.assertEqual({grant(c) for c in bucket_grants}, fixtures.trust.expected_bucket_bindings(self.rail.data["project"], self.rail.data["bucket"]))
        self.assertEqual({grant(c) for c in secret_grants}, entries(self.rail.data["secret_policy"]))
        for email, policy in self.rail.data["account_policies"].items():
            self.assertEqual({grant(c) for c in account_grants if c[4] == email}, entries(policy))

    def test_owner_secret_is_create_only_by_policy(self):
        (self.rail.directory / "secrets.json").write_text(json.dumps([
            {"name": "METRICS_OWNER_PRINCIPAL_SHA256"},
        ]))
        result = self.rail.run()
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(writes(self.rail.calls()), [])
        self.assertIn("separate authorization", result.stderr)
        self.assert_no_owner_disclosure(result)

        with tempfile.TemporaryDirectory() as directory:
            self.rail = FakeRail(directory)
            result = self.rail.run(FAKE_SECRET_LIST_ERROR="1")
            self.assertNotEqual(result.returncode, 0)
            self.assertEqual(writes(self.rail.calls()), [])
        with tempfile.TemporaryDirectory() as directory:
            self.rail = FakeRail(directory)
            result = self.rail.run(FAKE_SECRET_RACE="1")
            self.assertNotEqual(result.returncode, 0)
            self.assertFalse(any(c[:3] == ["gh", "secret", "set"] for c in self.rail.calls()))
            self.assertFalse(any(c[:3] == ["gh", "variable", "set"] for c in self.rail.calls()))

    def test_standalone_verify_checks_secret_presence_not_value(self):
        result = self.rail.run()
        self.assertEqual(result.returncode, 0, result.stderr)
        previous_writes = writes(self.rail.calls())
        verify = self.rail.run("verify")
        self.assertEqual(verify.returncode, 0, verify.stderr)
        self.assertIn("cannot be read back or compared", verify.stdout)
        self.assertEqual(writes(self.rail.calls()), previous_writes)
        self.assert_no_owner_disclosure(verify)
        (self.rail.directory / "secrets.json").write_text("[]")
        self.assertNotEqual(self.rail.run("verify").returncode, 0)

    def test_foreign_or_unknown_bucket_stops_before_writes(self):
        for number in ("999999999999", None, True):
            with self.subTest(number=number), tempfile.TemporaryDirectory() as directory:
                self.rail = FakeRail(directory)
                self.rail.data["bucket_metadata"]["projectNumber"] = number
                self.rail.save()
                result = self.rail.run()
                self.assertNotEqual(result.returncode, 0)
                self.assertEqual(writes(self.rail.calls()), [])
                for mode in ("gcp", "preflight"):
                    self.assertNotEqual(self.rail.trust(mode).returncode, 0)
                self.assert_no_owner_disclosure(result)

    def test_storage_inventories_require_all_pages(self):
        for field, item in (("managed_folders", {"name": "collector/"}),
                            ("hmac_keys", {"accessId": "GOOG1X", "state": "INACTIVE",
                                           "serviceAccountEmail": "keyholder@example.invalid"})):
            with self.subTest(field=field), tempfile.TemporaryDirectory() as directory:
                self.rail = FakeRail(directory)
                self.rail.data[field] = [item]
                if field == "managed_folders":
                    self.rail.data["folder_policies"] = {"collector/": {"bindings": []}}
                self.rail.save()
                result = self.rail.trust(FAKE_PAGINATION="1")
                self.assertNotEqual(result.returncode, 0)
                suffix = "managedFolders" if field == "managed_folders" else "hmacKeys"
                requests = [c for c in self.rail.calls() if c[0] == "curl" and any(x.endswith("/" + suffix) for x in c)]
                self.assertEqual(len(requests), 2)
                self.assertTrue(any("pageToken=second-page" in c for c in requests))
                self.assertFalse(any("pageToken=" in x for x in requests[0]))
            with tempfile.TemporaryDirectory() as directory:
                self.rail = FakeRail(directory)
                self.assertNotEqual(self.rail.trust(FAKE_STORAGE_LIST_ERROR=field).returncode, 0)
        for malformed in ("items", "token", "repeated-token", "kind", "missing-kind"):
            with self.subTest(malformed=malformed), tempfile.TemporaryDirectory() as directory:
                self.rail = FakeRail(directory)
                self.assertNotEqual(self.rail.trust(FAKE_STORAGE_MALFORMED=malformed).returncode, 0)

    def test_owner_report_names_unauthorized_state_writers_ci_does_not(self):
        member = "group:state-writers@example.invalid"
        self.rail.data["bucket_policy"]["bindings"].append({
            "role": "roles/storage.legacyBucketOwner", "members": [member],
        })
        self.rail.save()
        ci = self.rail.trust()
        self.assertNotEqual(ci.returncode, 0)
        self.assertNotIn(member, ci.stdout + ci.stderr)
        owner = self.rail.run()
        self.assertNotEqual(owner.returncode, 0)
        self.assertIn(member, owner.stdout + owner.stderr)
        self.assertIn(f'principal: "{member}"', owner.stderr)
        self.assertIn("<pinned owner>", owner.stdout)
        self.assertTrue(all(c[:3] == ["gcloud", "services", "enable"] for c in writes(self.rail.calls())))
        self.assert_no_owner_disclosure(owner)

    def test_owner_report_names_inherited_state_writer_ci_does_not(self):
        member = "group:inherited-writers@example.invalid"
        data = self.rail.data
        fixtures.add_ancestor_chain(data)
        role = "organizations/22/roles/stateWriter"
        data["role_definitions"].append(fixtures.role(role, {"storage.objects.create"}))
        data["ancestors"][-1]["policy"]["bindings"].extend(
            fixtures.policy({(role, member, None)})["bindings"]
        )
        self.rail.save()
        ci = self.rail.trust()
        self.assertNotEqual(ci.returncode, 0)
        self.assertNotIn(member, ci.stdout + ci.stderr)
        owner = self.rail.run()
        self.assertNotEqual(owner.returncode, 0)
        self.assertIn(f'principal: "{member}"', owner.stderr)
        self.assert_no_owner_disclosure(owner)

    def test_bucket_and_planned_roles_are_described(self):
        result = self.rail.trust()
        self.assertEqual(result.returncode, 0, result.stderr)
        described = {c[4] for c in self.rail.calls() if c[:4] == ["gcloud", "iam", "roles", "describe"]}
        self.assertIn("roles/storage.objectUser", described)
        self.assertIn("roles/storage.legacyBucketOwner", described)

    def test_managed_folder_policy_report_and_missing_evidence(self):
        member = "group:folder-writers@example.invalid"
        data = self.rail.data
        data["managed_folders"] = [{"name": "collector/runtime/"}]
        data["folder_policies"] = {"collector/runtime/": {"bindings": [{
            "role": "roles/storage.legacyObjectOwner", "members": [member, fixtures.OWNER],
        }]}}
        self.rail.save()
        ci = self.rail.trust()
        self.assertNotEqual(ci.returncode, 0)
        self.assertNotIn(member, ci.stdout + ci.stderr)
        owner = self.rail.run()
        self.assertNotEqual(owner.returncode, 0)
        self.assertIn(member, owner.stdout)
        self.assertIn("principal:", owner.stderr)
        self.assertIn(member, owner.stderr)
        self.assertIn("<pinned owner>", owner.stderr)
        self.assertIn('"may_apply_to_state_prefix": true', owner.stdout)
        self.assert_no_owner_disclosure(owner)
        requests = [c for c in self.rail.calls() if c[0] == "curl" and any(x.endswith("/iam") for x in c)]
        self.assertTrue(requests)
        self.assertTrue(all("optionsRequestedPolicyVersion=3" in c for c in requests))
        self.assertTrue(any("collector%2Fruntime%2F/iam" in arg for c in requests for arg in c))
        for problem in ("1", "malformed"):
            with self.subTest(problem=problem), tempfile.TemporaryDirectory() as directory:
                self.rail = FakeRail(directory)
                self.rail.data["managed_folders"] = data["managed_folders"]
                self.rail.data["folder_policies"] = data["folder_policies"]
                self.rail.save()
                result = self.rail.run(FAKE_FOLDER_IAM_ERROR=problem)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn("inventory is incomplete", (result.stdout + result.stderr).lower())
                self.assertNotIn("State authority inventory", result.stdout)

    def test_owner_report_names_hmac_key_principal(self):
        self.rail.data["hmac_keys"] = [{"accessId": "GOOG1X", "state": "INACTIVE",
                                        "serviceAccountEmail": "keyholder@example.invalid"}]
        self.rail.save()
        ci = self.rail.trust()
        self.assertNotEqual(ci.returncode, 0)
        self.assertNotIn("keyholder@example.invalid", ci.stdout + ci.stderr)
        owner = self.rail.run()
        self.assertNotEqual(owner.returncode, 0)
        self.assertIn("serviceAccount:keyholder@example.invalid", owner.stdout)
        self.assertIn('principal: "serviceAccount:keyholder@example.invalid"', owner.stderr)
        self.assert_no_owner_disclosure(owner)


class PassesOwnerSetupTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.rail = FakeRail(self.tmp.name)
        data = fixtures.PassesTrustTest().configured()
        project, number = data["project"], data["number"]
        data["environment"], data["branches"] = fixtures.environment()
        data["passes_bucket_metadata"] = {
            "kind": "storage#bucket", "name": project + "-passes", "projectNumber": number,
            "location": "US-CENTRAL1", "storageClass": "STANDARD",
            "iamConfiguration": {"uniformBucketLevelAccess": {"enabled": True}, "publicAccessPrevention": "enforced"},
            "softDeletePolicy": {"retentionDurationSeconds": "0"},
            "lifecycle": {"rule": [
                {"action": {"type": "Delete"}, "condition": {"age": 1, "matchesPrefix": ["staging/"]}},
                {"action": {"type": "Delete"}, "condition": {"daysSinceCustomTime": 8, "matchesPrefix": ["verified/"]}},
            ]},
        }
        data["passes_bucket_policy"] = fixtures.policy({
            ("roles/storage.objectUser", f"serviceAccount:{fixtures.trust.account(project, 'passes-run')}", None),
        })
        self.rail.data = data
        self.rail.save()
        self.rail.variables([
            {"name": "METRICS_GCP_PROJECT", "value": project},
            {"name": "METRICS_GCP_PROJECT_NUMBER", "value": number},
            {"name": "METRICS_WIF_PROVIDER", "value": fixtures.trust.provider_name(number)},
            {"name": "METRICS_TF_STATE_BUCKET", "value": data["bucket"]},
            {"name": "STOOP_PASSES_PROVISIONED", "value": "true"},
        ])

    def test_print_has_all_writes_and_never_runs_them(self):
        result = self.rail.run("passes-print")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.rail.calls(), [])
        for value in ("stoop-metrics-passes-run", "--lifecycle-file=", "roles/storage.objectUser",
                      "roles/iam.serviceAccountTokenCreator", "roles/iam.serviceAccountUser",
                      "STOOP_PASSES_PROVISIONED"):
            self.assertIn(value, result.stdout)
        self.assertNotIn("gh secret", result.stdout)

    def test_verify_and_idempotent_apply(self):
        result = self.rail.run("passes-verify")
        self.assertEqual(result.returncode, 0, result.stderr)
        result = self.rail.run("passes-apply")
        self.assertEqual(result.returncode, 0, result.stderr)
        calls = self.rail.calls()
        self.assertFalse(any(c[:3] == ["gh", "secret", "set"] for c in calls))
        grants = [c for c in calls if "add-iam-policy-binding" in c]
        self.assertTrue(any("--role=roles/iam.serviceAccountTokenCreator" in c and
                            c[4] == fixtures.trust.account(self.rail.data["project"], "passes-run") for c in grants))

    def test_verify_rejects_unexpected_bucket_grant(self):
        self.rail.data["passes_bucket_policy"]["bindings"].append(
            {"role": "roles/storage.objectViewer", "members": ["allUsers"]})
        self.rail.save()
        result = self.rail.run("passes-verify")
        self.assertNotEqual(result.returncode, 0)


class ReportsOwnerSetupTest(unittest.TestCase):
    names = ["stoop-reports-app-key", "stoop-reports-oauth-secret", "stoop-reports-session-key"]

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.rail = FakeRail(self.tmp.name)
        data = self.rail.data
        self.rail.variables([
            {"name": "METRICS_GCP_PROJECT", "value": data["project"]},
            {"name": "METRICS_GCP_PROJECT_NUMBER", "value": data["number"]},
            {"name": "METRICS_WIF_PROVIDER", "value": fixtures.trust.provider_name(data["number"])},
            {"name": "METRICS_TF_STATE_BUCKET", "value": data["bucket"]},
        ])
        (self.rail.directory / "secrets.json").write_text(json.dumps([{"name": "METRICS_OWNER_PRINCIPAL_SHA256"}]))
        (self.rail.directory / "reports-complete.json").write_text(json.dumps(fixtures.HostedReportsTrustTest().candidate()))
        (self.rail.directory / "expected-owners").write_text("123,456")
        self.args = {"FAKE_REPORTS_VERSIONS": "1", "STOOP_REPORTS_GITHUB_APP_ID": "987",
                     "STOOP_REPORTS_GITHUB_CLIENT_ID": "Iv1.example"}

    def prepared(self):
        (self.rail.directory / "reports-containers.json").write_text(json.dumps(self.names))

    def test_print_and_two_stage_setup(self):
        printed = self.rail.run("reports-print")
        self.assertEqual(printed.returncode, 0, printed.stderr)
        self.assertEqual(self.rail.calls(), [])
        self.assertLess(printed.stdout.index("complete cloud trust"), printed.stdout.index("STOOP_REPORTS_PROVISIONED=true"))
        self.assertIn("repository_owner_id", printed.stdout)
        self.assertIn("on stdin", printed.stdout)
        self.assertIn("METRICS_REPORTS_OWNERS", printed.stdout)
        prepared = self.rail.run("reports-prepare")
        self.assertEqual(prepared.returncode, 0, prepared.stderr)
        self.assertEqual([c[3] for c in writes(self.rail.calls()) if c[:3] == ["gcloud", "secrets", "create"]], self.names)
        self.assertTrue(all(c[:3] == ["gcloud", "secrets", "create"] for c in writes(self.rail.calls())))
        applied = self.rail.run("reports-apply", input_text="123,456", **self.args)
        self.assertEqual(applied.returncode, 0, applied.stderr)
        operations = writes(self.rail.calls())
        github = [c for c in operations if c[0] == "gh"]
        self.assertEqual([c[3] for c in github], ["STOOP_REPORTS_GITHUB_APP_ID", "STOOP_REPORTS_GITHUB_CLIENT_ID",
                                                 "METRICS_REPORTS_OWNERS", "STOOP_REPORTS_PROVISIONED"])
        self.assertNotIn("123,456", applied.stdout + applied.stderr + json.dumps(self.rail.calls()))
        self.assertFalse(any(c[:4] in (["gcloud", "secrets", "versions", "access"],
                                      ["gcloud", "secrets", "versions", "add"])
                             for c in self.rail.calls()))
        verified = self.rail.run("reports-verify", FAKE_REPORTS_VERSIONS="1")
        self.assertEqual(verified.returncode, 0, verified.stderr)
        (self.rail.directory / "secrets.json").write_text(json.dumps([{"name": "METRICS_OWNER_PRINCIPAL_SHA256"}]))
        missing = self.rail.run("reports-verify", FAKE_REPORTS_VERSIONS="1")
        self.assertNotEqual(missing.returncode, 0)
        self.assertEqual(writes(self.rail.calls()), operations)

    def test_bitbucket_opt_in_is_idempotent_and_restricts_grants(self):
        self.prepared()
        applied = self.rail.run("reports-apply", input_text="123,456", **self.args)
        self.assertEqual(applied.returncode, 0, applied.stderr)
        before = len(self.rail.calls())
        printed = self.rail.run("reports-bitbucket-print")
        self.assertEqual(printed.returncode, 0, printed.stderr)
        self.assertEqual(len(self.rail.calls()), before)
        self.assertNotIn("REVIEW ONLY", printed.stdout)
        self.assertNotIn("owner-setup.sh apply ", printed.stdout)
        result = self.rail.run("reports-bitbucket-apply", FAKE_REPORTS_VERSIONS="1")
        self.assertEqual(result.returncode, 0, result.stderr)
        changes = writes(self.rail.calls()[before:])
        names = ["stoop-reports-bitbucket-secret", "stoop-reports-signing-key"]
        self.assertEqual([c[3] for c in changes if c[:3] == ["gcloud", "secrets", "create"]], names)
        grants = [c for c in changes if c[:3] == ["gcloud", "secrets", "add-iam-policy-binding"]]
        self.assertEqual([c[3] for c in grants], names)
        self.assertEqual(len(changes), 4)
        for grant in grants:
            self.assertIn("--member=serviceAccount:stoop-metrics-reports-run@" + self.rail.data["project"] + ".iam.gserviceaccount.com", grant)
            self.assertIn("--role=roles/secretmanager.secretAccessor", grant)
            self.assertIn("--condition=None", grant)
        before = len(self.rail.calls())
        result = self.rail.run("reports-bitbucket-apply", FAKE_REPORTS_VERSIONS="1")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(writes(self.rail.calls()[before:]), [])

    def test_bitbucket_conflict_refuses_all_writes(self):
        self.prepared()
        applied = self.rail.run("reports-apply", input_text="123,456", **self.args)
        self.assertEqual(applied.returncode, 0, applied.stderr)
        containers = self.names + ["stoop-reports-signing-key"]
        (self.rail.directory / "reports-containers.json").write_text(json.dumps(containers))
        data = json.loads((self.rail.directory / "data.json").read_text())
        data["reports_policies"]["stoop-reports-signing-key"] = {
            "bindings": [{"role": "roles/secretmanager.secretAccessor", "members": ["allUsers"]}]}
        (self.rail.directory / "data.json").write_text(json.dumps(data))
        before = len(self.rail.calls())
        result = self.rail.run("reports-bitbucket-apply", FAKE_REPORTS_VERSIONS="1")
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(writes(self.rail.calls()[before:]), [])

    def test_bitbucket_existing_version_refuses_without_writes(self):
        self.prepared()
        applied = self.rail.run("reports-apply", input_text="123,456", **self.args)
        self.assertEqual(applied.returncode, 0, applied.stderr)
        containers = self.names + ["stoop-reports-bitbucket-secret", "stoop-reports-signing-key"]
        (self.rail.directory / "reports-containers.json").write_text(json.dumps(containers))
        before = len(self.rail.calls())
        result = self.rail.run("reports-bitbucket-apply", FAKE_REPORTS_VERSIONS="1", FAKE_BITBUCKET_VERSIONS="1")
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(writes(self.rail.calls()[before:]), [])

    def test_collector_started_during_preflight(self):
        self.prepared()
        result = self.rail.run("reports-apply", input_text="123,456", **self.args,
                               FAKE_COLLECTOR_ACTIVE="during-preflight")
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(writes(self.rail.calls()), [])

    def apply_owners(self, owners):
        self.prepared()
        (self.rail.directory / "expected-owners").write_text(owners)
        applied = self.rail.run("reports-apply", input_text=owners + "\n", **self.args)
        self.assertEqual(applied.returncode, 0, applied.stderr)
        self.assertNotIn(owners, applied.stdout + applied.stderr + json.dumps(self.rail.calls()))

    def test_single_owner(self):
        self.apply_owners("9876543210123456")

    def test_maximum_owner_line(self):
        self.apply_owners(",".join(str(10**15 + i) for i in range(100)))

    def test_missing_version_refuses_without_writes(self):
        self.prepared()
        result = self.rail.run("reports-apply", input_text="123,456", **self.args,
                               FAKE_REPORTS_MISSING_VERSION=self.names[0])
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(writes(self.rail.calls()), [])

    def test_existing_secret_grant_refuses_without_writes(self):
        self.prepared()
        self.rail.data["reports_policies"] = {self.names[0]: {
            "bindings": [{"role": "roles/secretmanager.secretAccessor", "members": ["allUsers"]}]}}
        self.rail.save()
        result = self.rail.run("reports-apply", input_text="123,456", **self.args)
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(writes(self.rail.calls()), [])

    def test_active_collector_refuses_without_writes(self):
        self.prepared()
        result = self.rail.run("reports-apply", input_text="123,456", **self.args, FAKE_COLLECTOR_ACTIVE="1")
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(writes(self.rail.calls()), [])

    def test_invalid_ids_refuse_without_writes(self):
        self.prepared()
        for ids in ("", "\n", "0", "01", "1,0", "1,01", "-1", "1, 2", "1\t", "1,", ",2",
                    "1,,2", "123,123", "1,2,1", "123,456\n789", "123\n\n", "123\r\n",
                    "1\x002", "1" * 17, ",".join(map(str, range(1, 102)))):
            with self.subTest(ids=ids):
                result = self.rail.run("reports-apply", input_text=ids, **self.args)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn("GitHub owner account IDs on stdin", result.stderr)
        self.assertEqual(writes(self.rail.calls()), [])

    def test_trust_failure_precedes_github_writes(self):
        self.prepared()
        result = self.rail.run("reports-apply", input_text="123,456", **self.args, FAKE_REPORTS_TRUST_FAIL="1")
        self.assertNotEqual(result.returncode, 0)
        self.assertTrue(any(c[:3] == ["gcloud", "iam", "service-accounts"] and "create" in c for c in writes(self.rail.calls())))
        self.assertFalse(any(c[0] == "gh" for c in writes(self.rail.calls())))

    def test_existing_secret_requires_explicit_resume(self):
        self.prepared()
        (self.rail.directory / "secrets.json").write_text(json.dumps([
            {"name": "METRICS_OWNER_PRINCIPAL_SHA256"}, {"name": "METRICS_REPORTS_OWNERS"}]))
        result = self.rail.run("reports-apply", input_text="123,456", **self.args)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("STOOP_REPORTS_RESUME_SECRET=confirmed", result.stderr)
        self.assertEqual(writes(self.rail.calls()), [])
        resumed = self.rail.run("reports-apply", input_text="123,456", **self.args,
                                STOOP_REPORTS_RESUME_SECRET="confirmed")
        self.assertEqual(resumed.returncode, 0, resumed.stderr)
        self.assertNotIn("123,456", resumed.stdout + resumed.stderr + json.dumps(self.rail.calls()))

    def test_partial_cloud_state_refused(self):
        self.prepared()
        self.rail.data["accounts"].append({"email": f"stoop-metrics-reports-run@{self.rail.data['project']}.iam.gserviceaccount.com"})
        self.rail.save()
        result = self.rail.run("reports-apply", input_text="123,456", **self.args)
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(writes(self.rail.calls()), [])

    def test_provisioned_refuses_apply(self):
        self.prepared()
        variables = json.loads((self.rail.directory / "variables.json").read_text())
        variables.append({"name": "STOOP_REPORTS_PROVISIONED", "value": "true"})
        self.rail.variables(variables)
        result = self.rail.run("reports-apply", input_text="123,456", **self.args)
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(writes(self.rail.calls()), [])


if __name__ == "__main__":
    unittest.main()
