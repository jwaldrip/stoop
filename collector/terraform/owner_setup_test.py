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

name = Path(sys.argv[0]).name
args = sys.argv[1:]
dir = Path(os.environ["FAKE_DIR"])
data = json.loads((dir / "data.json").read_text())
with (dir / "calls.jsonl").open("a") as stream:
    stream.write(json.dumps([name] + args) + "\n")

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
    elif "--request" in args and args[args.index("--request") + 1] == "POST":
        (dir / "firebase-initialized").touch()
        output.write_text(json.dumps({"name": "operations/fake"}))
        print("200", end="")
    elif "/operations/" in url:
        output.write_text(json.dumps({"done": True, "response": {}}))
        print("200", end="")
    elif os.environ.get("FAKE_FIREBASE_404") == "1" and not (dir / "firebase-initialized").exists():
        output.write_text("{}")
        print("404", end="")
    else:
        output.write_text(json.dumps({"projectId": data["project"]}))
        print("200", end="")
    sys.exit(0)
if name == "gh":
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
elif args[:2] == ["projects", "get-iam-policy"]:
    emit(data["project_policy"])
elif args[:2] == ["projects", "get-ancestors-iam-policy"]:
    emit(data["ancestors"])
elif args[:2] == ["org-policies", "describe"]:
    emit(data["key_creation_policy"] if args[2].endswith("KeyCreation") else data["key_upload_policy"])
elif args[:3] == ["storage", "buckets", "describe"]:
    emit({"iamConfiguration": {"uniformBucketLevelAccess": {"enabled": True}, "publicAccessPrevention": "enforced"}, "versioning": {"enabled": True}})
elif args[:3] == ["storage", "buckets", "get-iam-policy"]:
    emit(data["bucket_policy"])
elif args[:3] == ["iam", "service-accounts", "list"]:
    emit([] if os.environ.get("FAKE_EMPTY") == "1" else data["accounts"])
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
    emit([] if os.environ.get("FAKE_EMPTY") == "1" else [{"name": "projects/" + data["number"] + "/secrets/stoop-metrics-pkey"}])
elif args[:2] == ["secrets", "describe"]:
    emit({"replication": {"automatic": {}}})
elif args[:2] == ["secrets", "get-iam-policy"]:
    emit(data["secret_policy"])
elif args[:3] == ["secrets", "versions", "list"]:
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

    def run(self, mode="apply", **overrides):
        return subprocess.run(["bash", str(HERE / "owner-setup.sh"), mode,
                               self.data["project"], self.data["number"], self.data["bucket"]],
                              cwd=ROOT, env=self.env | overrides, capture_output=True, text=True, timeout=60)

    def trust(self, mode="gcp", **overrides):
        return subprocess.run(["bash", str(ROOT / "collector/scripts/verify-cloud-trust.sh"), mode,
                               self.data["project"], self.data["number"], self.data["bucket"], self.data["owner_sha256"]],
                              cwd=ROOT, env=self.env | overrides, capture_output=True, text=True, timeout=30)


def writes(calls):
    verbs = {"add-iam-policy-binding", "remove-iam-policy-binding", "create", "create-oidc", "update", "update-oidc", "set-policy", "delete"}
    return [c for c in calls if c[0] == "gcloud" and (any(arg in verbs for arg in c[1:]) or c[1:3] == ["services", "enable"]) or
            c[:3] == ["gh", "variable", "set"] or (c[:2] == ["gh", "api"] and "--method" in c) or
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
        self.assertEqual(len(variables), 5)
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


if __name__ == "__main__":
    unittest.main()
