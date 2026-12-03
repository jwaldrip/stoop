import copy
import importlib.util
import json
import os
import pathlib
import shlex
import subprocess
import tempfile
import unittest
from unittest import mock


HERE = pathlib.Path(__file__).parent
spec = importlib.util.spec_from_file_location("check_trust", HERE / "check-trust.py")
trust = importlib.util.module_from_spec(spec)
spec.loader.exec_module(trust)
P = "stoop-metrics"
N = "423865385875"
B = "collector-state-test"


def policy(entries):
    bindings = []
    for role, member, condition in sorted(entries, key=str):
        binding = {"role": role, "members": [member]}
        if condition is not None:
            binding["condition"] = {"title": condition[0], "expression": condition[1]}
        bindings.append(binding)
    return {"bindings": bindings}


def environment():
    return {
        "name": "production", "can_admins_bypass": False,
        "deployment_branch_policy": {"protected_branches": False, "custom_branch_policies": True},
        "protection_rules": [{"type": "required_reviewers", "prevent_self_review": False,
                              "reviewers": [{"type": "User", "reviewer": {"id": 43164}}]},
                             {"type": "branch_policy"}],
    }, {"total_count": 1, "branch_policies": [{"name": "main", "type": "branch"}]}


def fixture():
    pool = {"name": trust.pool_name(N), "state": "ACTIVE"}
    provider = {"name": trust.provider_name(N), "state": "ACTIVE", "oidc": {"issuerUri": trust.ISSUER},
                "attributeMapping": dict(trust.ATTRIBUTE_MAPPING), "attributeCondition": trust.ATTRIBUTE_CONDITION}
    accounts = {}
    for ident in ("apply", "plan"):
        principal = f"principalSet://iam.googleapis.com/{trust.pool_name(N)}/attribute.stoop_identity/{ident}"
        accounts[ident] = policy({("roles/iam.workloadIdentityUser", principal, None)})
    accounts["run"] = policy({("roles/iam.serviceAccountUser", f"serviceAccount:{trust.account(P, 'apply')}", None)})
    secret = policy({("roles/secretmanager.secretVersionAdder", f"serviceAccount:{trust.account(P, 'apply')}", None),
                     ("roles/secretmanager.viewer", f"serviceAccount:{trust.account(P, 'apply')}", None),
                     ("roles/secretmanager.secretAccessor", f"serviceAccount:{trust.account(P, 'run')}", None)})
    listing = [{"email": trust.account(P, ident)} for ident in ("apply", "plan", "run")]
    return {"project": P, "number": N, "pool": pool, "providers": [copy.deepcopy(provider)], "provider": provider,
            "account_policies": accounts, "project_policy": policy(trust.expected_project_bindings(P)),
            "secret_policy": secret, "accounts": listing, "keys": {x["email"]: [] for x in listing},
            "bucket": B, "bucket_policy": policy(trust.expected_bucket_bindings(P, B))}


class EnvironmentTest(unittest.TestCase):
    def test_accepted(self):
        for name in ("production", "production-bootstrap"):
            with self.subTest(name=name):
                env, branches = environment()
                env["name"] = name
                trust.check_environment(env, branches)

    def test_rejections(self):
        def set_rule(env, value): env["protection_rules"][0].update(value)
        cases = {
            "environment name": lambda e, p: e.update(name="staging"),
            "bypass enabled": lambda e, p: e.update(can_admins_bypass=True),
            "bypass missing": lambda e, p: e.pop("can_admins_bypass"),
            "all branches": lambda e, p: e.update(deployment_branch_policy=None),
            "protected branches": lambda e, p: e["deployment_branch_policy"].update(protected_branches=True),
            "reviewer missing": lambda e, p: set_rule(e, {"reviewers": []}),
            "reviewer wrong": lambda e, p: e["protection_rules"][0]["reviewers"][0]["reviewer"].update(id=1),
            "reviewer team": lambda e, p: e["protection_rules"][0]["reviewers"][0].update(type="Team"),
            "second reviewer": lambda e, p: e["protection_rules"][0]["reviewers"].append({"type": "User", "reviewer": {"id": 9}}),
            "self-review disallowed": lambda e, p: set_rule(e, {"prevent_self_review": True}),
            "self-review missing": lambda e, p: e["protection_rules"][0].pop("prevent_self_review"),
            "extra rule": lambda e, p: e["protection_rules"].append({"type": "deployment_protection_rule"}),
            "delay": lambda e, p: e["protection_rules"].append({"type": "wait_timer", "wait_timer": 1}),
            "second branch": lambda e, p: p.update(total_count=2, branch_policies=p["branch_policies"] + [{"name": "dev", "type": "branch"}]),
            "pagination": lambda e, p: p.update(total_count=2),
            "tag named main": lambda e, p: p["branch_policies"][0].update(type="tag"),
            "wrong branch": lambda e, p: p["branch_policies"][0].update(name="*"),
        }
        for label, mutate in cases.items():
            with self.subTest(label=label):
                env, policies = environment()
                mutate(env, policies)
                with self.assertRaises(trust.Invalid):
                    trust.check_environment(env, policies)

    def test_cli_rejects_unsafe_readback(self):
        env, branches = environment()
        env["can_admins_bypass"] = True
        with tempfile.TemporaryDirectory() as temp:
            a, b = pathlib.Path(temp) / "env.json", pathlib.Path(temp) / "branches.json"
            a.write_text(json.dumps(env)); b.write_text(json.dumps(branches))
            result = subprocess.run(["python3", str(HERE / "check-trust.py"), "environment", str(a), str(b)],
                                    text=True, capture_output=True)
            self.assertEqual(result.returncode, 1)
            self.assertIn("fail: environment must prohibit admin bypass", result.stderr)


class GcpTrustTest(unittest.TestCase):
    def test_accepted(self):
        trust.check_gcp(**fixture())

    def test_plan_role_contains_required_metadata_permissions(self):
        required = {"datastore.databases.getMetadata", "datastore.indexes.get",
                    "datastore.indexes.list", "datastore.schemas.get", "datastore.schemas.list"}
        self.assertTrue(required <= trust.PROOF_PERMISSIONS)
        self.assertTrue({"datastore.entities.get", "datastore.entities.list"}.isdisjoint(trust.PROOF_PERMISSIONS))
        self.assertIn("roles/firebasehosting.viewer", trust.PROJECT_ROLES["plan"])
        role = {"name": f"projects/{P}/roles/stoopMetricsProofReader",
                "stage": "GA", "includedPermissions": sorted(trust.PROOF_PERMISSIONS)}
        trust.check_proof_role(P, role)
        for permission in required:
            with self.subTest(permission=permission):
                incomplete = copy.deepcopy(role)
                incomplete["includedPermissions"].remove(permission)
                with self.assertRaises(trust.Invalid):
                    trust.check_proof_role(P, incomplete)
        data = fixture()
        data["project_policy"]["bindings"] = [
            b for b in data["project_policy"]["bindings"] if b["role"] != "roles/firebasehosting.viewer"
        ]
        with self.assertRaises(trust.Invalid):
            trust.check_gcp(**data)

    def test_rejections(self):
        def add_binding(f, where, role, member, condition=None):
            f[where]["bindings"].append(policy({(role, member, condition)})["bindings"][0])
        cases = {
            "pool inactive": lambda f: f["pool"].update(state="DELETED"),
            "pool disabled": lambda f: f["pool"].update(disabled=True),
            "pool name": lambda f: f["pool"].update(name="wrong"),
            "empty provider inventory": lambda f: f.update(providers=[]),
            "extra provider": lambda f: f["providers"].append({"name": "foreign", "state": "ACTIVE"}),
            "deleted extra provider": lambda f: f["providers"].append({"name": "foreign", "state": "DELETED"}),
            "provider disabled": lambda f: f["provider"].update(disabled=True),
            "provider inactive": lambda f: f["provider"].update(state="DELETED"),
            "provider issuer": lambda f: f["provider"]["oidc"].update(issuerUri="https://attacker.invalid"),
            "custom audience": lambda f: f["provider"]["oidc"].update(allowedAudiences=["https://metrics.stoop.build"]),
            "custom signing keys": lambda f: f["provider"]["oidc"].update(jwksJson="{\"keys\":[]}"),
            "subject mapping": lambda f: f["provider"]["attributeMapping"].update({"google.subject": "assertion.repository"}),
            "identity mapping": lambda f: f["provider"]["attributeMapping"].update({"attribute.stoop_identity": "'bootstrap'"}),
            "extra mapping": lambda f: f["provider"]["attributeMapping"].update({"attribute.extra": "assertion.actor"}),
            "claim condition": lambda f: f["provider"].update(attributeCondition="true"),
            "plan impersonates apply": lambda f: f["account_policies"]["apply"]["bindings"][0]["members"].__setitem__(0, f"principalSet://iam.googleapis.com/{trust.pool_name(N)}/attribute.stoop_identity/plan"),
            "apply account extra member": lambda f: f["account_policies"]["apply"]["bindings"][0]["members"].append("user:unknown@example.invalid"),
            "runtime project actAs": lambda f: f["account_policies"]["run"]["bindings"].append({"role": "roles/iam.serviceAccountUser", "members": ["allUsers"]}),
            "missing account policy": lambda f: f["account_policies"].pop("plan"),
            "extra project grant": lambda f: add_binding(f, "project_policy", "roles/owner", f"serviceAccount:{trust.account(P, 'apply')}"),
            "unconditioned datastore": lambda f: add_binding(f, "project_policy", "roles/datastore.user", f"serviceAccount:{trust.account(P, 'run')}"),
            "condition wrong database": lambda f: add_binding(f, "project_policy", "roles/datastore.user", f"serviceAccount:{trust.account(P, 'run')}", ("stoop-metrics-collector-database", "true")),
            "pool project grant": lambda f: add_binding(f, "project_policy", "roles/viewer", f"principalSet://iam.googleapis.com/{trust.pool_name(N)}/*"),
            "public project": lambda f: add_binding(f, "project_policy", "roles/viewer", "allUsers"),
            "authenticated project": lambda f: add_binding(f, "project_policy", "roles/viewer", "allAuthenticatedUsers"),
            "other local service account": lambda f: add_binding(f, "project_policy", "roles/editor", f"serviceAccount:other@{P}.iam.gserviceaccount.com"),
            "compute default": lambda f: add_binding(f, "project_policy", "roles/editor", f"serviceAccount:{N}-compute@developer.gserviceaccount.com"),
            "app engine default": lambda f: add_binding(f, "project_policy", "roles/editor", f"serviceAccount:{P}@appspot.gserviceaccount.com"),
            "sdk extra grant": lambda f: add_binding(f, "project_policy", "roles/owner", f"serviceAccount:firebase-adminsdk-x@{P}.iam.gserviceaccount.com"),
            "apply secret access": lambda f: add_binding(f, "secret_policy", "roles/secretmanager.secretAccessor", f"serviceAccount:{trust.account(P, 'apply')}"),
            "secret public": lambda f: add_binding(f, "secret_policy", "roles/secretmanager.secretAccessor", "allUsers"),
            "missing key inventory": lambda f: f["keys"].pop(trust.account(P, "plan")),
            "unmanaged key": lambda f: f["keys"][trust.account(P, "plan")].append({"name": "key"}),
            "missing service account": lambda f: f["accounts"].pop(),
            "disabled account": lambda f: f["accounts"][0].update(disabled=True),
            "plan unscoped bucket access": lambda f: add_binding(f, "bucket_policy", "roles/storage.objectViewer", f"serviceAccount:{trust.account(P, 'plan')}"),
            "plan write access": lambda f: add_binding(f, "bucket_policy", "roles/storage.objectUser", f"serviceAccount:{trust.account(P, 'plan')}"),
            "legacy bucket access": lambda f: add_binding(f, "bucket_policy", "roles/storage.objectUser", f"serviceAccount:{trust.account(P, 'deploy')}"),
            "runtime bucket access": lambda f: add_binding(f, "bucket_policy", "roles/storage.objectViewer", f"serviceAccount:{trust.account(P, 'run')}"),
            "wrong state prefix": lambda f: add_binding(f, "bucket_policy", "roles/storage.objectUser", f"serviceAccount:{trust.account(P, 'apply')}", ("wide", "true")),
            "bucket public": lambda f: add_binding(f, "bucket_policy", "roles/storage.objectViewer", "allUsers"),
            "missing bucket policy": lambda f: f.update(bucket_policy=None),
        }
        for label, mutate in cases.items():
            with self.subTest(label=label):
                data = fixture()
                mutate(data)
                with self.assertRaises(trust.Invalid):
                    trust.check_gcp(**data)

    def test_every_oidc_claim_is_required(self):
        fragments = [
            "assertion.repository_id == '1461965814'",
            "assertion.repository_owner_id == '43164'",
            "assertion.event_name == 'push'",
            "assertion.ref == 'refs/heads/main'",
            f"assertion.workflow_ref == '{trust.CALLER}'",
            "attribute.stoop_identity != 'none'",
        ]
        for fragment in fragments:
            with self.subTest(fragment=fragment):
                data = fixture()
                self.assertIn(fragment, data["provider"]["attributeCondition"])
                data["provider"]["attributeCondition"] = data["provider"]["attributeCondition"].replace(fragment, "true")
                with self.assertRaisesRegex(trust.Invalid, "attribute condition"):
                    trust.check_gcp(**data)
        fragments = [
            f"{trust.IMMUTABLE_REPO}:environment:production-bootstrap",
            f"{trust.IMMUTABLE_REPO}:environment:production",
            f"{trust.IMMUTABLE_REPO}:ref:refs/heads/main",
            trust.DEPLOY,
        ]
        for fragment in fragments:
            with self.subTest(fragment=fragment):
                data = fixture()
                expression = data["provider"]["attributeMapping"]["attribute.stoop_identity"]
                self.assertIn(fragment, expression)
                data["provider"]["attributeMapping"]["attribute.stoop_identity"] = expression.replace(fragment, "wrong", 1)
                with self.assertRaisesRegex(trust.Invalid, "attribute mapping"):
                    trust.check_gcp(**data)

    def test_pregrant_iam_rejects_unexpected_existing_authority(self):
        data = fixture()
        for name in data["account_policies"]:
            data["account_policies"][name] = {"bindings": []}
        for name in ("project_policy", "secret_policy", "bucket_policy"):
            data[name] = {"bindings": []}
        def preflight():
            trust.check_iam(data["project"], data["number"], data["account_policies"], data["project_policy"],
                            data["secret_policy"], data["accounts"], data["keys"], data["bucket"],
                            data["bucket_policy"], complete=False)
        preflight()
        data["project_policy"]["bindings"].append({"role": "roles/owner",
                                                   "members": [f"serviceAccount:{trust.account(P, 'apply')}"]})
        with self.assertRaisesRegex(trust.Invalid, "project service account bindings"):
            preflight()

    def test_ancestors(self):
        own = {"type": "project", "id": P, "policy": {"bindings": []}}
        folder = {"type": "folder", "id": "10", "policy": {"bindings": []}}
        trust.check_ancestors(P, N, [own, folder])
        with self.assertRaises(trust.Invalid):
            trust.check_ancestors(P, N, [folder])
        folder["policy"] = policy({("roles/owner", f"serviceAccount:{trust.account(P, 'apply')}", None)})
        with self.assertRaises(trust.Invalid):
            trust.check_ancestors(P, N, [own, folder])


class OwnerPrintTest(unittest.TestCase):
    def test_print_never_calls_remote_clients_and_matches_identity_model(self):
        with tempfile.TemporaryDirectory() as temp:
            for program in ("gcloud", "gh", "curl"):
                fake = pathlib.Path(temp) / program
                fake.write_text("#!/bin/sh\necho invoked >> \"$CALLED\"\nexit 99\n")
                fake.chmod(0o755)
            marker = str(pathlib.Path(temp) / "called")
            env = dict(os.environ, PATH=temp, CALLED=marker)
            result = subprocess.run(["/bin/bash", str(HERE / "owner-setup.sh"), "print", P, N, B],
                                    env=env, text=True, capture_output=True)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertFalse(pathlib.Path(marker).exists())
            self.assertTrue(all(line.startswith("# ") for line in result.stdout.splitlines()))
            lines = [line[2:] for line in result.stdout.splitlines()]
            self.assertTrue(any(line.endswith(f" apply {P} {N} {B} ") for line in lines))
            self.assertTrue(any(line.startswith("gcloud services enable ") for line in lines))
            create = next(shlex.split(line) for line in lines if line.startswith("gcloud iam workload-identity-pools providers create-oidc "))
            mapping = next(x.split("=", 1)[1] for x in create if x.startswith("--attribute-mapping="))
            self.assertEqual(mapping, "^~^google.subject=assertion.sub~attribute.stoop_identity=" + trust.MAPPING_IDENTITY)
            condition = next(x.split("=", 1)[1] for x in create if x.startswith("--attribute-condition="))
            self.assertEqual(condition, trust.ATTRIBUTE_CONDITION)
            self.assertFalse(any(x.startswith("--allowed-audiences=") for x in create))
            project_grants = [shlex.split(line) for line in lines if line.startswith("gcloud projects add-iam-policy-binding ")]
            actual = set()
            for command in project_grants:
                args = dict(x[2:].split("=", 1) for x in command if x.startswith("--") and "=" in x)
                cond = None
                if args.get("condition") != "None":
                    fields = dict(pair.split("=", 1) for pair in args["condition"].split(","))
                    cond = (fields["title"], fields["expression"])
                actual.add((args["role"], args["member"], cond))
            self.assertEqual(actual, trust.expected_project_bindings(P))
            def grants(prefix, position):
                found = {}
                for line in lines:
                    if not line.startswith(prefix):
                        continue
                    command = shlex.split(line)
                    args = dict(x[2:].split("=", 1) for x in command if x.startswith("--") and "=" in x)
                    condition = None
                    if args.get("condition") != "None":
                        fields = dict(pair.split("=", 1) for pair in args["condition"].split(","))
                        condition = (fields["title"], fields["expression"])
                    found.setdefault(command[position], set()).add((args["role"], args["member"], condition))
                return found
            expected = fixture()
            sa_grants = grants("gcloud iam service-accounts add-iam-policy-binding ", 4)
            self.assertEqual(sa_grants, {
                trust.account(P, identity): trust.binding_entries(expected["account_policies"][identity], identity)
                for identity in ("apply", "plan", "run")
            })
            self.assertEqual(grants("gcloud secrets add-iam-policy-binding ", 3),
                             {"stoop-metrics-pkey": trust.binding_entries(expected["secret_policy"], "secret")})
            self.assertEqual(grants("gcloud storage buckets add-iam-policy-binding ", 4),
                             {f"gs://{B}": trust.expected_bucket_bindings(P, B)})
            self.assertIn("environments/production-bootstrap", result.stdout)
            self.assertIn("environments/production", result.stdout)
            for identity in ("apply", "plan"):
                self.assertIn(f"attribute.stoop_identity/{identity}", result.stdout)
            self.assertIn("can_admins_bypass", result.stdout)
            self.assertIn("43164", result.stdout)

    def test_shell_syntax(self):
        result = subprocess.run(["/bin/bash", "-n", str(HERE / "owner-setup.sh")], text=True, capture_output=True)
        self.assertEqual(result.returncode, 0, result.stderr)


if __name__ == "__main__":
    unittest.main()
