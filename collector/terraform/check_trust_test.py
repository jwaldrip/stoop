import copy
import hashlib
import importlib.util
import json
import pathlib
import subprocess
import tempfile
import unittest
import io
from contextlib import redirect_stdout


HERE = pathlib.Path(__file__).parent
spec = importlib.util.spec_from_file_location("check_trust", HERE / "check-trust.py")
trust = importlib.util.module_from_spec(spec)
spec.loader.exec_module(trust)
P = "stoop-metrics"
N = "423865385875"
B = "collector-state-test"
OWNER = "user:Owner@Example.invalid"
OWNER_HASH = hashlib.sha256(b"user:owner@example.invalid").hexdigest()

def policy(entries):
    bindings = []
    for role, member, condition in sorted(entries, key=str):
        binding = {"role": role, "members": [member]}
        if condition is not None:
            binding["condition"] = {"title": condition[0], "expression": condition[1]}
        bindings.append(binding)
    return {"bindings": bindings}

def folder_policy(name, entries):
    result = policy(entries)
    result.update(kind="storage#policy", resourceId=f"projects/_/buckets/{B}/managedFolders/{name}",
                  version=3, etag="fake-etag")
    return result


def environment():
    return {
        "name": "production", "can_admins_bypass": False,
        "deployment_branch_policy": {"protected_branches": False, "custom_branch_policies": True},
        "protection_rules": [{"type": "branch_policy"}],
    }, {"total_count": 1, "branch_policies": [{"name": "main", "type": "branch"}]}


def role(name, permissions):
    return {"name": name, "includedPermissions": sorted(permissions)}


def key_policy(constraint):
    return {"name": f"projects/{P}/policies/{constraint}", "spec": {"rules": [{"enforce": True}]}}


def fixture():
    pool = {"name": trust.pool_name(N), "state": "ACTIVE"}
    provider = {"name": trust.provider_name(N), "state": "ACTIVE", "oidc": {"issuerUri": trust.ISSUER},
                "attributeMapping": dict(trust.ATTRIBUTE_MAPPING), "attributeCondition": trust.ATTRIBUTE_CONDITION}
    accounts = {}
    for ident in trust.WIF_IDENTITIES:
        principal = f"principalSet://iam.googleapis.com/{trust.pool_name(N)}/attribute.stoop_identity/{ident}"
        accounts[trust.account(P, ident)] = policy({("roles/iam.workloadIdentityUser", principal, None)})
    accounts[trust.account(P, "run")] = policy({
        ("roles/iam.serviceAccountUser", f"serviceAccount:{trust.account(P, 'deploy-apply')}", None),
    })
    secret = policy({
        ("roles/secretmanager.secretVersionAdder", f"serviceAccount:{trust.account(P, 'bootstrap-apply')}", None),
        ("roles/secretmanager.viewer", f"serviceAccount:{trust.account(P, 'bootstrap-apply')}", None),
        ("roles/secretmanager.secretAccessor", f"serviceAccount:{trust.account(P, 'run')}", None),
    })
    project_policy = policy(trust.expected_project_bindings(P) | {("roles/owner", OWNER, None)})
    listing = [{"email": trust.account(P, ident)} for ident in trust.IDENTITIES]
    proof_name = f"projects/{P}/roles/stoopMetricsProofReader"
    role_permissions = {
        proof_name: trust.PROOF_PERMISSIONS,
        "roles/owner": {"resourcemanager.projects.setIamPolicy"},
        "roles/iam.workloadIdentityUser": {"iam.serviceAccounts.getAccessToken", "iam.serviceAccounts.getOpenIdToken"},
        "roles/iam.serviceAccountUser": {"iam.serviceAccounts.actAs"},
    }
    role_permissions.update({
        "roles/storage.legacyBucketReader": {"storage.buckets.get", "storage.objects.list"},
        "roles/storage.objectViewer": {"storage.objects.get", "storage.objects.list"},
        "roles/storage.objectUser": {"storage.objects.get", "storage.objects.list", "storage.objects.create",
                                     "storage.objects.delete", "storage.objects.update",
                                     "storage.multipartUploads.create", "storage.multipartUploads.abort"},
        "roles/storage.legacyBucketOwner": {"storage.buckets.get", "storage.buckets.update",
                                            "storage.buckets.setIamPolicy", "storage.objects.create",
                                            "storage.objects.delete"},
        "roles/storage.legacyObjectOwner": {"storage.objects.get", "storage.objects.create",
                                            "storage.objects.delete"},
        "roles/storage.legacyObjectReader": {"storage.objects.get", "storage.objects.list"},
    })
    role_names = {binding["role"] for binding in project_policy["bindings"]} | set(role_permissions)
    definitions = [role(name, role_permissions.get(name, set())) for name in sorted(role_names)]
    proof_role = {"name": proof_name, "stage": "GA", "includedPermissions": sorted(trust.PROOF_PERMISSIONS)}
    return {"project": P, "number": N, "owner_sha256": OWNER_HASH,
            "pool": pool, "providers": [copy.deepcopy(provider)], "provider": provider,
            "account_policies": accounts, "project_policy": project_policy,
            "ancestors": [{"type": "project", "id": P, "policy": project_policy}],
            "role_definitions": definitions, "proof_role": proof_role,
            "secret_policy": secret, "accounts": listing, "keys": {x["email"]: [] for x in listing},
            "key_creation_policy": key_policy("iam.disableServiceAccountKeyCreation"),
            "key_upload_policy": key_policy("iam.disableServiceAccountKeyUpload"),
            "key_policy_sources": [{"type": "project", "id": P, "policies": []}],
            "bucket": B,
            "bucket_metadata": {"kind": "storage#bucket", "name": B, "projectNumber": N,
                                "iamConfiguration": {"uniformBucketLevelAccess": {"enabled": True},
                                                     "publicAccessPrevention": "enforced"},
                                "versioning": {"enabled": True}},
            "managed_folders": [], "managed_folder_policies": [], "hmac_keys": [],
            "bucket_policy": policy(trust.expected_bucket_bindings(P, B) | {
                ("roles/storage.legacyBucketOwner", f"projectOwner:{P}", None),
                ("roles/storage.legacyBucketOwner", f"projectEditor:{P}", None),
                ("roles/storage.legacyBucketReader", f"projectViewer:{P}", None),
                ("roles/storage.legacyObjectOwner", f"projectOwner:{P}", None),
                ("roles/storage.legacyObjectOwner", f"projectEditor:{P}", None),
                ("roles/storage.legacyObjectReader", f"projectViewer:{P}", None),
            })}


def preflight_fixture():
    data = fixture()
    pool = data.pop("pool")
    data.update(roles_list=[{"name": f"projects/{P}/roles/stoopMetricsProofReader"}],
                secrets_list=[{"name": f"projects/{N}/secrets/stoop-metrics-pkey"}], pools=[pool])
    return data


def fresh_preflight_fixture():
    data = preflight_fixture()
    proof_name = f"projects/{P}/roles/stoopMetricsProofReader"
    definitions = [item for item in data["role_definitions"] if item["name"] != proof_name]
    data.update(accounts=[], account_policies={}, keys={}, roles_list=[], proof_role=None,
                secrets_list=[], secret_policy=None, pools=[], providers=None, provider=None,
                role_definitions=definitions, project_policy=policy({("roles/owner", OWNER, None)}),
                bucket_policy=policy(set()))
    data["ancestors"] = [{"type": "project", "id": P, "policy": data["project_policy"]}]
    return data


def add_project_binding(data, member, role_name="roles/iam.serviceAccountTokenCreator",
                        permissions=("iam.serviceAccounts.getAccessToken",), cond=None):
    if not any(item["name"] == role_name for item in data["role_definitions"]):
        data["role_definitions"].append(role(role_name, permissions))
    data["project_policy"]["bindings"].extend(policy({(role_name, member, cond)})["bindings"])


def add_ancestor_chain(data):
    role_name = "organizations/22/roles/stoopIamReader"
    data["role_definitions"].append(role(role_name, trust.ANCESTOR_READ_PERMISSIONS))
    data["ancestors"].extend([
        {"type": "folder", "id": "11", "policy": policy(set())},
        {"type": "organization", "id": "22", "policy": policy({
            (role_name, f"serviceAccount:{trust.account(P, 'plan')}", None),
        })},
    ])
    data["key_policy_sources"].extend([
        {"type": "folder", "id": "11", "policies": []},
        {"type": "organization", "id": "22", "policies": []},
    ])

def add_sdk_account(data):
    email = f"firebase-adminsdk-abc@{P}.iam.gserviceaccount.com"
    data["accounts"].append({"email": email})
    data["keys"][email] = []
    data["account_policies"][email] = policy(set())
    add_project_binding(data, f"serviceAccount:{email}", trust.SDK_ROLE, trust.SDK_STORAGE_AUTHORITY)
    return email


class EnvironmentTest(unittest.TestCase):
    def test_accepted(self):
        for name in ("production", "production-bootstrap"):
            with self.subTest(name=name):
                env, branches = environment()
                env["name"] = name
                trust.check_environment(env, branches)

    def test_rejections(self):
        owner_reviewer = {"type": "required_reviewers", "prevent_self_review": False,
                          "reviewers": [{"type": "User", "reviewer": {"id": 43164}}]}
        cases = {
            "environment name": lambda e, p: e.update(name="staging"),
            "bypass enabled": lambda e, p: e.update(can_admins_bypass=True),
            "bypass missing": lambda e, p: e.pop("can_admins_bypass"),
            "all branches": lambda e, p: e.update(deployment_branch_policy=None),
            "protected branches": lambda e, p: e["deployment_branch_policy"].update(protected_branches=True),
            "legacy owner reviewer": lambda e, p: e["protection_rules"].append(copy.deepcopy(owner_reviewer)),
            "other reviewer": lambda e, p: e["protection_rules"].append(
                {**copy.deepcopy(owner_reviewer), "reviewers": [{"type": "User", "reviewer": {"id": 1}}]}),
            "team reviewer": lambda e, p: e["protection_rules"].append(
                {**copy.deepcopy(owner_reviewer), "reviewers": [{"type": "Team", "reviewer": {"id": 1}}]}),
            "empty reviewer rule": lambda e, p: e["protection_rules"].append(
                {"type": "required_reviewers", "prevent_self_review": False, "reviewers": []}),
            "rules missing": lambda e, p: e.pop("protection_rules"),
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


class HostedReportsTrustTest(unittest.TestCase):
    def candidate(self):
        data = fixture()
        email = trust.account(P, trust.REPORTS_IDENTITY)
        data["accounts"].append({"email": email})
        data["keys"][email] = []
        data["account_policies"][email] = policy({
            ("roles/iam.serviceAccountUser", f"serviceAccount:{trust.account(P, 'deploy-apply')}", None),
        })
        project_policy = policy(trust.expected_project_bindings(P, include_reports=True) | {("roles/owner", OWNER, None)})
        data["project_policy"] = project_policy
        data["ancestors"][0]["policy"] = project_policy
        data["reports_provisioned"] = True
        data["reports_policies"] = {
            name: policy({("roles/secretmanager.secretAccessor", f"serviceAccount:{email}", None)})
            for name in trust.REPORTS_SECRETS
        }
        return data

    def test_exact_reports_identity_and_secret_grants(self):
        trust.check_gcp(**self.candidate())
        data = self.candidate()
        data["reports_provisioned"] = False
        with self.assertRaises(trust.Invalid):
            trust.check_gcp(**data)

    def test_rejects_cross_secret_and_ci_access(self):
        for identity in ("run", "deploy-apply", "plan"):
            with self.subTest(identity=identity):
                data = self.candidate()
                name = "stoop-reports-app-key"
                data["reports_policies"][name]["bindings"].append({
                    "role": "roles/secretmanager.secretAccessor",
                    "members": [f"serviceAccount:{trust.account(P, identity)}"],
                })
                with self.assertRaises(trust.Invalid):
                    trust.check_gcp(**data)
        data = self.candidate()
        data["secret_policy"]["bindings"].append({
            "role": "roles/secretmanager.secretAccessor",
            "members": [f"serviceAccount:{trust.account(P, trust.REPORTS_IDENTITY)}"],
        })
        with self.assertRaises(trust.Invalid):
            trust.check_gcp(**data)

    def test_rejects_unrelated_inherited_secret_access(self):
        data = self.candidate()
        data["project_policy"]["bindings"].append({
            "role": "roles/secretmanager.secretAccessor", "members": ["user:other@example.invalid"],
        })
        data["role_definitions"].append(role("roles/secretmanager.secretAccessor", {"secretmanager.versions.access"}))
        with self.assertRaises(trust.Invalid):
            trust.check_gcp(**data)

    def test_rejects_ci_project_role_that_can_read_secrets(self):
        data = self.candidate()
        role = next(item for item in data["role_definitions"] if item["name"] == "roles/run.admin")
        role["includedPermissions"].append("secretmanager.versions.access")
        with self.assertRaises(trust.Invalid):
            trust.check_gcp(**data)

    def test_rejects_broad_database_role_missing_secret_and_actas_drift(self):
        data = self.candidate()
        binding = next(b for b in data["project_policy"]["bindings"] if
                       f"serviceAccount:{trust.account(P, trust.REPORTS_IDENTITY)}" in b["members"])
        binding.pop("condition")
        with self.assertRaises(trust.Invalid):
            trust.check_gcp(**data)
        data = self.candidate()
        data["reports_policies"].pop("stoop-reports-app-key")
        with self.assertRaises(trust.Invalid):
            trust.check_gcp(**data)
        data = self.candidate()
        data["account_policies"][trust.account(P, trust.REPORTS_IDENTITY)] = policy(set())
        with self.assertRaises(trust.Invalid):
            trust.check_gcp(**data)


class GcpTrustTest(unittest.TestCase):
    def test_exact_project_roles_and_wif_mapping(self):
        self.assertEqual(trust.PROJECT_ROLES, {
            "bootstrap-apply": {
                "roles/artifactregistry.admin", "roles/datastore.owner", "roles/firebasehosting.admin",
                "roles/firebaserules.admin", "roles/logging.configWriter", "roles/serviceusage.serviceUsageConsumer",
            },
            "deploy-apply": {
                "roles/run.admin", "roles/cloudscheduler.admin", "roles/datastore.indexAdmin",
                "roles/artifactregistry.writer", "roles/firebasehosting.admin", "roles/serviceusage.serviceUsageConsumer",
            },
            "plan": {
                "roles/run.viewer", "roles/logging.viewer", "roles/firebaserules.viewer",
                "roles/iam.workloadIdentityPoolViewer", "roles/firebasehosting.viewer",
            },
        })
        self.assertEqual(trust.PROOF_PERMISSIONS, {
            "artifactregistry.repositories.get", "cloudscheduler.jobs.get",
            "datastore.databases.getMetadata", "datastore.indexes.get", "datastore.indexes.list",
            "datastore.schemas.get", "datastore.schemas.list", "firebase.projects.get",
            "iam.roles.get", "iam.serviceAccountKeys.list", "iam.serviceAccounts.getIamPolicy",
            "iam.serviceAccounts.list", "orgpolicy.policies.get", "orgpolicy.policies.list",
            "resourcemanager.projects.get", "resourcemanager.projects.getIamPolicy",
            "secretmanager.secrets.get", "secretmanager.secrets.getIamPolicy", "secretmanager.versions.get",
            "serviceusage.services.use", "storage.buckets.get", "storage.buckets.getIamPolicy",
            "storage.hmacKeys.list", "storage.managedFolders.getIamPolicy", "storage.managedFolders.list",
        })
        self.assertEqual(trust.MAPPING_IDENTITY,
                         "assertion.sub == 'repo:jwaldrip@43164/stoop@1461965814:environment:production-bootstrap' && "
                         "assertion.job_workflow_ref == 'jwaldrip/stoop/.github/workflows/collector-deploy.yml@refs/heads/main' ? 'bootstrap-apply' : "
                         "assertion.sub == 'repo:jwaldrip@43164/stoop@1461965814:environment:production' && "
                         "assertion.job_workflow_ref == 'jwaldrip/stoop/.github/workflows/collector-deploy.yml@refs/heads/main' ? 'deploy-apply' : "
                         "assertion.sub == 'repo:jwaldrip@43164/stoop@1461965814:ref:refs/heads/main' && "
                         "assertion.job_workflow_ref == 'jwaldrip/stoop/.github/workflows/collector-deploy.yml@refs/heads/main' ? 'plan' : 'none'")
        self.assertEqual(trust.ATTRIBUTE_CONDITION,
                         "assertion.repository_id == '1461965814' && assertion.repository_owner_id == '43164' && "
                         "assertion.event_name == 'push' && assertion.ref == 'refs/heads/main' && "
                         "assertion.workflow_ref == 'jwaldrip/stoop/.github/workflows/collector.yml@refs/heads/main' && "
                         "attribute.stoop_identity != 'none'")

    def test_proof_role_project_id_and_number_aliases(self):
        named = f"projects/{P}/roles/stoopMetricsProofReader"
        numeric = f"projects/{N}/roles/stoopMetricsProofReader"
        for check, make in ((trust.check_gcp, fixture), (trust.check_preflight, preflight_fixture)):
            for flags in range(16):
                data = make()
                if flags & 1:
                    data["proof_role"]["name"] = numeric
                if flags & 2:
                    for definition in data["role_definitions"]:
                        if definition["name"] == named:
                            definition["name"] = numeric
                if flags & 4:
                    for binding in data["project_policy"]["bindings"]:
                        if binding["role"] == named:
                            binding["role"] = numeric
                if flags & 8 and check is trust.check_preflight:
                    data["roles_list"][0]["name"] = numeric
                with self.subTest(mode=check.__name__, flags=flags):
                    check(**data)
            data = make()
            data["proof_role"]["name"] = "projects/123/roles/stoopMetricsProofReader"
            with self.assertRaisesRegex(trust.Invalid, "proof role name differs"):
                check(**data)
        role_data = fixture()["proof_role"]
        role_data["name"] = numeric
        trust.check_proof_role(P, role_data, N)
        with self.assertRaisesRegex(trust.Invalid, "proof role name differs"):
            trust.check_proof_role(P, role_data)
        with self.assertRaisesRegex(trust.Invalid, "invalid project number"):
            trust.check_proof_role(P, role_data, "not-a-number")

    def test_pinned_owner_and_metadata_permissions(self):
        self.assertEqual(trust.owner_digest(OWNER), OWNER_HASH)
        self.assertEqual(trust.owner_digest("user:owner@example.invalid"), OWNER_HASH)
        self.assertEqual(trust.owner_digest("user:Straße@EXAMPLE.invalid"),
                         hashlib.sha256(b"user:strasse@example.invalid").hexdigest())
        trust.check_gcp(**fixture())
        required = {"datastore.databases.getMetadata", "datastore.indexes.get",
                    "datastore.indexes.list", "datastore.schemas.get", "datastore.schemas.list"}
        self.assertTrue(required <= trust.PROOF_PERMISSIONS)
        self.assertTrue({"datastore.entities.get", "datastore.entities.list"}.isdisjoint(trust.PROOF_PERMISSIONS))
        self.assertIn("roles/firebasehosting.viewer", trust.PROJECT_ROLES["plan"])
        data = fixture()
        data["project_policy"]["bindings"] = [
            binding for binding in data["project_policy"]["bindings"]
            if binding["role"] != "roles/firebasehosting.viewer"
        ]
        with self.assertRaises(trust.Invalid):
            trust.check_gcp(**data)
        for permission in required:
            data = fixture()
            data["proof_role"]["includedPermissions"].remove(permission)
            with self.subTest(permission=permission), self.assertRaises(trust.Invalid):
                trust.check_gcp(**data)

    def test_owner_hash_is_mandatory_and_canonical(self):
        for invalid in ("", "0" * 63, "A" * 64, "z" * 64, "0" * 64 + " ", None):
            data = fixture()
            data["owner_sha256"] = invalid
            with self.subTest(invalid=invalid), self.assertRaises(trust.Invalid):
                trust.check_gcp(**data)
        data = fixture()
        data["project_policy"]["bindings"] = [
            binding for binding in data["project_policy"]["bindings"] if binding["role"] != "roles/owner"
        ]
        add_project_binding(data, "user:someone-else@example.invalid", "roles/owner",
                            ("resourcemanager.projects.setIamPolicy",))
        with self.assertRaisesRegex(trust.Invalid, "untrusted principal"):
            trust.check_gcp(**data)

    def test_dangerous_project_bindings_refuse_other_principal_kinds(self):
        for member in ("user:other@example.invalid", "group:admins@example.invalid",
                       "domain:example.invalid", "serviceAccount:foreign@other.iam.gserviceaccount.com",
                       "principal://iam.googleapis.com/projects/1/locations/global/workloadIdentityPools/other/subject/x",
                       "principalSet://iam.googleapis.com/projects/1/locations/global/workloadIdentityPools/other/*",
                       "deleted:user:old@example.invalid?uid=1"):
            data = fixture()
            add_project_binding(data, member)
            with self.subTest(member=member), self.assertRaisesRegex(trust.Invalid, "untrusted principal"):
                trust.check_gcp(**data)
        for member in ("group:readers@example.invalid", "domain:example.invalid"):
            data = fixture()
            add_project_binding(data, member, "roles/viewer", ("resourcemanager.projects.get",))
            with self.subTest(member=member):
                trust.check_gcp(**data)

    MOVER_PERMISSIONS = (
        "resourcemanager.projects.move",
        "resourcemanager.folders.move",
    )
    MOVER_MODES = (
        (trust.check_preflight, fresh_preflight_fixture),
        (trust.check_preflight, preflight_fixture),
        (trust.check_gcp, fixture),
    )

    @staticmethod
    def _mover_fixture(make):
        data = make()
        add_ancestor_chain(data)
        if make is fresh_preflight_fixture:
            data["ancestors"][-1]["policy"] = policy(set())
        return data

    def test_mover_permissions_are_explicitly_dangerous(self):
        self.assertIn("resourcemanager.projects.move", trust.DANGEROUS_PERMISSIONS)
        self.assertIn("resourcemanager.folders.move", trust.DANGEROUS_PERMISSIONS)
        self.assertEqual(trust.dangerous_permissions({"resourcemanager.projects.move"}),
                         {"resourcemanager.projects.move"})
        self.assertEqual(trust.dangerous_permissions({"resourcemanager.folders.move"}),
                         {"resourcemanager.folders.move"})

    def test_inherited_movers_refuse_non_owner_principals(self):
        role_name = "organizations/22/roles/mover"
        members = ("group:operators@example.invalid", "user:other@example.invalid",
                   "serviceAccount:outside@other.iam.gserviceaccount.com")
        for check, make in self.MOVER_MODES:
            for permission in self.MOVER_PERMISSIONS:
                baseline = self._mover_fixture(make)
                baseline["role_definitions"].append(role(role_name, {permission}))
                with self.subTest(mode=make.__name__, permission=permission, case="baseline"):
                    check(**baseline)
                for scope, index in (("folder", 1), ("organization", 2)):
                    for member in members:
                        data = copy.deepcopy(baseline)
                        data["ancestors"][index]["policy"]["bindings"].extend(policy({
                            (role_name, member, None),
                        })["bindings"])
                        with self.subTest(mode=make.__name__, permission=permission, scope=scope, member=member):
                            with self.assertRaisesRegex(
                                    trust.Invalid, f"untrusted principal has dangerous {scope} permissions"):
                                check(**data)

    def test_owner_movers_require_unconditional_bindings(self):
        role_name = "organizations/22/roles/mover"
        for check, make in self.MOVER_MODES:
            for permission in self.MOVER_PERMISSIONS:
                for scope, index in (("project", 0), ("folder", 1), ("organization", 2)):
                    with self.subTest(mode=make.__name__, permission=permission, scope=scope):
                        data = self._mover_fixture(make)
                        data["role_definitions"].append(role(role_name, {permission}))
                        target = data["ancestors"][index]["policy"]
                        target["bindings"].extend(policy({(role_name, OWNER, None)})["bindings"])
                        check(**data)
                        conditional = copy.deepcopy(data)
                        binding = next(item for item in conditional["ancestors"][index]["policy"]["bindings"]
                                       if item["role"] == role_name)
                        binding["condition"] = {"title": "temporary", "expression": "true"}
                        with self.assertRaisesRegex(trust.Invalid, f"conditional dangerous {scope} IAM binding"):
                            check(**conditional)

    def test_movers_are_not_exempt_for_service_agents_or_sdk(self):
        for check, make in self.MOVER_MODES:
            for permission in self.MOVER_PERMISSIONS:
                with self.subTest(mode=make.__name__, permission=permission, principal="sdk"):
                    data = make()
                    add_sdk_account(data)
                    check(**data)
                    sdk_role = next(item for item in data["role_definitions"] if item["name"] == trust.SDK_ROLE)
                    sdk_role["includedPermissions"].append(permission)
                    with self.assertRaisesRegex(trust.Invalid, "untrusted principal has dangerous project permissions"):
                        check(**data)
                for domain, (role_name, permissions) in trust.SERVICE_AGENT_ROLES.items():
                    with self.subTest(mode=make.__name__, permission=permission, principal=domain):
                        data = make()
                        member = f"serviceAccount:service-{N}@{domain}.iam.gserviceaccount.com"
                        add_project_binding(data, member, role_name, permissions)
                        check(**data)
                        definition = next(item for item in data["role_definitions"] if item["name"] == role_name)
                        definition["includedPermissions"].append(permission)
                        with self.assertRaisesRegex(trust.Invalid, "untrusted principal has dangerous project permissions"):
                            check(**data)

    def test_private_inventory_names_inherited_movers_and_redacts_owner(self):
        role_name = "organizations/22/roles/mover"
        member = "group:untrusted-mover@example.invalid"
        for permission in self.MOVER_PERMISSIONS:
            for scope, index in (("folder/11", 1), ("organization/22", 2)):
                with self.subTest(permission=permission, scope=scope):
                    data = self._mover_fixture(fixture)
                    data["role_definitions"].append(role(role_name, {permission}))
                    data["ancestors"][index]["policy"]["bindings"].extend(policy({
                        (role_name, member, None), (role_name, OWNER, None),
                    })["bindings"])
                    output = io.StringIO()
                    with redirect_stdout(output):
                        trust.report_state_authorities(
                            P, N, OWNER_HASH, data["project_policy"], data["ancestors"], B,
                            data["bucket_policy"], data["accounts"], data["account_policies"],
                            data["role_definitions"], data["managed_folders"],
                            data["managed_folder_policies"], data["hmac_keys"])
                    text = output.getvalue()
                    rows = [json.loads(line) for line in text.splitlines() if line.startswith("{")]
                    for principal in (member, "<pinned owner>"):
                        self.assertIn({"scope": scope, "role": role_name, "principal": principal,
                                       "conditional": False, "possible_state_authority": True}, rows)
                    self.assertNotIn(OWNER.casefold(), text.casefold())
                    self.assertNotIn(OWNER_HASH, text)

    def test_every_dangerous_permission_is_classified_and_conditions_refuse(self):
        for permission in trust.DANGEROUS_PERMISSIONS:
            data = fixture()
            add_project_binding(data, "user:other@example.invalid", f"projects/{P}/roles/custom",
                                (permission,))
            with self.subTest(permission=permission), self.assertRaisesRegex(trust.Invalid, "untrusted principal"):
                trust.check_gcp(**data)
        data = fixture()
        add_project_binding(data, OWNER, "roles/iam.serviceAccountTokenCreator",
                            cond=("temporary", "request.time < timestamp('2100-01-01T00:00:00Z')"))
        with self.assertRaisesRegex(trust.Invalid, "conditional dangerous"):
            trust.check_gcp(**data)
        data = fixture()
        add_project_binding(data, "user:other@example.invalid", f"projects/{P}/roles/safeCustom",
                            ("resourcemanager.projects.get",))
        trust.check_gcp(**data)

    def test_google_service_agent_allowlist_and_admin_sdk(self):
        allowed = (
            ("serverless-robot-prod", "roles/run.serviceAgent",
             {"iam.serviceAccounts.actAs", "iam.serviceAccounts.getAccessToken",
              "iam.serviceAccounts.getOpenIdToken", "iam.serviceAccounts.signBlob",
              "storage.buckets.update", "storage.objects.create", "storage.objects.delete", "storage.objects.update"}),
            ("gcp-sa-cloudscheduler", "roles/cloudscheduler.serviceAgent",
             {"iam.serviceAccounts.getAccessToken", "iam.serviceAccounts.getOpenIdToken"}),
            ("gcp-sa-firebase", "roles/firebase.managementServiceAgent",
             {"resourcemanager.projects.setIamPolicy", "storage.buckets.setIamPolicy", "storage.buckets.update"}),
            ("gcp-sa-firestore", "roles/firestore.serviceAgent",
             {"storage.objects.create", "storage.objects.delete"}),
            ("firebase-rules", "roles/firebaserules.system",
             {"storage.objects.create", "storage.objects.delete", "storage.objects.update"}),
        )
        for domain, role_name, permissions in allowed:
            member = f"serviceAccount:service-{N}@{domain}.iam.gserviceaccount.com"
            data = fixture()
            add_project_binding(data, member, role_name, permissions)
            with self.subTest(domain=domain):
                trust.check_gcp(**data)
            for extra_role in ("roles/iam.serviceAccountTokenCreator", "roles/owner"):
                data = fixture()
                add_project_binding(data, member, extra_role)
                with self.subTest(domain=domain, role=extra_role), self.assertRaises(trust.Invalid):
                    trust.check_gcp(**data)
            data = fixture()
            add_project_binding(data, member, role_name, permissions | {"iam.serviceAccounts.setIamPolicy"})
            with self.subTest(domain=domain, drift=True), self.assertRaisesRegex(trust.Invalid, "untrusted principal"):
                trust.check_gcp(**data)
        data = fixture()
        add_project_binding(data, "serviceAccount:service-123@firebase-rules.iam.gserviceaccount.com",
                            "roles/firebaserules.system",
                            {"storage.objects.create", "storage.objects.delete", "storage.objects.update"})
        with self.assertRaisesRegex(trust.Invalid, "untrusted principal"):
            trust.check_gcp(**data)
        for member in (f"serviceAccount:service-{N}@lookalike.iam.gserviceaccount.com",
                       "serviceAccount:service-123@gcp-sa-firestore.iam.gserviceaccount.com",
                       f"serviceAccount:firebase-adminsdk-abc@{P}.iam.gserviceaccount.com"):
            data = fixture()
            add_project_binding(data, member)
            with self.subTest(member=member), self.assertRaisesRegex(trust.Invalid, "untrusted principal"):
                trust.check_gcp(**data)
        data = fixture()
        sdk = add_sdk_account(data)
        trust.check_gcp(**data)
        other_role = copy.deepcopy(data)
        add_project_binding(other_role, f"serviceAccount:{sdk}", "roles/viewer", ("storage.buckets.get",))
        with self.assertRaises(trust.Invalid):
            trust.check_gcp(**other_role)
        data["role_definitions"][-1]["includedPermissions"].append("iam.serviceAccounts.getAccessToken")
        with self.assertRaises(trust.Invalid):
            trust.check_gcp(**data)

    def test_inherited_bindings_and_plan_reader(self):
        data = fixture()
        add_ancestor_chain(data)
        trust.check_gcp(**data)
        data["ancestors"][-1]["policy"] = policy(set())
        with self.assertRaisesRegex(trust.Invalid, "plan cannot read organization"):
            trust.check_gcp(**data)
        for member in ("serviceAccount:outside@other.iam.gserviceaccount.com",
                       "domain:example.invalid",
                       f"serviceAccount:service-{N}@gcp-sa-firestore.iam.gserviceaccount.com"):
            data = fixture()
            add_ancestor_chain(data)
            data["role_definitions"].append(role("roles/iam.serviceAccountTokenCreator",
                                                 {"iam.serviceAccounts.getAccessToken"}))
            data["ancestors"][1]["policy"]["bindings"].extend(policy({
                ("roles/iam.serviceAccountTokenCreator", member, None),
            })["bindings"])
            with self.subTest(member=member), self.assertRaises(trust.Invalid):
                trust.check_gcp(**data)
        data = fixture()
        add_ancestor_chain(data)
        data["ancestors"][-1]["policy"]["bindings"].extend(policy({
            ("roles/owner", "domain:example.invalid", None),
        })["bindings"])
        with self.assertRaisesRegex(trust.Invalid, "untrusted principal"):
            trust.check_gcp(**data)
        data = fixture()
        add_ancestor_chain(data)
        data["role_definitions"].append(role("roles/projectcreator", {"resourcemanager.projects.create"}))
        data["ancestors"][-1]["policy"]["bindings"].extend(policy({
            ("roles/projectcreator", "domain:example.invalid", None),
        })["bindings"])
        trust.check_gcp(**data)
        for ident in ("bootstrap-apply", "deploy-apply", "run", "apply"):
            data = fixture()
            add_ancestor_chain(data)
            data["ancestors"][1]["policy"]["bindings"].extend(policy({
                ("roles/owner", f"serviceAccount:{trust.account(P, ident)}", None),
            })["bindings"])
            with self.subTest(identity=ident), self.assertRaises(trust.Invalid):
                trust.check_gcp(**data)
        data = fixture()
        add_ancestor_chain(data)
        data["role_definitions"][-1]["includedPermissions"].append("resourcemanager.projects.get")
        with self.assertRaisesRegex(trust.Invalid, "unsafe inherited"):
            trust.check_gcp(**data)

    def test_effective_key_prevention_is_required_in_both_modes(self):
        for check, make in ((trust.check_gcp, fixture), (trust.check_preflight, preflight_fixture)):
            for name in ("key_creation_policy", "key_upload_policy"):
                for invalid in (None, {}, {"name": "wrong", "spec": {"rules": [{"enforce": True}]}},
                                {"name": key_policy("iam.disableServiceAccountKeyCreation")["name"], "spec": {}},
                                "not an object"):
                    data = make()
                    data[name] = invalid
                    with self.subTest(mode=check.__name__, policy=name), self.assertRaises(trust.Invalid):
                        check(**data)
                for rules in ([], [{"enforce": False}], [{"enforce": 1}],
                              [{"enforce": True, "condition": {"expression": "true"}}],
                              [{"enforce": True}, {"enforce": False}], [{"values": {"allowedValues": []}}]):
                    data = make()
                    data[name]["spec"]["rules"] = rules
                    with self.subTest(mode=check.__name__, policy=name, rules=rules), self.assertRaises(trust.Invalid):
                        check(**data)
                for field in ("reset", "inheritFromParent"):
                    data = make()
                    data[name]["spec"][field] = True
                    with self.subTest(mode=check.__name__, policy=name, field=field), self.assertRaises(trust.Invalid):
                        check(**data)
                data = make()
                data[name]["alternate"] = {"spec": {"rules": []}}
                with self.assertRaises(trust.Invalid):
                    check(**data)
                data = make()
                data[name]["spec"]["unknownRestriction"] = True
                with self.assertRaises(trust.Invalid):
                    check(**data)

    def test_key_policy_source_inventories_refuse_conditional_or_incomplete_sources(self):
        for check, make in ((trust.check_gcp, fixture), (trust.check_preflight, preflight_fixture)):
            for constraint in ("iam.disableServiceAccountKeyCreation", "iam.disableServiceAccountKeyUpload"):
                data = make()
                add_ancestor_chain(data)
                for source, prefix in zip(data["key_policy_sources"],
                                          (f"projects/{N}", "folders/11", "organizations/22")):
                    accepted = copy.deepcopy(data)
                    item = accepted["key_policy_sources"][data["key_policy_sources"].index(source)]
                    item["policies"].append({
                        "name": f"{prefix}/policies/{constraint}",
                        "spec": {"rules": [{"enforce": True}]},
                    })
                    check(**accepted)
                    item["policies"][0]["spec"]["rules"].append({
                        "enforce": False, "condition": {"expression": "resource.matchTag('a','b')"},
                    })
                    with self.subTest(mode=check.__name__, constraint=constraint, scope=prefix), \
                            self.assertRaisesRegex(trust.Invalid, "source key policy must be unconditional"):
                        check(**accepted)
                data = make()
                data["key_policy_sources"][0]["policies"].append({
                    "name": f"projects/{N}/policies/{constraint}",
                    "spec": {"rules": [{"enforce": False}]},
                })
                with self.assertRaisesRegex(trust.Invalid, "source key policy contradicts"):
                    check(**data)
            for mutate in (
                lambda f: f.update(key_policy_sources=None),
                lambda f: f["key_policy_sources"].pop(),
                lambda f: f["key_policy_sources"].append(copy.deepcopy(f["key_policy_sources"][0])),
                lambda f: f["key_policy_sources"][0].update(policies=None),
                lambda f: f["key_policy_sources"][0]["policies"].append({
                    "name": "projects/other/policies/iam.disableServiceAccountKeyCreation",
                    "spec": {"rules": [{"enforce": True}]},
                }),
                lambda f: f["key_policy_sources"][0]["policies"].append({
                    "name": f"projects/{N}/policies/iam.disableServiceAccountKeyUpload",
                }),
                lambda f: f["key_policy_sources"][0]["policies"].append({
                    "name": f"projects/{N}/policies/iam.disableServiceAccountKeyCreation",
                    "spec": {"rules": [{"enforce": True}]}, "alternate": {"spec": {}},
                }),
            ):
                data = make()
                mutate(data)
                with self.assertRaises(trust.Invalid):
                    check(**data)

    def test_resource_type_permission_names_are_read_but_only_read_verbs_are_safe(self):
        read_only = ["iam.googleapis.com/workloadIdentityPools.get", "iam.googleapis.com/workloadIdentityPools.list",
                     "iam.googleapis.com/workloadIdentityPools.getIamPolicy", "resourcemanager.projects.get"]
        indexed = trust.role_index([role("roles/iam.workloadIdentityPoolViewer", read_only)], P, N)
        self.assertEqual(trust.dangerous_permissions(indexed["roles/iam.workloadIdentityPoolViewer"]), set())
        for permission in ("iam.googleapis.com/workloadIdentityPools.update",
                           "iam.googleapis.com/workloadIdentityPools.setIamPolicy",
                           "iam.googleapis.com/serviceAccounts.getAccessToken",
                           "iam.googleapis.com/serviceAccounts.getOpenIdToken",
                           "iam.googleapis.com/workloadIdentityPools.viewAndModify",
                           "storage.googleapis.com/objects.create",
                           "cloudonefs.isiloncloud.com/clusters.create",
                           "cloudonefs.isiloncloud.com/clusters.updateAdvancedSettings"):
            with self.subTest(permission=permission):
                self.assertEqual(trust.dangerous_permissions({permission}), {permission})
        third_party = trust.role_index([role("roles/editor", ["cloudonefs.isiloncloud.com/clusters.get",
                                                             "cloudonefs.isiloncloud.com/clusters.list"])], P, N)
        self.assertEqual(trust.dangerous_permissions(third_party["roles/editor"]), set())
        for permission in ("iam.googleapis.com/", "iam.googleapis.com/pools", "nodot/pools.get",
                           "Evil.example.com/pools.get", "iam.googleapis.com/pools.get/extra",
                           "iam.googleapis.com//pools.get", "a/b.c", ""):
            with self.subTest(rejected=permission), self.assertRaisesRegex(trust.Invalid, "invalid role permissions"):
                trust.role_index([role("roles/viewer", [permission])], P, N)

    def test_incomplete_or_drifted_inventory_refuses(self):
        cases = {
            "missing role definition": lambda f: f["role_definitions"].__delitem__(0),
            "unreadable role permissions": lambda f: f["role_definitions"][0].update(includedPermissions=None),
            "renamed role": lambda f: f["role_definitions"][0].update(name="roles/different"),
            "missing ancestor": lambda f: f.update(ancestors=[]),
            "missing project ancestor policy": lambda f: f["ancestors"][0].pop("policy"),
            "missing account policy": lambda f: f["account_policies"].pop(trust.account(P, "plan")),
            "missing key inventory": lambda f: f["keys"].pop(trust.account(P, "plan")),
            "user managed key": lambda f: f["keys"][trust.account(P, "plan")].append({"name": "key"}),
            "missing account": lambda f: f["accounts"].pop(),
            "disabled account": lambda f: f["accounts"][0].update(disabled=True),
            "missing bucket policy": lambda f: f.update(bucket_policy=None),
            "missing proof role": lambda f: f.update(proof_role=None),
            "pool disabled": lambda f: f["pool"].update(disabled=True),
            "extra provider": lambda f: f["providers"].append({"name": "foreign", "state": "ACTIVE"}),
            "provider disabled": lambda f: f["provider"].update(disabled=True),
            "provider issuer": lambda f: f["provider"]["oidc"].update(issuerUri="https://attacker.invalid"),
            "custom audience": lambda f: f["provider"]["oidc"].update(allowedAudiences=["https://example.invalid"]),
            "custom signing key": lambda f: f["provider"]["oidc"].update(jwksJson="{}"),
        }
        for label, mutate in cases.items():
            data = fixture()
            mutate(data)
            with self.subTest(label=label), self.assertRaises(trust.Invalid):
                trust.check_gcp(**data)
        data = fixture()
        for definition in data["role_definitions"]:
            if definition["name"] == "roles/run.admin":
                definition["includedPermissions"].append("iam.serviceAccounts.actAs")
        with self.assertRaisesRegex(trust.Invalid, "collector role has dangerous"):
            trust.check_gcp(**data)

    def test_account_and_bucket_scope(self):
        data = fixture()
        old = trust.account(P, "apply")
        data["accounts"].append({"email": old})
        data["keys"][old] = []
        data["account_policies"][old] = policy(set())
        trust.check_gcp(**data)
        data["account_policies"][old] = policy({
            ("roles/iam.workloadIdentityUser", f"principalSet://iam.googleapis.com/{trust.pool_name(N)}/*", None),
        })
        with self.assertRaisesRegex(trust.Invalid, "public or pool"):
            trust.check_gcp(**data)
        data = fixture()
        add_project_binding(data, f"serviceAccount:{old}", "roles/viewer", ())
        with self.assertRaisesRegex(trust.Invalid, "retired identity"):
            trust.check_gcp(**data)
        data = fixture()
        data["account_policies"][trust.account(P, "plan")]["bindings"][0]["members"][0] = (
            f"principalSet://iam.googleapis.com/{trust.pool_name(N)}/attribute.stoop_identity/apply"
        )
        with self.assertRaisesRegex(trust.Invalid, "WIF account policy"):
            trust.check_gcp(**data)
        data = fixture()
        data["bucket_policy"]["bindings"].extend(policy({
            ("roles/storage.objectUser", f"serviceAccount:{trust.account(P, 'deploy-apply')}",
             ("wide", "true")),
        })["bindings"])
        with self.assertRaisesRegex(trust.Invalid, "bucket collector bindings"):
            trust.check_gcp(**data)

    def test_all_account_policy_roles_follow_pinned_owner(self):
        for check, make in ((trust.check_gcp, fixture), (trust.check_preflight, preflight_fixture)):
            email = f"other@{P}.iam.gserviceaccount.com"
            data = make()
            data["accounts"].append({"email": email})
            data["keys"][email] = []
            data["account_policies"][email] = policy({
                ("roles/iam.serviceAccountTokenCreator", OWNER, None),
            })
            data["role_definitions"].append(role(
                "roles/iam.serviceAccountTokenCreator", {"iam.serviceAccounts.getAccessToken"},
            ))
            check(**data)
            for member in ("user:other@example.invalid", "group:admins@example.invalid",
                           "serviceAccount:outside@other.iam.gserviceaccount.com"):
                refused = copy.deepcopy(data)
                refused["account_policies"][email]["bindings"][0]["members"] = [member]
                with self.subTest(mode=check.__name__, member=member), self.assertRaisesRegex(trust.Invalid, "untrusted principal"):
                    check(**refused)
            refused = copy.deepcopy(data)
            refused["account_policies"][email]["bindings"][0]["condition"] = {
                "title": "conditional", "expression": "true",
            }
            with self.assertRaisesRegex(trust.Invalid, "conditional dangerous"):
                check(**refused)
            refused = copy.deepcopy(data)
            refused["role_definitions"] = [definition for definition in refused["role_definitions"]
                                           if definition["name"] != "roles/iam.serviceAccountTokenCreator"]
            with self.assertRaisesRegex(trust.Invalid, "role definition unavailable"):
                check(**refused)
            harmless = copy.deepcopy(data)
            harmless["account_policies"][email] = policy({
                ("roles/viewer", "group:readers@example.invalid", None),
            })
            harmless["role_definitions"].append(role("roles/viewer", {"resourcemanager.projects.get"}))
            check(**harmless)
        for role_name in ("roles/iam.workloadIdentityUser", "roles/iam.serviceAccountUser"):
            data = fixture()
            for definition in data["role_definitions"]:
                if definition["name"] == role_name:
                    definition["includedPermissions"].append("iam.serviceAccounts.setIamPolicy")
            with self.subTest(role=role_name), self.assertRaisesRegex(trust.Invalid, "unexpected dangerous"):
                trust.check_gcp(**data)

    def test_other_grant_surfaces_fail_closed(self):
        for email in (f"other@{P}.iam.gserviceaccount.com", f"{P}@appspot.gserviceaccount.com",
                      f"{N}-compute@developer.gserviceaccount.com", f"firebase-adminsdk-x@{P}.iam.gserviceaccount.com"):
            data = fixture()
            add_project_binding(data, f"serviceAccount:{email}", "roles/viewer", ())
            with self.subTest(email=email), self.assertRaises(trust.Invalid):
                trust.check_gcp(**data)
        for member in ("allUsers", "allAuthenticatedUsers",
                       f"principalSet://iam.googleapis.com/{trust.pool_name(N)}/*"):
            data = fixture()
            add_project_binding(data, member, "roles/viewer", ())
            with self.subTest(member=member), self.assertRaises(trust.Invalid):
                trust.check_gcp(**data)
        for ident in trust.RETIRED_IDENTITIES:
            for target in ("project", "bucket", "other-account"):
                data = fixture()
                member = f"serviceAccount:{trust.account(P, ident)}"
                if target == "project":
                    add_project_binding(data, member, "roles/viewer", ())
                elif target == "bucket":
                    data["bucket_policy"]["bindings"].extend(policy({
                        ("roles/storage.objectViewer", member, None),
                    })["bindings"])
                else:
                    email = f"other@{P}.iam.gserviceaccount.com"
                    data["accounts"].append({"email": email})
                    data["keys"][email] = []
                    data["account_policies"][email] = policy({
                        ("roles/iam.serviceAccountUser", member, None),
                    })
                with self.subTest(identity=ident, target=target), self.assertRaises(trust.Invalid):
                    trust.check_gcp(**data)
        for target in ("secret", "run-account", "bucket"):
            data = fixture()
            entry = ("roles/iam.serviceAccountUser", "allUsers", None)
            if target == "secret":
                data["secret_policy"]["bindings"].extend(policy({entry})["bindings"])
            elif target == "run-account":
                data["account_policies"][trust.account(P, "run")]["bindings"].extend(policy({entry})["bindings"])
            else:
                data["bucket_policy"]["bindings"].extend(policy({entry})["bindings"])
            with self.subTest(target=target), self.assertRaises(trust.Invalid):
                trust.check_gcp(**data)
        for cond in (None, ("different-database", "true")):
            data = fixture()
            add_project_binding(data, f"serviceAccount:{trust.account(P, 'run')}",
                                "roles/datastore.user", (), cond)
            with self.subTest(condition=cond), self.assertRaises(trust.Invalid):
                trust.check_gcp(**data)

    def test_every_oidc_fragment_is_required(self):
        condition_fragments = [
            "assertion.repository_id == '1461965814'", "assertion.repository_owner_id == '43164'",
            "assertion.event_name == 'push'", "assertion.ref == 'refs/heads/main'",
            f"assertion.workflow_ref == '{trust.CALLER}'", "attribute.stoop_identity != 'none'",
        ]
        mapping_fragments = [
            f"{trust.IMMUTABLE_REPO}:environment:production-bootstrap",
            f"{trust.IMMUTABLE_REPO}:environment:production",
            f"{trust.IMMUTABLE_REPO}:ref:refs/heads/main",
            trust.DEPLOY, "'bootstrap-apply'", "'deploy-apply'", "'plan'", "'none'",
        ]
        for fragment in condition_fragments:
            data = fixture()
            data["provider"]["attributeCondition"] = data["provider"]["attributeCondition"].replace(fragment, "true", 1)
            with self.subTest(fragment=fragment), self.assertRaisesRegex(trust.Invalid, "attribute condition"):
                trust.check_gcp(**data)
        for fragment in mapping_fragments:
            data = fixture()
            expression = data["provider"]["attributeMapping"]["attribute.stoop_identity"]
            data["provider"]["attributeMapping"]["attribute.stoop_identity"] = expression.replace(fragment, "'wrong'", 1)
            with self.subTest(fragment=fragment), self.assertRaisesRegex(trust.Invalid, "attribute mapping"):
                trust.check_gcp(**data)

    def test_preflight_checks_provider_before_allowing_wif(self):
        trust.check_preflight(**preflight_fixture())
        for mode in ("no pool", "no provider", "drifted provider"):
            data = preflight_fixture()
            if mode == "no pool":
                data.update(pools=[], providers=None, provider=None)
            elif mode == "no provider":
                data.update(providers=[], provider=None)
            else:
                data["provider"]["attributeMapping"]["attribute.stoop_identity"] = "'apply'"
            with self.subTest(mode=mode), self.assertRaises(trust.Invalid):
                trust.check_preflight(**data)
        trust.check_preflight(**fresh_preflight_fixture())

    def test_fresh_preflight_checks_every_planned_role_before_any_binding(self):
        project_roles = set().union(*trust.PROJECT_ROLES.values(), {"roles/datastore.user"})
        all_roles = project_roles | set(trust.ACCOUNT_ROLE_PERMISSIONS)
        for role_name in all_roles:
            missing = fresh_preflight_fixture()
            missing["role_definitions"] = [
                item for item in missing["role_definitions"] if item["name"] != role_name
            ]
            with self.subTest(role=role_name, issue="missing"), self.assertRaisesRegex(trust.Invalid, "planned .* role definition unavailable"):
                trust.check_preflight(**missing)
            dangerous = fresh_preflight_fixture()
            for item in dangerous["role_definitions"]:
                if item["name"] == role_name:
                    item["includedPermissions"].append("iam.serviceAccounts.signJwt")
            with self.subTest(role=role_name, issue="dangerous"), self.assertRaisesRegex(trust.Invalid, "dangerous"):
                trust.check_preflight(**dangerous)

    def test_preflight_rejects_unreadable_existing_resources(self):
        for mutate in (
            lambda f: f.update(proof_role=None),
            lambda f: f.update(secret_policy=None),
            lambda f: f.update(providers=None),
            lambda f: f["proof_role"].update(deleted=True),
            lambda f: f["provider"].update(attributeCondition="true"),
            lambda f: f["pools"].append({"name": "malformed"}),
            lambda f: f["secrets_list"].append({"name": "malformed"}),
            lambda f: f["roles_list"].append({"name": "malformed"}),
            lambda f: f["roles_list"].append({"name": f"projects/{P}/roles/stoopMetricsProofReader"}),
        ):
            data = preflight_fixture()
            mutate(data)
            with self.assertRaises(trust.Invalid):
                trust.check_preflight(**data)

    def test_cli_does_not_disclose_principals(self):
        data = fixture()
        member = "user:private-attacker@unwanted-domain.invalid"
        add_project_binding(data, member)
        with tempfile.TemporaryDirectory() as temp:
            directory = pathlib.Path(temp)
            def write_file(name, value):
                path = directory / f"{name}.json"
                path.write_text(json.dumps(value), encoding="utf-8")
                return str(path)
            args = ["python3", str(HERE / "check-trust.py"), "gcp",
                    "--project-id", P, "--project-number", N, "--owner-sha256", OWNER_HASH,
                    "--bucket", B]
            for flag, key in (("pool", "pool"), ("providers", "providers"), ("provider", "provider"),
                              ("proof-role", "proof_role"), ("project-policy", "project_policy"),
                              ("ancestors", "ancestors"), ("secret-policy", "secret_policy"),
                              ("service-accounts-list", "accounts"), ("bucket-policy", "bucket_policy"),
                              ("bucket-metadata", "bucket_metadata"), ("managed-folders", "managed_folders"),
                              ("managed-folder-policies", "managed_folder_policies"), ("hmac-keys", "hmac_keys"),
                              ("key-creation-policy", "key_creation_policy"),
                              ("key-upload-policy", "key_upload_policy"), ("key-policy-sources", "key_policy_sources")):
                args.extend([f"--{flag}", write_file(key, data[key])])
            for index, definition in enumerate(data["role_definitions"]):
                args.extend(["--role-definition", write_file(f"role-{index}", definition)])
            for index, (email, account_policy) in enumerate(data["account_policies"].items()):
                args.extend(["--account-policy", f"{email}={write_file(f'account-{index}', account_policy)}"])
                args.extend(["--keys", f"{email}={write_file(f'keys-{index}', data['keys'][email])}"])
            result = subprocess.run(args, text=True, capture_output=True)
            self.assertEqual(result.returncode, 1)
            self.assertIn("fail:", result.stderr)
            self.assertNotIn(member, result.stdout + result.stderr)
            self.assertNotIn("unwanted-domain.invalid", result.stdout + result.stderr)

    def test_storage_permission_classifier_is_fail_closed(self):
        groups = {
            "anywhereCaches": "create disable pause resume update",
            "bucketOperations": "cancel",
            "buckets": "createTagBinding delete deleteTagBinding enableObjectRetention exemptFromIpFilter relocate restore setIamPolicy setIpFilter update",
            "featureConfigs": "create delete update",
            "folders": "create delete rename",
            "hmacKeys": "create delete update",
            "intelligenceConfigs": "update",
            "managedFolders": "create delete setIamPolicy update",
            "managementHubs": "update",
            "multipartUploads": "abort create",
            "objects": "create createContext delete deleteContext move overrideUnlockedRetention restore setIamPolicy setRetention update updateContext",
        }
        authority = {f"storage.{resource}.{verb}" for resource, verbs in groups.items() for verb in verbs.split()}
        self.assertEqual(trust.state_authority(authority), authority)
        reads = {"storage.buckets.get", "storage.buckets.getIamPolicy", "storage.objects.get",
                 "storage.objects.list", "storage.hmacKeys.list", "storage.managedFolders.list",
                 "storage.anywhereCaches.get", "storage.multipartUploads.listParts", "storage.buckets.create"}
        self.assertEqual(trust.state_authority(reads), set())
        self.assertEqual(trust.state_authority({"storage.objects.futureMutation"}), {"storage.objects.futureMutation"})
        for malformed in ("", "storage", "storage.objects", "storage..delete", None, [], 42):
            with self.subTest(malformed=malformed), self.assertRaises(trust.Invalid):
                trust.dangerous_permissions([malformed])

    def test_bucket_metadata_and_inventories_in_both_modes(self):
        mutations = {
            "foreign project": lambda d: d["bucket_metadata"].update(projectNumber="999999999999"),
            "missing project": lambda d: d["bucket_metadata"].pop("projectNumber"),
            "boolean project": lambda d: d["bucket_metadata"].update(projectNumber=True),
            "malformed project": lambda d: d["bucket_metadata"].update(projectNumber="not-a-number"),
            "wrong bucket": lambda d: d["bucket_metadata"].update(name="another-bucket"),
            "wrong kind": lambda d: d["bucket_metadata"].update(kind="wrong"),
            "unknown metadata": lambda d: d.update(bucket_metadata=None),
            "unknown uniform access": lambda d: d["bucket_metadata"]["iamConfiguration"].pop("uniformBucketLevelAccess"),
            "disabled uniform access": lambda d: d["bucket_metadata"]["iamConfiguration"]["uniformBucketLevelAccess"].update(enabled=False),
            "disabled public prevention": lambda d: d["bucket_metadata"]["iamConfiguration"].update(publicAccessPrevention="inherited"),
            "disabled versioning": lambda d: d["bucket_metadata"]["versioning"].update(enabled=False),
            "missing versioning": lambda d: d["bucket_metadata"].pop("versioning"),
            "unknown managed folders": lambda d: d.update(managed_folders=None),
            "malformed managed folder": lambda d: d.update(managed_folders=[{}]),
            "missing managed folder policy": lambda d: d.update(managed_folders=[{"name": "collector/"}]),
            "unknown managed folder policies": lambda d: d.update(managed_folder_policies=None),
            "unlisted managed folder policy": lambda d: d.update(managed_folder_policies=[{"name": "other/", "policy": policy(set())}]),
            "unknown keys": lambda d: d.update(hmac_keys=None),
            "malformed key": lambda d: d.update(hmac_keys=[{"accessId": "GOOG1X"}]),
            "inactive key exists": lambda d: d.update(hmac_keys=[{"accessId": "GOOG1X", "state": "INACTIVE", "serviceAccountEmail": "keys@example.invalid"}]),
        }
        for check, make in ((trust.check_gcp, fixture), (trust.check_preflight, preflight_fixture)):
            check(**make())
            numeric = make()
            numeric["bucket_metadata"]["projectNumber"] = int(N)
            check(**numeric)
            for label, mutate in mutations.items():
                data = make()
                mutate(data)
                with self.subTest(mode=check.__name__, issue=label), self.assertRaises(trust.Invalid):
                    check(**data)

    def test_state_writers_at_every_scope(self):
        for check, make in ((trust.check_gcp, fixture), (trust.check_preflight, preflight_fixture)):
            for member in ("user:other@example.invalid", "group:operators@example.invalid",
                           "domain:example.invalid", "serviceAccount:outside@other.iam.gserviceaccount.com"):
                data = make()
                data["role_definitions"].append(role(f"projects/{P}/roles/stateWriter", {"storage.objects.create"}))
                data["bucket_policy"]["bindings"].extend(policy({
                    (f"projects/{P}/roles/stateWriter", member, None),
                })["bindings"])
                with self.subTest(mode=check.__name__, member=member), self.assertRaises(trust.Invalid):
                    check(**data)
            owner = make()
            owner["bucket_policy"]["bindings"].extend(policy({
                ("roles/storage.legacyBucketOwner", OWNER, None),
                ("roles/storage.objectViewer", "group:readers@example.invalid", None),
            })["bindings"])
            check(**owner)
            for permission in ("storage.objects.delete", "storage.buckets.setIamPolicy",
                               "storage.managedFolders.setIamPolicy", "storage.hmacKeys.create"):
                data = make()
                add_project_binding(data, "group:operators@example.invalid", f"projects/{P}/roles/stateAdmin", (permission,))
                with self.subTest(mode=check.__name__, permission=permission), self.assertRaises(trust.Invalid):
                    check(**data)
                data = make()
                add_ancestor_chain(data)
                data["role_definitions"].append(role("organizations/22/roles/stateAdmin", {permission}))
                data["ancestors"][-1]["policy"]["bindings"].extend(policy({
                    ("organizations/22/roles/stateAdmin", "user:other@example.invalid", None),
                })["bindings"])
                with self.subTest(mode=check.__name__, ancestor_permission=permission), self.assertRaises(trust.Invalid):
                    check(**data)
            data = make()
            data["bucket_policy"]["bindings"].extend(policy({
                ("roles/storage.legacyBucketOwner", OWNER, ("condition", "true")),
            })["bindings"])
            with self.assertRaises(trust.Invalid):
                check(**data)
            data = make()
            for binding in data["bucket_policy"]["bindings"]:
                if binding["role"] == "roles/storage.objectUser":
                    binding["condition"]["expression"] = f"resource.name.startsWith('projects/_/buckets/{B}/objects/collector/')"
                    break
            with self.assertRaises(trust.Invalid):
                check(**data)
            for role_name, permission in (
                ("roles/storage.legacyBucketReader", "storage.objects.delete"),
                ("roles/storage.objectViewer", "storage.objects.create"),
                ("roles/storage.objectUser", "storage.objects.setIamPolicy"),
                ("roles/storage.objectUser", "storage.managedFolders.setIamPolicy"),
                ("roles/storage.objectUser", "iam.serviceAccounts.signBlob"),
                ("roles/storage.objectUser", "storage.objects.example.invalid/buckets.update"),
                ("roles/storage.objectUser", "storage.folders.example.invalid/folders.delete"),
            ):
                data = make()
                next(item for item in data["role_definitions"] if item["name"] == role_name)["includedPermissions"].append(permission)
                with self.subTest(mode=check.__name__, role=role_name, permission=permission), self.assertRaises(trust.Invalid):
                    check(**data)

    def test_convenience_membership_requires_owner_at_each_scope(self):
        for check, make in ((trust.check_gcp, fixture), (trust.check_preflight, preflight_fixture)):
            check(**make())
            for scope in ("project", "folder", "organization"):
                for holder, cond in (("group:readers@example.invalid", None),
                                     ("user:other@example.invalid", None),
                                     (OWNER, ("condition", "true"))):
                    data = make()
                    data["role_definitions"].append(role("roles/viewer", {"storage.buckets.get"}))
                    data["bucket_policy"]["bindings"].extend(policy({
                        ("roles/storage.legacyBucketOwner", f"projectViewer:{P}", None),
                    })["bindings"])
                    binding = policy({("roles/viewer", holder, cond)})["bindings"]
                    if scope == "project":
                        data["project_policy"]["bindings"].extend(binding)
                    else:
                        add_ancestor_chain(data)
                        data["ancestors"][1 if scope == "folder" else 2]["policy"]["bindings"].extend(binding)
                    with self.subTest(mode=check.__name__, scope=scope, holder=holder, cond=cond), self.assertRaises(trust.Invalid):
                        check(**data)
            owner = make()
            owner["role_definitions"].append(role("roles/viewer", {"storage.buckets.get"}))
            add_project_binding(owner, OWNER, "roles/viewer", ("storage.buckets.get",))
            owner["bucket_policy"]["bindings"].extend(policy({
                ("roles/storage.legacyBucketOwner", f"projectViewer:{P}", None),
            })["bindings"])
            check(**owner)
            for member, cond in ((f"projectOwner:{N}", None), (f"projectOwner:{P}", ("conditional", "true")),
                                 (f"projectowner:{P}", None)):
                data = make()
                data["bucket_policy"]["bindings"].extend(policy({
                    ("roles/storage.legacyBucketOwner", member, cond),
                })["bindings"])
                with self.subTest(mode=check.__name__, member=member), self.assertRaises(trust.Invalid):
                    check(**data)

    def test_sdk_and_google_service_agent_exceptions_are_exact(self):
        for check, make in ((trust.check_gcp, fixture), (trust.check_preflight, preflight_fixture)):
            data = make()
            sdk = add_sdk_account(data)
            check(**data)
            for change in ("key", "account missing", "extra bucket grant", "extra inherited grant", "extra project grant"):
                refused = copy.deepcopy(data)
                if change == "key":
                    refused["keys"][sdk].append({"name": "user-key"})
                elif change == "account missing":
                    refused["accounts"] = [item for item in refused["accounts"] if item["email"] != sdk]
                    refused["keys"].pop(sdk)
                    refused["account_policies"].pop(sdk)
                elif change == "extra bucket grant":
                    refused["bucket_policy"]["bindings"].extend(policy({
                        ("roles/storage.objectViewer", f"serviceAccount:{sdk}", None),
                    })["bindings"])
                elif change == "extra inherited grant":
                    add_ancestor_chain(refused)
                    refused["role_definitions"].append(role("roles/viewer", {"storage.buckets.get"}))
                    refused["ancestors"][1]["policy"]["bindings"].extend(policy({
                        ("roles/viewer", f"serviceAccount:{sdk}", None),
                    })["bindings"])
                else:
                    add_project_binding(refused, f"serviceAccount:{sdk}", "roles/viewer", ("storage.buckets.get",))
                with self.subTest(mode=check.__name__, change=change), self.assertRaises(trust.Invalid):
                    check(**refused)
            for domain, (role_name, permissions) in trust.SERVICE_AGENT_ROLES.items():
                data = make()
                member = f"serviceAccount:service-{N}@{domain}.iam.gserviceaccount.com"
                add_project_binding(data, member, role_name, permissions)
                check(**data)
                extra = copy.deepcopy(data)
                add_project_binding(extra, member, "roles/viewer", ("storage.buckets.get",))
                with self.subTest(mode=check.__name__, agent=domain), self.assertRaises(trust.Invalid):
                    check(**extra)
                extra = copy.deepcopy(data)
                extra["bucket_policy"]["bindings"].extend(policy({
                    ("roles/storage.objectViewer", member, None),
                })["bindings"])
                with self.subTest(mode=check.__name__, agent=domain, scope="bucket"), self.assertRaises(trust.Invalid):
                    check(**extra)
                extra = copy.deepcopy(data)
                add_ancestor_chain(extra)
                extra["role_definitions"].append(role("roles/viewer", {"storage.buckets.get"}))
                extra["ancestors"][1]["policy"]["bindings"].extend(policy({
                    ("roles/viewer", member, None),
                })["bindings"])
                with self.subTest(mode=check.__name__, agent=domain, scope="folder"), self.assertRaises(trust.Invalid):
                    check(**extra)
            data = make()
            add_project_binding(data, f"serviceAccount:service-{N}@unlisted.iam.gserviceaccount.com",
                                "roles/storage.admin", ("storage.objects.delete",))
            with self.assertRaises(trust.Invalid):
                check(**data)

    def test_private_inventory_shows_writers_but_not_owner(self):
        data = fixture()
        add_ancestor_chain(data)
        data["role_definitions"].append(role("organizations/22/roles/writer", {"storage.objects.delete"}))
        data["ancestors"][-1]["policy"]["bindings"].extend(policy({
            ("organizations/22/roles/writer", "group:untrusted@example.invalid", None),
        })["bindings"])
        output = io.StringIO()
        with redirect_stdout(output):
            trust.report_state_authorities(P, N, OWNER_HASH, data["project_policy"], data["ancestors"],
                                           B, data["bucket_policy"], data["accounts"], data["account_policies"],
                                           data["role_definitions"], data["managed_folders"],
                                           data["managed_folder_policies"], data["hmac_keys"])
        text = output.getvalue()
        self.assertIn("group:untrusted@example.invalid", text)
        self.assertIn("organization/22", text)
        self.assertIn("bucket via project", text)
        self.assertIn("<pinned owner>", text)
        self.assertNotIn(OWNER.casefold(), text.casefold())
        self.assertNotIn(OWNER_HASH, text)

    def test_private_inventory_names_folder_writers_and_hmac_principals(self):
        data = fixture()
        add_project_binding(data, "group:via-viewer@example.invalid", "roles/viewer", ("storage.buckets.get",))
        data["managed_folders"] = [{"name": "collector/runtime/"}, {"name": "unrelated/"}]
        data["managed_folder_policies"] = [
            {"name": "collector/runtime/", "policy": folder_policy("collector/runtime/", {
                ("roles/storage.legacyObjectOwner", "group:folder-writers@example.invalid", None),
                ("roles/storage.legacyObjectOwner", f"projectViewer:{P}", None),
            })},
            {"name": "unrelated/", "policy": folder_policy("unrelated/", {
                ("roles/storage.legacyObjectOwner", "user:other@example.invalid", None),
            })},
        ]
        data["hmac_keys"] = [{"accessId": "GOOG1X", "state": "ACTIVE",
                              "serviceAccountEmail": "keyholder@example.invalid"}]
        output = io.StringIO()
        with redirect_stdout(output):
            trust.report_state_authorities(P, N, OWNER_HASH, data["project_policy"], data["ancestors"],
                                           B, data["bucket_policy"], data["accounts"], data["account_policies"],
                                           data["role_definitions"], data["managed_folders"],
                                           data["managed_folder_policies"], data["hmac_keys"])
        rows = [json.loads(line) for line in output.getvalue().splitlines() if line.startswith("{")]
        matching = next(row for row in rows if row["principal"] == "group:folder-writers@example.invalid")
        unrelated = next(row for row in rows if row["principal"] == "user:other@example.invalid")
        self.assertTrue(matching["may_apply_to_state_prefix"])
        self.assertFalse(unrelated["may_apply_to_state_prefix"])
        expanded = next(row for row in rows if row["principal"] == "group:via-viewer@example.invalid")
        self.assertTrue(expanded["may_apply_to_state_prefix"])
        self.assertIn("managed-folder/collector/runtime/ via project", expanded["scope"])
        self.assertTrue(any(row["principal"] == "serviceAccount:keyholder@example.invalid" for row in rows))
        for check, make in ((trust.check_gcp, fixture), (trust.check_preflight, preflight_fixture)):
            refused = make()
            refused.update(managed_folders=data["managed_folders"],
                           managed_folder_policies=data["managed_folder_policies"])
            with self.subTest(mode=check.__name__), self.assertRaisesRegex(trust.Invalid, "managed folders"):
                check(**refused)

    def test_folder_policy_identity_and_roles_must_be_complete(self):
        name = "collector/runtime/"
        valid = folder_policy(name, {("roles/storage.legacyObjectOwner", "group:other@example.invalid", None)})
        for mutation in (
            lambda p: p.pop("resourceId"),
            lambda p: p.update(resourceId="projects/_/buckets/other/managedFolders/" + name),
            lambda p: p.update(kind="wrong"),
            lambda p: p.update(version=True),
            lambda p: p.pop("etag"),
            lambda p: p.update(bindings=None),
        ):
            bad = copy.deepcopy(valid)
            mutation(bad)
            with self.assertRaises(trust.Invalid):
                trust.storage_evidence(B, [{"name": name}], [{"name": name, "policy": bad}], [])
        data = fixture()
        data["managed_folders"] = [{"name": name}]
        data["managed_folder_policies"] = [{"name": name, "policy": folder_policy(name, {
            ("projects/stoop-metrics/roles/missing", "group:other@example.invalid", None),
        })}]
        with self.assertRaisesRegex(trust.Invalid, "role definition unavailable"):
            trust.check_gcp(**data)


class PassesTrustTest(unittest.TestCase):
    def configured(self):
        data = fixture()
        email = trust.account(P, trust.PASSES_IDENTITY)
        data["accounts"].append({"email": email})
        data["keys"][email] = []
        data["account_policies"][email] = policy({
            ("roles/iam.serviceAccountTokenCreator", f"serviceAccount:{email}", None),
            ("roles/iam.serviceAccountUser", f"serviceAccount:{trust.account(P, 'deploy-apply')}", None),
        })
        data["project_policy"] = policy(trust.expected_project_bindings(P, include_passes=True) | {("roles/owner", OWNER, None)})
        data["ancestors"][0]["policy"] = data["project_policy"]
        data["role_definitions"].append(role("roles/iam.serviceAccountTokenCreator", {
            "iam.serviceAccounts.getAccessToken", "iam.serviceAccounts.getOpenIdToken",
            "iam.serviceAccounts.implicitDelegation", "iam.serviceAccounts.signBlob", "iam.serviceAccounts.signJwt",
        }))
        return data

    def test_self_sign_and_act_as_are_exact_resource_grants(self):
        data = self.configured()
        trust.check_gcp(**data)
        email = trust.account(P, trust.PASSES_IDENTITY)
        for member in ("allUsers", "user:other@example.invalid", f"serviceAccount:{trust.account(P, 'run')}"):
            bad = copy.deepcopy(data)
            bad["account_policies"][email]["bindings"].extend(policy({
                ("roles/iam.serviceAccountTokenCreator", member, None),
            })["bindings"])
            with self.subTest(member=member), self.assertRaises(trust.Invalid):
                trust.check_gcp(**bad)
        for role_name in ("roles/iam.serviceAccountTokenCreator", "roles/iam.serviceAccountUser"):
            bad = copy.deepcopy(data)
            add_project_binding(bad, f"serviceAccount:{email}", role_name)
            bad["ancestors"][0]["policy"] = bad["project_policy"]
            with self.subTest(role=role_name), self.assertRaises(trust.Invalid):
                trust.check_gcp(**bad)
        for permissions in (set(), {"iam.serviceAccounts.signBlob", "iam.serviceAccounts.setIamPolicy"}):
            with self.assertRaises(trust.Invalid):
                trust.check_passes_token_permissions(permissions)

    def test_bucket_policy_and_retention_fail_closed(self):
        metadata = {
            "kind": "storage#bucket", "name": f"{P}-passes", "projectNumber": N, "location": "US-CENTRAL1",
            "storageClass": "STANDARD",
            "iamConfiguration": {"uniformBucketLevelAccess": {"enabled": True}, "publicAccessPrevention": "enforced"},
            "softDeletePolicy": {"retentionDurationSeconds": "0"},
            "lifecycle": {"rule": [
                {"action": {"type": "Delete"}, "condition": {"age": 1, "matchesPrefix": ["staging/"]}},
                {"action": {"type": "Delete"}, "condition": {"daysSinceCustomTime": 8, "matchesPrefix": ["verified/"]}},
            ]},
        }
        principal = f"serviceAccount:{trust.account(P, trust.PASSES_IDENTITY)}"
        good = policy({("roles/storage.objectUser", principal, None)})
        trust.check_passes_bucket(P, N, metadata, good)
        for mutate in (
            lambda m: m["iamConfiguration"].update(publicAccessPrevention="inherited"),
            lambda m: m["softDeletePolicy"].update(retentionDurationSeconds="604800"),
            lambda m: m["lifecycle"]["rule"][0]["condition"].update(age=30),
            lambda m: m.update(projectNumber="1"),
        ):
            bad = copy.deepcopy(metadata)
            mutate(bad)
            with self.assertRaises(trust.Invalid):
                trust.check_passes_bucket(P, N, bad, good)
        for member in ("allUsers", "user:other@example.invalid"):
            bad = policy({("roles/storage.objectUser", principal, None), ("roles/storage.objectViewer", member, None)})
            with self.assertRaises(trust.Invalid):
                trust.check_passes_bucket(P, N, metadata, bad)


if __name__ == "__main__":
    unittest.main()
