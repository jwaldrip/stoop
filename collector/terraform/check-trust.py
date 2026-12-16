#!/usr/bin/env python3
"""Fail closed on drift in the collector's GitHub and Google Cloud trust."""

import argparse
import hashlib
import hmac
import json
import re
import sys


PROJECT_ROLES = {
    "bootstrap-apply": {
        "roles/artifactregistry.admin", "roles/datastore.owner",
        "roles/firebasehosting.admin", "roles/firebaserules.admin",
        "roles/logging.configWriter", "roles/serviceusage.serviceUsageConsumer",
    },
    "deploy-apply": {
        "roles/run.admin", "roles/cloudscheduler.admin", "roles/datastore.indexAdmin",
        "roles/artifactregistry.writer", "roles/firebasehosting.admin",
        "roles/serviceusage.serviceUsageConsumer",
    },
    "plan": {
        "roles/run.viewer", "roles/logging.viewer", "roles/firebaserules.viewer",
        "roles/iam.workloadIdentityPoolViewer", "roles/firebasehosting.viewer",
    },
}
# Role definitions list permissions as `service.resource.verb` and, for newer and
# third-party services, as `<service domain>/resource.verb` (for example
# `iam.googleapis.com/workloadIdentityPools.get`, or a marketplace service's
# domain inside roles/owner and roles/editor). Both forms are accepted; the second
# form is dangerous unless its verb is on an exact read-only allowlist (prefix
# matching would pass getAccessToken and similar).
PERMISSION_FORMAT = re.compile(
    r"[A-Za-z0-9_]+(?:\.[A-Za-z0-9_]+){2,}"
    r"|[a-z0-9-]+(?:\.[a-z0-9-]+)+/[A-Za-z0-9_]+\.[A-Za-z0-9_]+")
SLASH_FORM_READ_VERBS = {"get", "list", "getIamPolicy", "getAttestationRules"}
IDENTITIES = ("plan", "bootstrap-apply", "deploy-apply", "run")
PASSES_IDENTITY = "passes-run"
REPORTS_IDENTITY = "reports-run"
REPORTS_SECRETS = frozenset({"stoop-reports-app-key", "stoop-reports-oauth-secret", "stoop-reports-session-key"})
WIF_IDENTITIES = ("plan", "bootstrap-apply", "deploy-apply")
RETIRED_IDENTITIES = ("apply", "bootstrap", "deploy", "proof")
ANCESTOR_READ_PERMISSIONS = {
    "resourcemanager.folders.getIamPolicy",
    "resourcemanager.organizations.getIamPolicy",
    "iam.roles.get",
    "orgpolicy.policies.list",
}
DANGEROUS_PERMISSIONS = {
    "iam.serviceAccounts.actAs", "iam.serviceAccounts.getAccessToken",
    "iam.serviceAccounts.getOpenIdToken", "iam.serviceAccounts.implicitDelegation",
    "iam.serviceAccounts.signBlob", "iam.serviceAccounts.signJwt",
    "iam.serviceAccounts.setIamPolicy", "iam.serviceAccountKeys.create",
    "iam.serviceAccountKeys.upload", "iam.roles.update", "iam.roles.undelete",
    "iam.workloadIdentityPoolProviders.create", "iam.workloadIdentityPoolProviders.update",
    "iam.workloadIdentityPoolProviders.undelete",
    "orgpolicy.policies.create", "orgpolicy.policies.delete", "orgpolicy.policies.update",
    "orgpolicy.policy.set",
    "resourcemanager.projects.move", "resourcemanager.folders.move",
    "resourcemanager.projects.setIamPolicy", "resourcemanager.folders.setIamPolicy",
    "resourcemanager.organizations.setIamPolicy",
}
SERVICE_AGENT_ROLES = {
    "serverless-robot-prod": ("roles/run.serviceAgent", {
        "iam.serviceAccounts.actAs", "iam.serviceAccounts.getAccessToken",
        "iam.serviceAccounts.getOpenIdToken", "iam.serviceAccounts.signBlob",
        "storage.buckets.update", "storage.objects.create", "storage.objects.delete",
        "storage.objects.update",
    }),
    "gcp-sa-cloudscheduler": ("roles/cloudscheduler.serviceAgent", {
        "iam.serviceAccounts.getAccessToken", "iam.serviceAccounts.getOpenIdToken",
    }),
    "gcp-sa-firebase": ("roles/firebase.managementServiceAgent", {
        "resourcemanager.projects.setIamPolicy", "storage.buckets.setIamPolicy", "storage.buckets.update",
    }),
    "gcp-sa-firestore": ("roles/firestore.serviceAgent", {
        "storage.objects.create", "storage.objects.delete",
    }),
    # Jason accepted this risk on 2026-12-05: Firebase Rules can create,
    # update and delete state objects, but its role cannot change bucket or
    # object IAM or bucket configuration.
    "firebase-rules": ("roles/firebaserules.system", {
        "storage.objects.create", "storage.objects.delete", "storage.objects.update",
    }),
}
ACCOUNT_ROLE_PERMISSIONS = {
    "roles/iam.workloadIdentityUser": {"iam.serviceAccounts.getAccessToken", "iam.serviceAccounts.getOpenIdToken"},
    "roles/iam.serviceAccountUser": {"iam.serviceAccounts.actAs"},
}
PROOF_PERMISSIONS = {
    "artifactregistry.repositories.get", "cloudscheduler.jobs.get",
    "datastore.databases.getMetadata", "datastore.indexes.get", "datastore.indexes.list",
    "datastore.schemas.get", "datastore.schemas.list", "firebase.projects.get",
    "iam.roles.get", "iam.serviceAccountKeys.list", "iam.serviceAccounts.getIamPolicy", "iam.serviceAccounts.list",
    "orgpolicy.policies.get", "orgpolicy.policies.list",
    "resourcemanager.projects.get", "resourcemanager.projects.getIamPolicy",
    "secretmanager.secrets.get", "secretmanager.secrets.getIamPolicy", "secretmanager.versions.get",
    "serviceusage.services.use", "storage.buckets.get", "storage.buckets.getIamPolicy",
    "storage.hmacKeys.list", "storage.managedFolders.getIamPolicy", "storage.managedFolders.list",
}
SDK_ROLE = "roles/firebase.sdkAdminServiceAgent"
SDK_STORAGE_AUTHORITY = {
    "storage.buckets.delete", "storage.buckets.update",
    "storage.folders.create", "storage.folders.delete", "storage.folders.rename",
    "storage.managedFolders.create", "storage.managedFolders.delete", "storage.managedFolders.update",
    "storage.multipartUploads.abort", "storage.multipartUploads.create",
    "storage.objects.create", "storage.objects.createContext", "storage.objects.delete",
    "storage.objects.deleteContext", "storage.objects.move", "storage.objects.overrideUnlockedRetention",
    "storage.objects.restore", "storage.objects.setIamPolicy", "storage.objects.setRetention",
    "storage.objects.update", "storage.objects.updateContext",
}
REPOSITORY = "jwaldrip/stoop"
IMMUTABLE_REPO = "repo:jwaldrip@43164/stoop@1461965814"
CALLER = f"{REPOSITORY}/.github/workflows/collector.yml@refs/heads/main"
DEPLOY = f"{REPOSITORY}/.github/workflows/collector-deploy.yml@refs/heads/main"
MAPPING_IDENTITY = (
    f"assertion.sub == '{IMMUTABLE_REPO}:environment:production-bootstrap' && assertion.job_workflow_ref == '{DEPLOY}' ? 'bootstrap-apply' : "
    f"assertion.sub == '{IMMUTABLE_REPO}:environment:production' && assertion.job_workflow_ref == '{DEPLOY}' ? 'deploy-apply' : "
    f"assertion.sub == '{IMMUTABLE_REPO}:ref:refs/heads/main' && assertion.job_workflow_ref == '{DEPLOY}' ? 'plan' : 'none'"
)
ATTRIBUTE_CONDITION = (
    "assertion.repository_id == '1461965814' && assertion.repository_owner_id == '43164' && "
    "assertion.event_name == 'push' && assertion.ref == 'refs/heads/main' && "
    f"assertion.workflow_ref == '{CALLER}' && attribute.stoop_identity != 'none'"
)
ATTRIBUTE_MAPPING = {"google.subject": "assertion.sub", "attribute.stoop_identity": MAPPING_IDENTITY}
ISSUER = "https://token.actions.githubusercontent.com"


class Invalid(ValueError):
    pass


def require(ok, reason):
    if not ok:
        raise Invalid(reason)


def require_principal(ok, reason, principal):
    if not ok:
        error = Invalid(reason)
        error.principal = principal
        raise error


def state_authority(permissions):
    result = set()
    for permission in permissions:
        require(isinstance(permission, str) and PERMISSION_FORMAT.fullmatch(permission) is not None,
                "invalid role permissions")
        if (permission.startswith("storage.") and permission != "storage.buckets.create"
                and not permission.rsplit(".", 1)[-1].startswith(("get", "list", "view"))):
            result.add(permission)
    return result


def dangerous_permissions(permissions):
    authority = state_authority(permissions)
    unclassified = {permission for permission in permissions if "/" in permission
                    and permission.rsplit(".", 1)[-1] not in SLASH_FORM_READ_VERBS}
    return (set(permissions) & DANGEROUS_PERMISSIONS) | authority | unclassified


def check_passes_token_permissions(permissions):
    permitted = {"iam.serviceAccounts.getAccessToken", "iam.serviceAccounts.getOpenIdToken",
                 "iam.serviceAccounts.implicitDelegation", "iam.serviceAccounts.signBlob",
                 "iam.serviceAccounts.signJwt"}
    require("iam.serviceAccounts.signBlob" in permissions and dangerous_permissions(permissions) <= permitted,
            "passes token creator role differs")


def check_bucket_metadata(number, bucket, metadata):
    require(isinstance(number, str) and re.fullmatch(r"[0-9]+", number) is not None,
            "invalid project number")
    metadata = obj(metadata, "state bucket metadata")
    project_number = metadata.get("projectNumber")
    require((isinstance(project_number, str) and re.fullmatch(r"[0-9]+", project_number) is not None)
            or (isinstance(project_number, int) and not isinstance(project_number, bool) and project_number >= 0),
            "state bucket project is unknown")
    require(str(project_number) == number, "state bucket belongs to a different project")
    require(metadata.get("kind") == "storage#bucket" and metadata.get("name") == bucket,
            "state bucket metadata differs")
    iam = obj(metadata.get("iamConfiguration"), "state bucket IAM configuration")
    ubla = obj(iam.get("uniformBucketLevelAccess"), "state bucket uniform access")
    versioning = obj(metadata.get("versioning"), "state bucket versioning")
    require(ubla.get("enabled") is True and iam.get("publicAccessPrevention") == "enforced"
            and versioning.get("enabled") is True, "state bucket metadata differs")


def check_passes_bucket(project, number, metadata, policy, allow_missing=False):
    bucket = f"{project}-passes"
    metadata = obj(metadata, "passes bucket metadata")
    require(metadata.get("kind") == "storage#bucket" and metadata.get("name") == bucket
            and str(metadata.get("projectNumber")) == number
            and metadata.get("location", "").upper() == "US-CENTRAL1"
            and metadata.get("storageClass") == "STANDARD", "passes bucket identity differs")
    iam = obj(metadata.get("iamConfiguration"), "passes bucket IAM configuration")
    require(obj(iam.get("uniformBucketLevelAccess"), "passes bucket uniform access").get("enabled") is True
            and iam.get("publicAccessPrevention") == "enforced", "passes bucket must be private")
    require(not (metadata.get("versioning") or {}).get("enabled", False)
            and not metadata.get("retentionPolicy"), "passes bucket must not retain old versions")
    soft_delete = obj(metadata.get("softDeletePolicy"), "passes soft delete policy")
    require(str(soft_delete.get("retentionDurationSeconds")) == "0", "passes bucket soft delete must be disabled")
    lifecycle = obj(metadata.get("lifecycle"), "passes lifecycle")
    rules = array(lifecycle.get("rule"), "passes lifecycle rules")
    expected_rules = [
        {"action": {"type": "Delete"}, "condition": {"age": 1, "matchesPrefix": ["staging/"]}},
        {"action": {"type": "Delete"}, "condition": {"daysSinceCustomTime": 8, "matchesPrefix": ["verified/"]}},
    ]
    require(len(rules) == 2 and all(rule in rules for rule in expected_rules), "passes lifecycle differs")
    entries = binding_entries(policy, "passes bucket policy")
    runtime = ("roles/storage.objectUser", f"serviceAccount:{account(project, PASSES_IDENTITY)}", None)
    defaults = {
        ("roles/storage.legacyBucketOwner", f"projectOwner:{project}", None),
        ("roles/storage.legacyBucketOwner", f"projectEditor:{project}", None),
        ("roles/storage.legacyBucketReader", f"projectViewer:{project}", None),
        ("roles/storage.legacyObjectOwner", f"projectOwner:{project}", None),
        ("roles/storage.legacyObjectOwner", f"projectEditor:{project}", None),
        ("roles/storage.legacyObjectReader", f"projectViewer:{project}", None),
    }
    require(entries <= defaults | {runtime} and (allow_missing or runtime in entries),
            "passes bucket IAM bindings differ")


def storage_evidence(bucket, managed_folders, managed_folder_policies, hmac_keys):
    names = []
    for item in array(managed_folders, "managed folders"):
        item = obj(item, "managed folder")
        require(isinstance(item.get("name"), str) and bool(item["name"]), "invalid managed folder")
        names.append(item["name"])
    require(len(names) == len(set(names)), "duplicate managed folder")
    policies = {}
    for item in array(managed_folder_policies, "managed folder policies"):
        item = obj(item, "managed folder policy inventory")
        name = item.get("name")
        require(isinstance(name, str) and name in names and name not in policies,
                "managed folder policy inventory incomplete")
        policy = obj(item.get("policy"), "managed folder policy")
        version = policy.get("version")
        require(policy.get("kind") == "storage#policy"
                and policy.get("resourceId") == f"projects/_/buckets/{bucket}/managedFolders/{name}"
                and isinstance(version, int) and not isinstance(version, bool) and version in (0, 1, 3)
                and isinstance(policy.get("etag"), str) and bool(policy["etag"]),
                "managed folder policy inventory incomplete")
        policies[name] = binding_entries(policy, "managed folder policy")
    require(set(policies) == set(names), "managed folder policy inventory incomplete")
    keys = array(hmac_keys, "HMAC keys")
    for item in keys:
        item = obj(item, "HMAC key")
        email = item.get("serviceAccountEmail")
        require(isinstance(item.get("accessId"), str) and bool(item["accessId"])
                and isinstance(item.get("state"), str) and item["state"] in {"ACTIVE", "INACTIVE"}
                and isinstance(email, str) and re.fullmatch(r"[A-Za-z0-9._-]+@[A-Za-z0-9.-]+", email) is not None,
                "HMAC key principal inventory incomplete")
    return policies, keys


def check_storage_inventories(bucket, managed_folders, managed_folder_policies, hmac_keys, roles):
    policies, keys = storage_evidence(bucket, managed_folders, managed_folder_policies, hmac_keys)
    for entries in policies.values():
        for role, _, _ in entries:
            require(role in roles, "managed folder role definition unavailable")
    if policies:
        principals = sorted({member for entries in policies.values() for role, member, _ in entries
                             if dangerous_permissions(roles[role])})
        require_principal(False, "state bucket has managed folders", principals or None)
    if keys:
        require_principal(False, "collector project has HMAC keys",
                          sorted({"serviceAccount:" + key["serviceAccountEmail"] for key in keys}))


def load(path):
    try:
        with open(path, encoding="utf-8") as stream:
            return json.load(stream)
    except (OSError, ValueError) as exc:
        raise Invalid("cannot read trust evidence JSON") from exc


def array(value, what):
    require(isinstance(value, list), f"{what} must be an array")
    return value


def obj(value, what):
    require(isinstance(value, dict), f"{what} must be an object")
    return value


def check_environment(environment, policies):
    env = obj(environment, "environment")
    require(env.get("name") in {"production", "production-bootstrap"}, "wrong environment")
    require(env.get("can_admins_bypass") is False, "environment must prohibit admin bypass")
    require(env.get("deployment_branch_policy") == {
        "protected_branches": False, "custom_branch_policies": True,
    }, "environment branch policy differs")
    rules = array(env.get("protection_rules"), "environment protection_rules")
    # Deployment is gated by code (trust checks, plans, readiness), not by a human approval.
    for rule in rules:
        require(isinstance(rule, dict), "invalid environment rule")
        require(rule.get("type") != "required_reviewers", "environment must not require a reviewer")
        require(rule.get("type") == "branch_policy" or
                (rule.get("type") == "wait_timer" and rule.get("wait_timer") == 0),
                "unexpected environment protection rule")
    p = obj(policies, "branch policies")
    branch_policies = array(p.get("branch_policies"), "branch_policies")
    require(p.get("total_count") == 1 and len(branch_policies) == 1, "environment must have exactly one branch policy")
    branch = obj(branch_policies[0], "branch policy")
    require(branch.get("name") == "main" and branch.get("type") == "branch", "environment branch must be main")


def account(project, identity):
    return f"stoop-metrics-{identity}@{project}.iam.gserviceaccount.com"


def condition(title, expression):
    return (title, expression)


def binding_entries(policy, label):
    policy = obj(policy, label)
    entries = []
    for binding in array(policy.get("bindings", []), f"{label} bindings"):
        binding = obj(binding, f"{label} binding")
        role = binding.get("role")
        require(isinstance(role, str) and role, f"{label} role invalid")
        members = array(binding.get("members"), f"{label} members")
        require(bool(members), f"{label} empty members")
        raw_condition = binding.get("condition")
        if raw_condition is None:
            cond = None
        else:
            raw_condition = obj(raw_condition, f"{label} condition")
            require(isinstance(raw_condition.get("title"), str) and isinstance(raw_condition.get("expression"), str),
                    f"{label} condition invalid")
            cond = condition(raw_condition["title"], raw_condition["expression"])
        for member in members:
            require(isinstance(member, str) and member, f"{label} member invalid")
            entries.append((role, member, cond))
    require(len(entries) == len(set(entries)), f"{label} duplicate binding")
    return set(entries)


def exact_policy(policy, expected, label):
    require(binding_entries(policy, label) == expected, f"{label} bindings differ")


def provider_name(number):
    return f"projects/{number}/locations/global/workloadIdentityPools/stoop-github/providers/stoop-main"


def pool_name(number):
    return f"projects/{number}/locations/global/workloadIdentityPools/stoop-github"


def expected_project_bindings(project, include_passes=False, include_reports=False):
    expected = set()
    for ident, roles in PROJECT_ROLES.items():
        for role in roles:
            expected.add((role, f"serviceAccount:{account(project, ident)}", None))
    expected.add((f"projects/{project}/roles/stoopMetricsProofReader", f"serviceAccount:{account(project, 'plan')}", None))
    expected.add(("roles/datastore.user", f"serviceAccount:{account(project, 'run')}", condition(
        "stoop-metrics-collector-database", f"resource.name=='projects/{project}/databases/(default)'")))
    if include_passes:
        expected.add(("roles/datastore.user", f"serviceAccount:{account(project, PASSES_IDENTITY)}", condition(
            "stoop-passes-database", f"resource.name=='projects/{project}/databases/(default)'")))
    if include_reports:
        expected.add(("roles/datastore.user", f"serviceAccount:{account(project, REPORTS_IDENTITY)}", condition(
            "stoop-reports-database", f"resource.name=='projects/{project}/databases/reports'")))
    return expected


def expected_bucket_bindings(project, bucket):
    plan = f"serviceAccount:{account(project, 'plan')}"
    result = set()
    for root in ("bootstrap", "runtime"):
        ident = "bootstrap-apply" if root == "bootstrap" else "deploy-apply"
        apply = f"serviceAccount:{account(project, ident)}"
        result.add(("roles/storage.legacyBucketReader", apply, None))
        result.add(("roles/storage.objectUser", apply, condition(
            f"stoop-metrics-{root}-state", f"resource.name.startsWith('projects/_/buckets/{bucket}/objects/collector/{root}/')")))
        result.add(("roles/storage.objectViewer", plan, condition(
            f"stoop-metrics-{root}-plan-state", f"resource.name=='projects/_/buckets/{bucket}/objects/collector/{root}/default.tfstate'")))
    return result


def canonical_proof_role(name, project, number):
    if number is not None and name == f"projects/{number}/roles/stoopMetricsProofReader":
        return f"projects/{project}/roles/stoopMetricsProofReader"
    return name


def canonical_entries(entries, project, number):
    result = {(canonical_proof_role(role, project, number), member, cond) for role, member, cond in entries}
    require(len(result) == len(entries), "duplicate role binding after normalization")
    return result


def check_proof_role(project, role, number=None):
    role = obj(role, "proof role")
    require(number is None or (isinstance(number, str) and re.fullmatch(r"[0-9]+", number) is not None),
            "invalid project number")
    name = canonical_proof_role(role.get("name"), project, number)
    require(name == f"projects/{project}/roles/stoopMetricsProofReader", "proof role name differs")
    require(role.get("stage") == "GA" and role.get("deleted", False) is False, "proof role is not active")
    permissions = array(role.get("includedPermissions"), "proof role permissions")
    require(len(permissions) == len(PROOF_PERMISSIONS) and set(permissions) == PROOF_PERMISSIONS,
            "proof role permissions differ")


def check_key_policy(project, number, policy, constraint):
    policy = obj(policy, "effective key policy")
    name = policy.get("name")
    require(isinstance(name, str) and name in {
        f"projects/{project}/policies/{constraint}", f"projects/{number}/policies/{constraint}",
    }, "effective key policy name differs")
    require(policy.get("alternate") is None, "effective key policy has unsupported alternate rules")
    spec = obj(policy.get("spec"), "effective key policy spec")
    require(set(spec) <= {"etag", "updateTime", "rules", "reset", "inheritFromParent"},
            "effective key policy contains unknown fields")
    require(spec.get("reset", False) is False and spec.get("inheritFromParent", False) is False,
            "effective key policy is reset or inherited")
    rules = array(spec.get("rules"), "effective key policy rules")
    require(len(rules) == 1 and isinstance(rules[0], dict) and set(rules[0]) == {"enforce"}
            and rules[0]["enforce"] is True, "effective key policy must be unconditionally enforced")


def check_key_policy_sources(project, number, ancestors, sources):
    expected_scopes = {(item["type"], item["id"]) for item in ancestors}
    sources = array(sources, "key policy source inventories")
    seen_scopes = set()
    target_constraints = {"iam.disableServiceAccountKeyCreation", "iam.disableServiceAccountKeyUpload"}
    source_values = {constraint: {} for constraint in target_constraints}
    for source in sources:
        source = obj(source, "key policy source inventory")
        kind, ident = source.get("type"), source.get("id")
        require(isinstance(kind, str) and isinstance(ident, str) and (kind, ident) in expected_scopes,
                "unexpected key policy source scope")
        require((kind, ident) not in seen_scopes, "duplicate key policy source scope")
        seen_scopes.add((kind, ident))
        if kind == "project":
            prefixes = {f"projects/{project}/policies/", f"projects/{number}/policies/"}
        else:
            prefixes = {f"{kind}s/{ident}/policies/"}
        names = set()
        for policy in array(source.get("policies"), "source policies"):
            policy = obj(policy, "source policy")
            name = policy.get("name")
            require(isinstance(name, str), "source policy name missing")
            matches = [name[len(prefix):] for prefix in prefixes if name.startswith(prefix)]
            require(len(matches) == 1 and re.fullmatch(r"[A-Za-z0-9_.-]+", matches[0]) is not None,
                    "source policy name or scope differs")
            constraint = matches[0]
            require(constraint not in names, "duplicate source policy")
            names.add(constraint)
            if constraint not in target_constraints:
                continue
            require(policy.get("alternate") is None, "source key policy has unsupported alternate rules")
            spec = obj(policy.get("spec"), "source key policy spec")
            require(set(spec) <= {"etag", "updateTime", "rules", "reset", "inheritFromParent"},
                    "source key policy contains unknown fields")
            require(spec.get("reset", False) is False and spec.get("inheritFromParent", False) is False,
                    "source key policy is reset or inherited")
            rules = array(spec.get("rules"), "source key policy rules")
            require(len(rules) == 1 and isinstance(rules[0], dict) and set(rules[0]) == {"enforce"}
                    and isinstance(rules[0]["enforce"], bool),
                    "source key policy must be unconditional")
            source_values[constraint][(kind, ident)] = rules[0]["enforce"]
    require(seen_scopes == expected_scopes, "key policy source inventory incomplete")
    for constraint in target_constraints:
        for item in ancestors:
            scope = (item["type"], item["id"])
            if scope in source_values[constraint]:
                require(source_values[constraint][scope] is True,
                        "source key policy contradicts effective enforcement")
                break


def role_index(definitions, project, number):
    result = {}
    for definition in array(definitions, "role definitions"):
        definition = obj(definition, "role definition")
        name = definition.get("name")
        require(isinstance(name, str) and re.fullmatch(
            r"(?:roles/[A-Za-z0-9_.]+|projects/(?:[a-z][a-z0-9-]*|[0-9]+)/roles/[A-Za-z0-9_.]+|"
            r"organizations/[0-9]+/roles/[A-Za-z0-9_.]+)", name) is not None,
            "invalid role definition name")
        name = canonical_proof_role(name, project, number)
        permissions = array(definition.get("includedPermissions"), "role permissions")
        require(all(isinstance(permission, str) and PERMISSION_FORMAT.fullmatch(permission) is not None
                    for permission in permissions) and len(permissions) == len(set(permissions)),
                "invalid role permissions")
        require(name not in result, "duplicate role definition")
        require(definition.get("deleted", False) is False and definition.get("stage") != "DELETED",
                "role definition is deleted")
        result[name] = set(permissions)
    return result


def check_planned_roles(roles):
    project_roles = set().union(*PROJECT_ROLES.values(), {"roles/datastore.user"})
    for role in project_roles:
        require(role in roles, "planned project role definition unavailable")
        require(not dangerous_permissions(roles[role]), "collector role has dangerous planned project permissions")
        require("secretmanager.versions.access" not in roles[role],
                "collector project role must not read secret payloads")
    for role, allowed_permissions in ACCOUNT_ROLE_PERMISSIONS.items():
        require(role in roles, "planned account role definition unavailable")
        require(dangerous_permissions(roles[role]) <= allowed_permissions,
                "planned account role has unexpected dangerous permissions")
    for role in ("roles/storage.legacyBucketReader", "roles/storage.objectViewer", "roles/storage.objectUser"):
        require(role in roles, "planned bucket role definition unavailable")
        authority = dangerous_permissions(roles[role])
        if role == "roles/storage.objectUser":
            allowed_prefixes = ("storage.objects.", "storage.multipartUploads.",
                                "storage.folders.", "storage.managedFolders.")
            require(all("/" not in permission and permission.startswith(allowed_prefixes) and permission not in {
                "storage.objects.setIamPolicy", "storage.managedFolders.setIamPolicy",
            } for permission in authority), "collector bucket role exceeds its reviewed scope")
        else:
            require(not authority, "collector bucket role exceeds its reviewed scope")


def check_owner_hash(owner_sha256):
    require(isinstance(owner_sha256, str) and re.fullmatch(r"[0-9a-f]{64}", owner_sha256) is not None,
            "owner SHA-256 must be 64 lowercase hexadecimal characters")


def owner_digest(member):
    email = member[len("user:"):]
    require(bool(re.fullmatch(r"[^\s@:]+@[^\s@:]+", email)), "invalid user principal")
    try:
        return hashlib.sha256(("user:" + email.casefold()).encode("utf-8")).hexdigest()
    except UnicodeEncodeError as exc:
        raise Invalid("invalid user principal") from exc


def is_pool_principal(member):
    return "workloadidentitypools/stoop-github" in member.casefold()



def is_sdk_member(member, project):
    return re.fullmatch(r"serviceaccount:firebase-adminsdk-[a-z0-9_-]+@"
                        + re.escape(project.casefold()) + r"\.iam\.gserviceaccount\.com",
                        member.casefold()) is not None


def is_owner(member, owner_sha256):
    return member.startswith("user:") and hmac.compare_digest(owner_digest(member), owner_sha256)

def is_service_agent_binding(member, number, role, permissions):
    for domain, (allowed_role, allowed_permissions) in SERVICE_AGENT_ROLES.items():
        expected = f"serviceaccount:service-{number}@{domain}.iam.gserviceaccount.com"
        if member.casefold() == expected and role == allowed_role:
            return dangerous_permissions(permissions) <= allowed_permissions
    return False


def check_scope(entries, scope, project, number, roles, owner_sha256, sdk_account=None):
    collectors = {f"serviceaccount:{account(project, ident)}".casefold() for ident in (*IDENTITIES, PASSES_IDENTITY, REPORTS_IDENTITY)}
    retired = {f"serviceaccount:{account(project, ident)}".casefold() for ident in RETIRED_IDENTITIES}
    plan = f"serviceaccount:{account(project, 'plan')}".casefold()
    read_permissions = set()
    for role, member, cond in entries:
        role = canonical_proof_role(role, project, number)
        require(role in roles, f"{scope} role definition unavailable")
        permissions = roles[role]
        canonical = member.casefold()
        require_principal(canonical not in {"allusers", "allauthenticatedusers"},
                          f"public {scope} IAM binding", member)
        require_principal(not is_pool_principal(member), f"pool principal has {scope} IAM binding", member)
        require_principal(canonical not in retired, f"retired identity has {scope} IAM binding", member)
        for domain, (agent_role, _) in SERVICE_AGENT_ROLES.items():
            if canonical == f"serviceaccount:service-{number}@{domain}.iam.gserviceaccount.com":
                require_principal(scope == "project" and role == agent_role and cond is None,
                                  "Google service agent grant differs", member)
        if scope != "project" and canonical in collectors:
            require_principal(canonical == plan and permissions <= ANCESTOR_READ_PERMISSIONS,
                              "collector identity has an unsafe inherited IAM binding", member)
            require_principal(cond is None, "conditional ancestor reader binding", member)
            read_permissions.update(permissions)
        if dangerous_permissions(permissions):
            require_principal(cond is None, f"conditional dangerous {scope} IAM binding", member)
            require_principal(canonical not in collectors, f"collector role has dangerous {scope} permissions", member)
            if scope == "project" and is_service_agent_binding(member, number, role, permissions):
                continue
            if (scope == "project" and sdk_account is not None
                    and canonical == f"serviceaccount:{sdk_account}".casefold()
                    and role == SDK_ROLE and dangerous_permissions(permissions) <= SDK_STORAGE_AUTHORITY):
                continue
            require_principal(is_owner(member, owner_sha256),
                              f"untrusted principal has dangerous {scope} permissions", member)
    return read_permissions


def check_ancestors(project, number, policies, project_entries, roles, owner_sha256, complete):
    policies = array(policies, "ancestor policies")
    require(bool(policies), "ancestor inventory is empty")
    seen = set()
    scopes = []
    ancestor_entries = set()
    for index, item in enumerate(policies):
        item = obj(item, "ancestor")
        kind, ident = item.get("type"), item.get("id")
        require(kind in {"project", "folder", "organization"}, "unknown ancestor type")
        require(isinstance(ident, str) and ident, "ancestor missing id")
        require((kind, ident) not in seen, "duplicate ancestor")
        seen.add((kind, ident))
        if index == 0:
            require(kind == "project" and ident == project, "ancestor inventory must start with the project")
        else:
            require(kind != "project" and re.fullmatch(r"[0-9]+", ident) is not None,
                    "invalid ancestor identity")
        if kind == "organization":
            require(index == len(policies) - 1, "organization must be the outermost ancestor")
        entries = canonical_entries(binding_entries(item.get("policy"), "ancestor policy"), project, number)
        if kind == "project":
            require(entries == project_entries, "project and ancestor policy inventories differ")
        else:
            scopes.append((kind, check_scope(entries, kind, project, number, roles, owner_sha256)))
            ancestor_entries.update(entries)
    if complete:
        inherited = set()
        for kind, granted in reversed(scopes):
            inherited.update(granted)
            permission = f"resourcemanager.{kind}s.getIamPolicy"
            require(permission in inherited, f"plan cannot read {kind} IAM policy")
            require("orgpolicy.policies.list" in inherited, f"plan cannot list {kind} organization policies")
    return ancestor_entries


def check_iam(project, number, owner_sha256, account_policies, project_policy, ancestors,
              role_definitions, secret_policy, accounts, keys, bucket, bucket_policy,
              bucket_metadata, managed_folders, managed_folder_policies, hmac_keys, key_creation_policy, key_upload_policy,
              key_policy_sources, complete, provider_verified, reports_policies=None, reports_provisioned=False):
    require(isinstance(project, str) and re.fullmatch(r"[a-z][a-z0-9-]{4,28}[a-z0-9]", project) is not None,
            "invalid project id")
    require(isinstance(number, str) and re.fullmatch(r"[0-9]+", number) is not None, "invalid project number")
    check_owner_hash(owner_sha256)
    require(isinstance(bucket, str) and re.fullmatch(r"[a-z0-9][a-z0-9._-]{1,220}[a-z0-9]", bucket)
            and ".." not in bucket, "invalid bucket")
    check_bucket_metadata(number, bucket, bucket_metadata)
    check_key_policy(project, number, key_creation_policy, "iam.disableServiceAccountKeyCreation")
    check_key_policy(project, number, key_upload_policy, "iam.disableServiceAccountKeyUpload")
    roles = role_index(role_definitions, project, number)
    check_planned_roles(roles)
    check_storage_inventories(bucket, managed_folders, managed_folder_policies, hmac_keys, roles)

    accounts = array(accounts, "service account list")
    emails = []
    for item in accounts:
        item = obj(item, "service account")
        email = item.get("email")
        require(isinstance(email, str) and re.fullmatch(r"[A-Za-z0-9._-]+@[A-Za-z0-9.-]+", email) is not None,
                "invalid service account inventory")
        if email.casefold() in {account(project, ident).casefold() for ident in (*IDENTITIES, PASSES_IDENTITY, REPORTS_IDENTITY)}:
            require(item.get("disabled", False) is False, "required service account disabled")
        emails.append(email)
    require(len(emails) == len({email.casefold() for email in emails}), "duplicate service account")
    has_reports = account(project, REPORTS_IDENTITY).casefold() in {email.casefold() for email in emails}
    require(has_reports == reports_provisioned, "reports identity must match the provisioning decision")
    if reports_provisioned:
        require(isinstance(reports_policies, dict) and set(reports_policies) == REPORTS_SECRETS,
                "reports secret policy inventory incomplete")
        for name, policy in reports_policies.items():
            actual = binding_entries(policy, f"{name} policy")
            expected = {("roles/secretmanager.secretAccessor", f"serviceAccount:{account(project, REPORTS_IDENTITY)}", None)}
            require(actual == expected, f"{name} policy bindings differ")
    else:
        require(not reports_policies, "unexpected reports secret policy inventory")
    sdk_accounts = [email for email in emails if is_sdk_member(f"serviceAccount:{email}", project)]
    require(len(sdk_accounts) <= 1, "multiple Firebase Admin SDK accounts")
    sdk_account = sdk_accounts[0] if sdk_accounts else None
    required = {account(project, ident).casefold() for ident in IDENTITIES}
    if complete:
        require(required <= {email.casefold() for email in emails}, "missing required service account")
    require(isinstance(account_policies, dict) and set(account_policies) == set(emails),
            "account policy inventory must cover every service account")
    require(isinstance(keys, dict) and set(keys) == set(emails),
            "key inventory must cover every service account")
    retired = {f"serviceaccount:{account(project, ident)}".casefold() for ident in RETIRED_IDENTITIES}
    for email in emails:
        require_principal(array(keys[email], "service account keys") == [],
                          "user-managed service account key exists", "serviceAccount:" + email)
        actual = binding_entries(account_policies[email], "service account policy")
        require(not any(is_sdk_member(member, project) for _, member, _ in actual),
                "Firebase Admin SDK account has an additional account grant")
        require(not any(member.casefold() in retired for _, member, _ in actual),
                "retired identity has service account access")
        ident = next((name for name in (*IDENTITIES, PASSES_IDENTITY, REPORTS_IDENTITY) if email.casefold() == account(project, name).casefold()), None)
        if ident in WIF_IDENTITIES:
            principal = f"principalSet://iam.googleapis.com/{pool_name(number)}/attribute.stoop_identity/{ident}"
            expected = {("roles/iam.workloadIdentityUser", principal, None)}
            require(actual == expected if complete else actual <= expected, "WIF account policy bindings differ")
            require(provider_verified or not actual, "pool binding requires verified provider")
        elif ident == "run":
            expected = {("roles/iam.serviceAccountUser",
                         f"serviceAccount:{account(project, 'deploy-apply')}", None)}
            require(actual == expected if complete else actual <= expected, "run account policy bindings differ")
        elif ident == REPORTS_IDENTITY:
            expected = {("roles/iam.serviceAccountUser",
                         f"serviceAccount:{account(project, 'deploy-apply')}", None)}
            require(actual == expected, "reports account policy bindings differ")
        elif ident == PASSES_IDENTITY:
            expected = {
                ("roles/iam.serviceAccountUser", f"serviceAccount:{account(project, 'deploy-apply')}", None),
                ("roles/iam.serviceAccountTokenCreator", f"serviceAccount:{account(project, PASSES_IDENTITY)}", None),
            }
            require(actual == expected if complete else actual <= expected, "passes account policy bindings differ")
            if any(role == "roles/iam.serviceAccountTokenCreator" for role, _, _ in actual):
                role = "roles/iam.serviceAccountTokenCreator"
                require(role in roles, "passes token creator role is unavailable")
                check_passes_token_permissions(roles[role])
        else:
            require(not any(member.casefold() in {"allusers", "allauthenticatedusers"} or is_pool_principal(member)
                            for _, member, _ in actual), "non-collector account has public or pool binding")
            check_scope(actual, "account", project, number, roles, owner_sha256)

    project_entries = canonical_entries(binding_entries(project_policy, "project policy"), project, number)
    check_scope(project_entries, "project", project, number, roles, owner_sha256, sdk_account)
    ancestor_entries = check_ancestors(project, number, ancestors, project_entries, roles, owner_sha256, complete)
    if reports_provisioned:
        for role, member, _ in project_entries | ancestor_entries:
            require_principal("secretmanager.versions.access" not in roles[role]
                              or is_owner(member, owner_sha256),
                              "non-owner has inherited secret payload access", member)
    require(not any(is_sdk_member(member, project) for _, member, _ in ancestor_entries),
            "Firebase Admin SDK account has an inherited grant")
    check_key_policy_sources(project, number, ancestors, key_policy_sources)
    has_passes = account(project, PASSES_IDENTITY).casefold() in {email.casefold() for email in emails}
    expected = expected_project_bindings(project, include_passes=has_passes, include_reports=has_reports)
    found = set()
    for role, member, cond in project_entries:
        if not member.casefold().startswith("serviceaccount:"):
            continue
        email = member[len("serviceAccount:"):].casefold()
        local = (email.endswith(f"@{project}.iam.gserviceaccount.com".casefold()) or
                 email == f"{project}@appspot.gserviceaccount.com".casefold() or
                 email == f"{number}-compute@developer.gserviceaccount.com".casefold())
        if not local:
            continue
        if is_sdk_member(member, project):
            require_principal(sdk_account is not None and email == sdk_account.casefold()
                              and role == SDK_ROLE and cond is None,
                              "Firebase Admin SDK project grant differs", member)
        else:
            found.add((role, member, cond))
    require(found == expected if complete else found <= expected, "project service account bindings differ")

    if secret_policy is not None:
        secret = {
            ("roles/secretmanager.secretVersionAdder", f"serviceAccount:{account(project, 'bootstrap-apply')}", None),
            ("roles/secretmanager.viewer", f"serviceAccount:{account(project, 'bootstrap-apply')}", None),
            ("roles/secretmanager.secretAccessor", f"serviceAccount:{account(project, 'run')}", None),
        }
        actual = binding_entries(secret_policy, "secret policy")
        require(actual == secret if complete else actual <= secret, "secret policy bindings differ")
    else:
        require(not complete, "secret policy missing")

    bucket_entries = binding_entries(bucket_policy, "bucket policy")
    for _, member, _ in bucket_entries:
        require_principal(not is_sdk_member(member, project),
                          "Firebase Admin SDK account has an additional bucket grant", member)
        require_principal(not any(member.casefold() == f"serviceaccount:service-{number}@{domain}.iam.gserviceaccount.com"
                                  for domain in SERVICE_AGENT_ROLES),
                          "Google service agent has an additional bucket grant", member)
    members = {f"serviceAccount:{account(project, ident)}".casefold() for ident in (*IDENTITIES, PASSES_IDENTITY, REPORTS_IDENTITY)}
    found = {entry for entry in bucket_entries if entry[1].casefold() in members}
    expected = expected_bucket_bindings(project, bucket)
    require(found == expected if complete else found <= expected, "bucket collector bindings differ")
    for _, member, _ in bucket_entries:
        require_principal(member.casefold() not in retired, "retired identity has bucket access", member)
        require_principal(member.casefold() not in {"allusers", "allauthenticatedusers"} and not is_pool_principal(member),
                          "bucket has public or pool principal binding", member)
    convenience_roles = {"projectOwner": "roles/owner", "projectEditor": "roles/editor",
                         "projectViewer": "roles/viewer"}
    for role, member, cond in bucket_entries:
        require(role in roles, "bucket role definition unavailable")
        if not dangerous_permissions(roles[role]) or (role, member, cond) in expected:
            continue
        require_principal(cond is None, "conditional dangerous bucket IAM binding", member)
        prefix, separator, ident = member.partition(":")
        if separator and prefix in convenience_roles:
            require_principal(ident == project, "foreign convenience value can modify state", member)
            basic_role = convenience_roles[prefix]
            for inherited_role, holder, holder_condition in project_entries | ancestor_entries:
                if inherited_role == basic_role:
                    require_principal(holder_condition is None and is_owner(holder, owner_sha256),
                                      "convenience value expands to an untrusted state writer", holder)
        else:
            require_principal(is_owner(member, owner_sha256),
                              "untrusted principal can modify the state bucket", member)


def report_state_authorities(project, number, owner_sha256, project_policy, ancestors,
                             bucket, bucket_policy, accounts, account_policies, role_definitions,
                             managed_folders, managed_folder_policies, hmac_keys):
    """Print private owner evidence only after every relevant policy and role is readable."""
    roles = role_index(role_definitions, project, number)
    project_entries = canonical_entries(binding_entries(project_policy, "project policy"), project, number)
    ancestor_scopes = array(ancestors, "ancestor policies")
    require(bool(ancestor_scopes), "ancestor inventory is empty")
    scopes = [("project", project_entries)]
    seen = set()
    for index, item in enumerate(ancestor_scopes):
        item = obj(item, "ancestor")
        kind, ident = item.get("type"), item.get("id")
        require(kind in {"project", "folder", "organization"} and isinstance(ident, str) and ident,
                "invalid ancestor inventory")
        require((kind, ident) not in seen, "duplicate ancestor")
        seen.add((kind, ident))
        entries = canonical_entries(binding_entries(item.get("policy"), "ancestor policy"), project, number)
        if index == 0:
            require(kind == "project" and ident == project and entries == project_entries,
                    "project and ancestor policy inventories differ")
        else:
            require(kind in {"folder", "organization"} and re.fullmatch(r"[0-9]+", ident) is not None,
                    "invalid ancestor identity")
            require(kind != "organization" or index == len(ancestor_scopes) - 1,
                    "organization must be the outermost ancestor")
            scopes.append((f"{kind}/{ident}", entries))
    buckets = binding_entries(bucket_policy, "bucket policy")
    require(isinstance(account_policies, dict), "account policy inventory missing")
    account_list = array(accounts, "service account list")
    require(all(isinstance(item, dict) and isinstance(item.get("email"), str) for item in account_list)
            and set(account_policies) == {item["email"] for item in account_list},
            "account policy inventory must cover every service account")
    account_scopes = [(f"account/{email}", binding_entries(policy, "account policy"))
                      for email, policy in account_policies.items()]
    folder_policies, keys = storage_evidence(bucket, managed_folders, managed_folder_policies, hmac_keys)
    rows = []

    def visible(member):
        return "<pinned owner>" if is_owner(member, owner_sha256) else member

    def record(scope, entries, applies=None):
        for role, member, cond in entries:
            role = canonical_proof_role(role, project, number)
            require(role in roles, "role definition unavailable for owner inventory")
            tracked = (is_sdk_member(member, project)
                       or member.casefold() in {f"serviceaccount:{account(project, ident)}".casefold()
                                                for ident in (*IDENTITIES, *RETIRED_IDENTITIES)}
                       or any(member.casefold() == f"serviceaccount:service-{number}@{domain}.iam.gserviceaccount.com"
                              for domain in SERVICE_AGENT_ROLES))
            authority = bool(dangerous_permissions(roles[role]))
            if authority or tracked:
                row = {"scope": scope, "role": role, "principal": visible(member),
                       "conditional": cond is not None, "possible_state_authority": authority}
                if applies is not None:
                    row["may_apply_to_state_prefix"] = applies
                rows.append(row)

    for scope, entries in scopes + account_scopes:
        record(scope, entries)
    record("bucket", buckets)
    resource_scopes = [("bucket", buckets, None)]
    for name, entries in folder_policies.items():
        applies = any(name.startswith(prefix) or prefix.startswith(name)
                      for prefix in ("collector/bootstrap/", "collector/runtime/"))
        source = "managed-folder/" + name
        record(source, entries, applies)
        resource_scopes.append((source, entries, applies))
    for key in keys:
        rows.append({"scope": "HMAC key", "role": "storage HMAC credential",
                     "principal": "serviceAccount:" + key["serviceAccountEmail"],
                     "conditional": False, "possible_state_authority": True, "state": key["state"]})
    basic_roles = {"projectOwner": "roles/owner", "projectEditor": "roles/editor",
                   "projectViewer": "roles/viewer"}
    unresolved_convenience = False
    for source, resource_entries, applies in resource_scopes:
        for role, member, cond in resource_entries:
            require(role in roles, "role definition unavailable for owner inventory")
            prefix, separator, ident = member.partition(":")
            if not (separator and prefix in basic_roles and dangerous_permissions(roles[role])):
                continue
            if ident != project:
                unresolved_convenience = True
                continue
            for scope, entries in scopes:
                for inherited_role, holder, holder_condition in entries:
                    if inherited_role == basic_roles[prefix]:
                        row = {"scope": source + " via " + scope, "role": role,
                               "principal": visible(holder),
                               "conditional": cond is not None or holder_condition is not None,
                               "possible_state_authority": True}
                        if applies is not None:
                            row["may_apply_to_state_prefix"] = applies
                        rows.append(row)
    print("State authority inventory (private owner report):")
    for row in sorted(rows, key=lambda item: (item["scope"], item["role"], item["principal"], item["conditional"])):
        print(json.dumps(row, sort_keys=True, ensure_ascii=True))
    if unresolved_convenience:
        print("Inventory incomplete: a foreign project convenience value cannot be expanded.")
    if folder_policies or keys:
        print("Managed folders or HMAC keys exist and are refused.")
    else:
        print("No managed folders or HMAC keys were found in the checked inventories.")


def check_provider(number, pool, providers, provider):
    pool = obj(pool, "pool")
    require(pool.get("name") == pool_name(number), "pool name differs")
    require(pool.get("state") == "ACTIVE" and pool.get("disabled", False) is False, "pool is not active")
    providers = array(providers, "providers")
    require(len(providers) == 1 and isinstance(providers[0], dict) and
            providers[0].get("name") == provider_name(number) and providers[0].get("state") == "ACTIVE" and
            providers[0].get("disabled", False) is False, "pool must contain exactly the active stoop-main provider")
    provider = obj(provider, "provider")
    require(provider.get("name") == provider_name(number), "provider name differs")
    require(provider.get("state") == "ACTIVE" and provider.get("disabled", False) is False, "provider is not active")
    oidc = obj(provider.get("oidc"), "provider oidc")
    require(oidc.get("issuerUri") == ISSUER, "provider issuer differs")
    require(oidc.get("allowedAudiences", []) == [], "provider must use the default audience")
    require(oidc.get("jwksJson") in (None, ""), "provider must use the issuer's published signing keys")
    require(provider.get("attributeMapping") == ATTRIBUTE_MAPPING, "provider attribute mapping differs")
    require(provider.get("attributeCondition") == ATTRIBUTE_CONDITION, "provider attribute condition differs")


def check_gcp(project, number, owner_sha256, pool, providers, provider, proof_role,
              account_policies, project_policy, ancestors, role_definitions, secret_policy,
              accounts, keys, bucket, bucket_policy, bucket_metadata, managed_folders, managed_folder_policies, hmac_keys,
              key_creation_policy, key_upload_policy, key_policy_sources, reports_policies=None, reports_provisioned=False):
    check_provider(number, pool, providers, provider)
    check_proof_role(project, proof_role, number)
    require(role_index(role_definitions, project, number).get(
        f"projects/{project}/roles/stoopMetricsProofReader") == set(PROOF_PERMISSIONS),
            "proof role definition differs")
    check_iam(project, number, owner_sha256, account_policies, project_policy, ancestors,
              role_definitions, secret_policy, accounts, keys, bucket, bucket_policy,
              bucket_metadata, managed_folders, managed_folder_policies, hmac_keys, key_creation_policy, key_upload_policy,
              key_policy_sources, complete=True, provider_verified=True,
              reports_policies=reports_policies, reports_provisioned=reports_provisioned)


def inventory_names(items, label):
    names = []
    for item in array(items, label):
        item = obj(item, label)
        name = item.get("name")
        require(isinstance(name, str) and name, f"invalid {label} inventory")
        names.append(name)
    require(len(names) == len(set(names)), f"duplicate {label} inventory")
    return names


def check_preflight(project, number, owner_sha256, account_policies, project_policy, ancestors,
                    role_definitions, accounts, keys, bucket, bucket_policy, bucket_metadata,
                    managed_folders, managed_folder_policies, hmac_keys, roles_list, proof_role, secrets_list, secret_policy,
                    pools, providers, provider, key_creation_policy, key_upload_policy, key_policy_sources,
                    reports_policies=None, reports_provisioned=False):
    role_names = inventory_names(roles_list, "custom roles")
    for name in role_names:
        parts = name.split("/")
        require(len(parts) == 4 and parts[0] == "projects" and parts[1] in {project, number}
                and parts[2] == "roles" and re.fullmatch(r"[A-Za-z0-9_.]+", parts[3]) is not None,
                "invalid custom roles inventory")
    proof_name = f"projects/{project}/roles/stoopMetricsProofReader"
    listed_proofs = [item for item in roles_list if item["name"] in {
        proof_name, f"projects/{number}/roles/stoopMetricsProofReader",
    }]
    require(len(listed_proofs) <= 1, "duplicate proof role inventory")
    if listed_proofs:
        require(listed_proofs[0].get("deleted", False) is False and
                listed_proofs[0].get("stage") != "DELETED", "proof role inventory is deleted")
        check_proof_role(project, proof_role, number)
    else:
        require(proof_role is None, "proof role supplied but absent from inventory")
    definitions = role_index(role_definitions, project, number)
    if proof_name in definitions:
        require(bool(listed_proofs) and definitions[proof_name] == PROOF_PERMISSIONS,
                "proof role definition differs from inventory")

    secret_names = inventory_names(secrets_list, "secrets")
    for name in secret_names:
        parts = name.split("/")
        require(len(parts) == 4 and parts[0] == "projects" and parts[1] in {project, number}
                and parts[2] == "secrets" and re.fullmatch(r"[A-Za-z0-9_-]+", parts[3]) is not None,
                "invalid secrets inventory")
    secret_names = [name for name in secret_names if name.rsplit("/", 1)[-1] == "stoop-metrics-pkey"]
    require(len(secret_names) <= 1, "duplicate collector secret inventory")
    require(bool(secret_names) == (secret_policy is not None), "secret policy inventory incomplete")

    pool_names = inventory_names(pools, "pools")
    for name in pool_names:
        parts = name.split("/")
        require(len(parts) == 6 and parts[0] == "projects" and parts[1] in {project, number}
                and parts[2:5] == ["locations", "global", "workloadIdentityPools"]
                and re.fullmatch(r"[A-Za-z0-9_-]+", parts[5]) is not None, "invalid pools inventory")
    matching = [item for item in pools if item["name"].rsplit("/", 1)[-1] == "stoop-github"]
    require(not matching or matching[0]["name"] == pool_name(number), "collector pool name differs")
    require(len(matching) <= 1, "duplicate collector pool")
    provider_verified = False
    if matching:
        pool = matching[0]
        require(pool.get("state") == "ACTIVE" and pool.get("disabled", False) is False,
                "pool is not active")
        require(providers is not None, "provider inventory missing")
        inventory_names(providers, "providers")
        if providers:
            require(provider is not None, "provider description missing")
            check_provider(number, pool, providers, provider)
            provider_verified = True
        else:
            require(provider is None, "provider supplied but absent from inventory")
    else:
        require(providers is None and provider is None, "provider supplied without collector pool")

    check_iam(project, number, owner_sha256, account_policies, project_policy, ancestors,
              role_definitions, secret_policy, accounts, keys, bucket, bucket_policy,
              bucket_metadata, managed_folders, managed_folder_policies, hmac_keys, key_creation_policy, key_upload_policy,
              key_policy_sources, complete=False, provider_verified=provider_verified,
              reports_policies=reports_policies, reports_provisioned=reports_provisioned)


def parse_pairs(values, label):
    result = {}
    for value in values:
        require("=" in value, f"{label} must be NAME=FILE")
        name, path = value.split("=", 1)
        require(name and path and name not in result, f"duplicate or empty {label}")
        result[name] = load(path)
    return result


def main():
    parser = argparse.ArgumentParser()
    sub = parser.add_subparsers(dest="command", required=True)
    env = sub.add_parser("environment")
    env.add_argument("environment")
    env.add_argument("policies")
    proof_role = sub.add_parser("proof-role")
    proof_role.add_argument("--project-id", required=True)
    proof_role.add_argument("--project-number")
    proof_role.add_argument("role")
    bucket = sub.add_parser("bucket")
    bucket.add_argument("--project-number", required=True)
    bucket.add_argument("--bucket", required=True)
    bucket.add_argument("metadata")
    passes_role = sub.add_parser("passes-token-role")
    passes_role.add_argument("role")
    passes_bucket = sub.add_parser("passes-bucket")
    passes_bucket.add_argument("--project-id", required=True)
    passes_bucket.add_argument("--project-number", required=True)
    passes_bucket.add_argument("--allow-missing", action="store_true")
    passes_bucket.add_argument("metadata")
    passes_bucket.add_argument("policy")
    for name in ("preflight", "gcp"):
        command = sub.add_parser(name)
        command.add_argument("--owner-report", action="store_true")
        for flag in ("project-id", "project-number", "owner-sha256", "service-accounts-list",
                     "project-policy", "ancestors", "bucket", "bucket-policy", "bucket-metadata",
                     "managed-folders", "managed-folder-policies", "hmac-keys", "key-creation-policy", "key-upload-policy",
                     "key-policy-sources"):
            command.add_argument(f"--{flag}", required=True)
        command.add_argument("--account-policy", action="append", default=[], metavar="EMAIL=FILE")
        command.add_argument("--keys", action="append", default=[], metavar="EMAIL=FILE")
        command.add_argument("--role-definition", action="append", default=[], metavar="FILE")
        command.add_argument("--proof-role", required=name == "gcp")
        command.add_argument("--secret-policy", required=name == "gcp")
        command.add_argument("--reports-provisioned", action="store_true")
        command.add_argument("--reports-secret-policy", action="append", default=[], metavar="NAME=FILE")
        command.add_argument("--providers", required=name == "gcp")
        command.add_argument("--provider", required=name == "gcp")
        if name == "preflight":
            for flag in ("roles-list", "secrets-list", "pools"):
                command.add_argument(f"--{flag}", required=True)
        else:
            command.add_argument("--pool", required=True)
    args = parser.parse_args()
    try:
        if args.command == "environment":
            check_environment(load(args.environment), load(args.policies))
        elif args.command == "proof-role":
            check_proof_role(args.project_id, load(args.role), args.project_number)
        elif args.command == "bucket":
            check_bucket_metadata(args.project_number, args.bucket, load(args.metadata))
        elif args.command == "passes-token-role":
            role = obj(load(args.role), "passes token creator role")
            require(role.get("name") == "roles/iam.serviceAccountTokenCreator", "unexpected passes token creator role")
            permissions = array(role.get("includedPermissions"), "passes token creator permissions")
            check_passes_token_permissions(permissions)
        elif args.command == "passes-bucket":
            check_passes_bucket(args.project_id, args.project_number, load(args.metadata), load(args.policy), args.allow_missing)
        else:
            kwargs = {
                "project": args.project_id, "number": args.project_number,
                "owner_sha256": args.owner_sha256,
                "account_policies": parse_pairs(args.account_policy, "account policy"),
                "project_policy": load(args.project_policy), "ancestors": load(args.ancestors),
                "role_definitions": [load(path) for path in args.role_definition],
                "accounts": load(args.service_accounts_list), "keys": parse_pairs(args.keys, "keys"),
                "bucket": args.bucket, "bucket_policy": load(args.bucket_policy),
                "bucket_metadata": load(args.bucket_metadata),
                "managed_folders": load(args.managed_folders),
                "managed_folder_policies": load(args.managed_folder_policies), "hmac_keys": load(args.hmac_keys),
                "key_creation_policy": load(args.key_creation_policy),
                "key_upload_policy": load(args.key_upload_policy),
                "key_policy_sources": load(args.key_policy_sources),
                "proof_role": load(args.proof_role) if args.proof_role else None,
                "secret_policy": load(args.secret_policy) if args.secret_policy else None,
                "reports_policies": parse_pairs(args.reports_secret_policy, "reports secret policy"),
                "reports_provisioned": args.reports_provisioned,
                "providers": load(args.providers) if args.providers else None,
                "provider": load(args.provider) if args.provider else None,
            }
            if args.owner_report:
                report_state_authorities(args.project_id, args.project_number, args.owner_sha256,
                                         kwargs["project_policy"], kwargs["ancestors"], kwargs["bucket"], kwargs["bucket_policy"],
                                         kwargs["accounts"], kwargs["account_policies"], kwargs["role_definitions"],
                                         kwargs["managed_folders"], kwargs["managed_folder_policies"], kwargs["hmac_keys"])
            if args.command == "preflight":
                check_preflight(**kwargs, roles_list=load(args.roles_list),
                                secrets_list=load(args.secrets_list), pools=load(args.pools))
            else:
                check_gcp(**kwargs, pool=load(args.pool))
    except Invalid as exc:
        principal = getattr(exc, "principal", None)
        if principal is not None and getattr(args, "owner_report", False):
            principals = principal if isinstance(principal, list) else [principal]
            visible = []
            for member in principals:
                try:
                    visible.append("<pinned owner>" if is_owner(member, args.owner_sha256) else member)
                except Invalid:
                    visible.append(member)
            detail = visible[0] if len(visible) == 1 else visible
            print(f"fail: {exc}; principal: {json.dumps(detail, ensure_ascii=True)}", file=sys.stderr)
        else:
            print(f"fail: {exc}", file=sys.stderr)
        return 1
    except (KeyError, TypeError, UnicodeError):
        print("fail: malformed trust evidence", file=sys.stderr)
        return 1
    print("ok: trust matches the collector contract")
    return 0


if __name__ == "__main__":
    sys.exit(main())
