#!/usr/bin/env python3
"""Fail closed on drift in the collector's GitHub and Google Cloud trust."""

import argparse
import json
import re
import sys


PROJECT_ROLES = {
    "apply": {
        "roles/artifactregistry.admin", "roles/datastore.owner",
        "roles/firebasehosting.admin", "roles/firebaserules.admin",
        "roles/logging.configWriter", "roles/serviceusage.serviceUsageConsumer",
        "roles/run.admin", "roles/cloudscheduler.admin", "roles/datastore.indexAdmin",
        "roles/artifactregistry.writer",
    },
    "plan": {
        "roles/run.viewer", "roles/logging.viewer", "roles/firebaserules.viewer",
        "roles/iam.workloadIdentityPoolViewer", "roles/firebasehosting.viewer",
    },
}
PROOF_PERMISSIONS = {
    "artifactregistry.repositories.get", "cloudscheduler.jobs.get",
    "datastore.databases.getMetadata", "datastore.indexes.get", "datastore.indexes.list",
    "datastore.schemas.get", "datastore.schemas.list", "firebase.projects.get",
    "iam.roles.get", "iam.serviceAccountKeys.list", "iam.serviceAccounts.getIamPolicy", "iam.serviceAccounts.list",
    "resourcemanager.projects.get", "resourcemanager.projects.getIamPolicy",
    "secretmanager.secrets.get", "secretmanager.secrets.getIamPolicy", "secretmanager.versions.get",
    "serviceusage.services.use", "storage.buckets.get", "storage.buckets.getIamPolicy",
}
SDK_ROLES = {"roles/firebase.sdkAdminServiceAgent", "roles/iam.serviceAccountTokenCreator"}
REPOSITORY = "jwaldrip/stoop"
IMMUTABLE_REPO = "repo:jwaldrip@43164/stoop@1461965814"
CALLER = f"{REPOSITORY}/.github/workflows/collector.yml@refs/heads/main"
DEPLOY = f"{REPOSITORY}/.github/workflows/collector-deploy.yml@refs/heads/main"
MAPPING_IDENTITY = (
    f"assertion.sub == '{IMMUTABLE_REPO}:environment:production-bootstrap' && assertion.job_workflow_ref == '{DEPLOY}' ? 'apply' : "
    f"assertion.sub == '{IMMUTABLE_REPO}:environment:production' && assertion.job_workflow_ref == '{DEPLOY}' ? 'apply' : "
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


def load(path):
    try:
        with open(path, encoding="utf-8") as stream:
            return json.load(stream)
    except (OSError, ValueError) as exc:
        raise Invalid(f"cannot read JSON {path}: {exc}") from exc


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
    reviewers = [r for r in rules if isinstance(r, dict) and r.get("type") == "required_reviewers"]
    require(len(reviewers) == 1, "environment requires exactly one reviewer rule")
    require(reviewers[0].get("prevent_self_review") is False, "self review setting differs")
    require(reviewers[0].get("reviewers") and len(reviewers[0]["reviewers"]) == 1,
            "environment requires exactly one reviewer")
    reviewer = obj(reviewers[0]["reviewers"][0], "reviewer")
    require(reviewer.get("type") == "User" and obj(reviewer.get("reviewer"), "reviewer identity").get("id") == 43164,
            "environment reviewer differs")
    for rule in rules:
        require(isinstance(rule, dict), "invalid environment rule")
        require(rule.get("type") in {"required_reviewers", "branch_policy"} or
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


def expected_project_bindings(project):
    expected = set()
    for ident, roles in PROJECT_ROLES.items():
        for role in roles:
            expected.add((role, f"serviceAccount:{account(project, ident)}", None))
    expected.add((f"projects/{project}/roles/stoopMetricsProofReader", f"serviceAccount:{account(project, 'plan')}", None))
    expected.add(("roles/datastore.user", f"serviceAccount:{account(project, 'run')}", condition(
        "stoop-metrics-collector-database", f"resource.name=='projects/{project}/databases/(default)'")))
    return expected


def expected_bucket_bindings(project, bucket):
    apply = f"serviceAccount:{account(project, 'apply')}"
    plan = f"serviceAccount:{account(project, 'plan')}"
    result = {("roles/storage.legacyBucketReader", apply, None)}
    for root in ("bootstrap", "runtime"):
        result.add(("roles/storage.objectUser", apply, condition(
            f"stoop-metrics-{root}-state", f"resource.name.startsWith('projects/_/buckets/{bucket}/objects/collector/{root}/')")))
        result.add(("roles/storage.objectViewer", plan, condition(
            f"stoop-metrics-{root}-plan-state", f"resource.name=='projects/_/buckets/{bucket}/objects/collector/{root}/default.tfstate'")))
    return result


def check_proof_role(project, role):
    role = obj(role, "proof role")
    require(role.get("name") == f"projects/{project}/roles/stoopMetricsProofReader", "proof role name differs")
    require(role.get("stage") == "GA" and role.get("deleted", False) is False, "proof role is not active")
    permissions = array(role.get("includedPermissions"), "proof role permissions")
    require(len(permissions) == len(PROOF_PERMISSIONS) and set(permissions) == PROOF_PERMISSIONS,
            "proof role permissions differ")


def check_iam(project, number, account_policies, project_policy, secret_policy, accounts, keys,
              bucket=None, bucket_policy=None, complete=True):
    require(bool(re.fullmatch(r"[a-z][a-z0-9-]{4,28}[a-z0-9]", project)), "invalid project id")
    require(bool(re.fullmatch(r"[0-9]+", number)), "invalid project number")
    require(set(account_policies) == {"apply", "plan", "run"}, "missing or extra service account policy")
    for ident in ("apply", "plan"):
        principal = f"principalSet://iam.googleapis.com/{pool_name(number)}/attribute.stoop_identity/{ident}"
        actual = binding_entries(account_policies[ident], f"{ident} account policy")
        expected = {("roles/iam.workloadIdentityUser", principal, None)}
        require(actual == expected if complete else actual <= expected, f"{ident} account policy bindings differ")
    expected = {("roles/iam.serviceAccountUser", f"serviceAccount:{account(project, 'apply')}", None)}
    actual = binding_entries(account_policies["run"], "run account policy")
    require(actual == expected if complete else actual <= expected, "run account policy bindings differ")

    expected = expected_project_bindings(project)
    actual = binding_entries(project_policy, "project policy")
    found = set()
    for role, member, cond in actual:
        require(member not in {"allUsers", "allAuthenticatedUsers"}, "public project IAM binding")
        require(f"workloadIdentityPools/stoop-github" not in member, "pool principal has project IAM binding")
        if not member.startswith("serviceAccount:"):
            continue
        email = member[len("serviceAccount:"):]
        is_local = (email.endswith(f"@{project}.iam.gserviceaccount.com") or
                    email == f"{project}@appspot.gserviceaccount.com" or
                    email == f"{number}-compute@developer.gserviceaccount.com")
        if not is_local:
            continue
        if email.startswith("firebase-adminsdk-"):
            require(role in SDK_ROLES and cond is None, "Firebase Admin SDK project grant differs")
        else:
            found.add((role, member, cond))
    require(found == expected if complete else found <= expected, "project service account bindings differ")

    secret = {
        ("roles/secretmanager.secretVersionAdder", f"serviceAccount:{account(project, 'apply')}", None),
        ("roles/secretmanager.viewer", f"serviceAccount:{account(project, 'apply')}", None),
        ("roles/secretmanager.secretAccessor", f"serviceAccount:{account(project, 'run')}", None),
    }
    actual = binding_entries(secret_policy, "secret policy")
    require(actual == secret if complete else actual <= secret, "secret policy bindings differ")

    accounts = array(accounts, "service account list")
    emails = []
    for item in accounts:
        item = obj(item, "service account")
        email = item.get("email")
        require(isinstance(email, str) and email, "service account missing email")
        if email in {account(project, ident) for ident in ("apply", "plan", "run")}:
            require(item.get("disabled", False) is False, f"required service account disabled: {email}")
        emails.append(email)
    require(len(emails) == len(set(emails)), "duplicate service account")
    require({account(project, ident) for ident in ("apply", "plan", "run")} <= set(emails),
            "missing required service account")
    require(set(keys) == set(emails), "key inventory must cover every service account")
    for email in emails:
        require(array(keys[email], f"keys for {email}") == [], f"user-managed key exists for {email}")
    require((bucket is None) == (bucket_policy is None), "bucket and bucket policy must be supplied together")
    if bucket is not None:
        require(bool(re.fullmatch(r"[a-z0-9][a-z0-9._-]{1,220}[a-z0-9]", bucket)) and ".." not in bucket,
                "invalid bucket")
        bucket_entries = binding_entries(bucket_policy, "bucket policy")
        members = {f"serviceAccount:{account(project, ident)}" for ident in ("apply", "plan", "run")}
        found = {entry for entry in bucket_entries if entry[1] in members}
        expected = expected_bucket_bindings(project, bucket)
        require(found == expected if complete else found <= expected, "bucket CI bindings differ")
        legacy = {f"serviceAccount:{account(project, ident)}" for ident in ("bootstrap", "deploy", "proof")}
        require(not any(member in legacy for _, member, _ in bucket_entries), "legacy collector identity has bucket access")
        require(not any(member in {"allUsers", "allAuthenticatedUsers"} or "workloadIdentityPools/stoop-github" in member
                        for _, member, _ in bucket_entries), "bucket has public or pool principal binding")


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


def check_gcp(project, number, pool, providers, provider, account_policies, project_policy,
              secret_policy, accounts, keys, bucket=None, bucket_policy=None):
    check_provider(number, pool, providers, provider)
    check_iam(project, number, account_policies, project_policy, secret_policy, accounts, keys, bucket, bucket_policy)


def check_ancestors(project, number, policies):
    policies = array(policies, "ancestor policies")
    own = [p for p in policies if isinstance(p, dict) and p.get("type") == "project" and p.get("id") == project]
    require(len(own) == 1, "ancestor inventory must include the project exactly once")
    forbidden = {f"serviceAccount:{account(project, ident)}" for ident in ("apply", "plan", "run", "bootstrap", "deploy", "proof")}
    for item in policies:
        item = obj(item, "ancestor")
        require(item.get("type") in {"project", "folder", "organization"}, "unknown ancestor type")
        if item["type"] == "project":
            require(item.get("id") == project, "unexpected project in ancestors")
            continue
        require(isinstance(item.get("id"), str) and item["id"], "ancestor missing id")
        for _, member, _ in binding_entries(item.get("policy"), "ancestor policy"):
            require(member not in forbidden and "workloadIdentityPools/stoop-github" not in member,
                    "collector identity has an inherited IAM binding")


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
    proof_role.add_argument("role")
    ancestor = sub.add_parser("ancestors")
    ancestor.add_argument("--project-id", required=True)
    ancestor.add_argument("--project-number", required=True)
    ancestor.add_argument("policies")
    wif = sub.add_parser("provider")
    for flag in ("project-number", "pool", "providers", "provider"):
        wif.add_argument(f"--{flag}", required=True)
    partial = sub.add_parser("preflight-iam")
    for flag in ("project-id", "project-number", "project-policy", "secret-policy", "service-accounts-list", "bucket", "bucket-policy"):
        partial.add_argument(f"--{flag}", required=True)
    partial.add_argument("--service-account", action="append", default=[], metavar="IDENTITY=FILE")
    partial.add_argument("--keys", action="append", default=[], metavar="EMAIL=FILE")
    gcp = sub.add_parser("gcp")
    for flag in ("project-id", "project-number", "pool", "providers", "provider", "project-policy", "secret-policy", "service-accounts-list"):
        gcp.add_argument(f"--{flag}", required=True)
    gcp.add_argument("--service-account", action="append", default=[], metavar="IDENTITY=FILE")
    gcp.add_argument("--keys", action="append", default=[], metavar="EMAIL=FILE")
    gcp.add_argument("--bucket")
    gcp.add_argument("--bucket-policy")
    args = parser.parse_args()
    try:
        if args.command == "environment":
            check_environment(load(args.environment), load(args.policies))
        elif args.command == "ancestors":
            check_ancestors(args.project_id, args.project_number, load(args.policies))
        elif args.command == "proof-role":
            check_proof_role(args.project_id, load(args.role))
        elif args.command == "provider":
            check_provider(args.project_number, load(args.pool), load(args.providers), load(args.provider))
        elif args.command == "preflight-iam":
            check_iam(args.project_id, args.project_number, parse_pairs(args.service_account, "service account"),
                      load(args.project_policy), load(args.secret_policy), load(args.service_accounts_list),
                      parse_pairs(args.keys, "keys"), args.bucket, load(args.bucket_policy), complete=False)
        else:
            check_gcp(args.project_id, args.project_number, load(args.pool), load(args.providers), load(args.provider),
                      parse_pairs(args.service_account, "service account"), load(args.project_policy), load(args.secret_policy),
                      load(args.service_accounts_list), parse_pairs(args.keys, "keys"), args.bucket,
                      load(args.bucket_policy) if args.bucket_policy else None)
    except (Invalid, KeyError, TypeError) as exc:
        print(f"fail: {exc}", file=sys.stderr)
        return 1
    print("ok: trust matches the collector contract")
    return 0


if __name__ == "__main__":
    sys.exit(main())
