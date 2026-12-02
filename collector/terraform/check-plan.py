#!/usr/bin/env python3
"""Reject plans that can remove or replace persistent collector resources."""

import argparse
import json
import sys


ALLOWED = {
    "bootstrap": {
        "google_project_service",
        "time_sleep",
        "google_firebase_project",
        "google_artifact_registry_repository",
        "google_service_account",
        "google_project_iam_member",
    },
    "runtime": {
        "google_firestore_database",
        "google_firestore_field",
        "google_firestore_index",
        "google_firebaserules_ruleset",
        "google_firebaserules_release",
        "google_secret_manager_secret",
        "google_secret_manager_secret_version",
        "google_secret_manager_secret_iam_member",
        "time_sleep",
        "google_logging_project_exclusion",
        "google_cloud_run_v2_service",
        "google_firebase_hosting_site",
        "google_firebase_hosting_version",
        "google_firebase_hosting_release",
        "google_firebase_hosting_custom_domain",
        "google_cloud_scheduler_job",
    },
}
REPLACEABLE = {
    "google_cloud_run_v2_service",
    "time_sleep",
    "google_firebase_hosting_version",
    "google_firebase_hosting_release",
    "google_firestore_index",
}
DELETABLE = {"google_firestore_index"}
IAM_GRANTS = {
    "google_project_iam_member": (
        "google_project_iam_member.runtime_datastore",
        "roles/datastore.user",
    ),
    "google_secret_manager_secret_iam_member": (
        "google_secret_manager_secret_iam_member.runtime",
        "roles/secretmanager.secretAccessor",
    ),
}


def check_iam_grant(resource, change):
    expected_address, expected_role = IAM_GRANTS[resource["type"]]
    after = change.get("after")
    if resource.get("address") != expected_address or not isinstance(after, dict):
        raise ValueError("only the designated runtime IAM grants are allowed")
    project = after.get("project")
    if not isinstance(project, str) or not project:
        raise ValueError("runtime IAM grant project must be known")
    if after.get("role") != expected_role or after.get("member") != f"serviceAccount:stoop-metrics-run@{project}.iam.gserviceaccount.com":
        raise ValueError("runtime IAM grant has an unexpected role or principal")
    if resource["type"] == "google_secret_manager_secret_iam_member":
        allowed_secrets = {"stoop-metrics-pkey", f"projects/{project}/secrets/stoop-metrics-pkey"}
        if after.get("secret_id") not in allowed_secrets:
            raise ValueError("runtime secret access must be limited to the collector secret")



def has_managed_resources(module):
    if not isinstance(module, dict):
        raise ValueError("invalid prior state module")
    resources = module.get("resources", [])
    children = module.get("child_modules", [])
    if not isinstance(resources, list) or not isinstance(children, list):
        raise ValueError("invalid prior state resources")
    return any(item.get("mode") == "managed" for item in resources) or any(
        has_managed_resources(child) for child in children
    )


def check_plan(root, plan):
    if not isinstance(plan, dict) or plan.get("errored") is not False:
        raise ValueError("plan errored or is missing its error status")
    if plan.get("complete") is not True or plan.get("deferred_changes"):
        raise ValueError("plan is incomplete or has deferred changes")

    prior = plan.get("prior_state")
    if prior is None:
        first_plan = True
    elif isinstance(prior, dict):
        values = prior.get("values") or {}
        if not isinstance(values, dict):
            raise ValueError("invalid prior state values")
        first_plan = not has_managed_resources(values.get("root_module") or {})
    else:
        raise ValueError("invalid prior state")

    changes = plan.get("resource_changes", [])
    if not isinstance(changes, list):
        raise ValueError("invalid resource changes")
    count = 0
    for resource in changes:
        if not isinstance(resource, dict) or resource.get("mode") not in {"data", "managed"}:
            raise ValueError("invalid resource change")
        change = resource.get("change")
        if not isinstance(change, dict):
            raise ValueError("invalid resource action")
        if change.get("importing") is not None:
            raise ValueError("imports require a separate reviewed change")
        if resource["mode"] == "data":
            continue

        kind = resource.get("type")
        if kind not in ALLOWED[root]:
            raise ValueError("resource type is not allowed")
        actions = change.get("actions")
        if not isinstance(actions, list):
            raise ValueError("invalid resource action")
        if kind in IAM_GRANTS:
            check_iam_grant(resource, change)
        count += 1
        if first_plan:
            if actions != ["create"]:
                raise ValueError("an initial plan may only create managed resources")
        elif actions in (["no-op"], ["create"], ["update"]):
            continue
        elif actions in (["delete", "create"], ["create", "delete"]):
            if kind not in REPLACEABLE:
                raise ValueError("replacement of this resource type is not allowed")
        elif actions == ["delete"]:
            if kind not in DELETABLE:
                raise ValueError("deletion of this resource type is not allowed")
        else:
            raise ValueError("unknown resource action")
    return count, first_plan


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("root", choices=sorted(ALLOWED))
    parser.add_argument("plan", help="Terraform plan JSON file, or - for stdin")
    args = parser.parse_args()
    try:
        if args.plan == "-":
            plan = json.load(sys.stdin)
        else:
            with open(args.plan, encoding="utf-8") as plan_file:
                plan = json.load(plan_file)
        count, first_plan = check_plan(args.root, plan)
    except (OSError, json.JSONDecodeError, TypeError, AttributeError, ValueError) as error:
        print(f"plan rejected: {error}", file=sys.stderr)
        return 1
    print(f"plan accepted: {args.root}, {count} managed changes, {'initial' if first_plan else 'existing'} state")
    return 0


if __name__ == "__main__":
    sys.exit(main())
