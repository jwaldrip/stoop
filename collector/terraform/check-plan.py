#!/usr/bin/env python3
"""Reject collector plans that escape the reviewed resource and safety boundaries."""

import argparse
import hashlib
import json
import os
import re
import sys


ALLOWED = {
    "bootstrap": {
        "google_artifact_registry_repository",
        "google_firestore_database",
        "google_firestore_field",
        "google_firebaserules_ruleset",
        "google_firebaserules_release",
        "google_logging_project_exclusion",
        "google_secret_manager_secret_version",
        "google_firebase_hosting_site",
        "google_firebase_hosting_custom_domain",
    },
    "runtime": {
        "google_cloud_run_v2_service",
        "google_firebase_hosting_version",
        "google_firebase_hosting_release",
        "google_cloud_scheduler_job",
        "google_firestore_index",
    },
}
UUID = r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"
# A CircleCI key also names the source it builds, with ~ for each slash.
CIRCLE = rf"circleci:{UUID}:{UUID}"
TENANT = (r"(?:[1-9][0-9]{0,19}|gitlab:[a-z0-9.-]+(?::[0-9]+)?:[1-9][0-9]{0,19}|"
          rf"(?:buildkite|bitbucket):{UUID}:{UUID}|{CIRCLE}:[a-z0-9.-]+(?::[0-9]+)?(?:~[A-Za-z0-9_.-]+)+)")
# The server also takes a deny entry naming a whole CircleCI project.
DENY = rf"(?:{TENANT}|{CIRCLE})"
ISSUER = r"https://[a-z0-9.-]+(?::[0-9]+)?"
REPLACEABLE = {
    "google_cloud_run_v2_service",
    "google_firebase_hosting_version",
    "google_firebase_hosting_release",
    "google_firestore_index",
}
DELETABLE = {"google_firestore_index"}
RULES = (
    "rules_version = '2';\n"
    "service cloud.firestore {\n"
    "  match /databases/{database}/documents {\n"
    "    match /{document=**} {\n"
    "      allow read, write: if false;\n"
    "    }\n"
    "  }\n"
    "}\n"
)


def require(condition, message):
    if not condition:
        raise ValueError(message)


def one(block, label):
    require(isinstance(block, list) and len(block) == 1 and isinstance(block[0], dict),
            f"{label} must contain exactly one block")
    return block[0]


def empty(value):
    return value is None or value == [] or value == {} or value == ""


def unknown_at(mask, *path):
    for key in path:
        if mask is True:
            return True
        if isinstance(mask, dict):
            mask = mask.get(key, False)
        elif isinstance(mask, list) and isinstance(key, int):
            mask = mask[key] if key < len(mask) else False
        else:
            return False
    if isinstance(mask, dict):
        return any(unknown_at(value) for value in mask.values())
    if isinstance(mask, list):
        return any(unknown_at(value) for value in mask)
    return mask is True


def known(change, *path):
    require(not unknown_at(change.get("after_unknown", {}), *path),
            "security-sensitive plan value is unknown: " + ".".join(map(str, path)))


def variable(plan, name):
    variables = plan.get("variables")
    require(isinstance(variables, dict) and isinstance(variables.get(name), dict)
            and "value" in variables[name], f"missing plan variable {name}")
    return variables[name]["value"]


def has_managed_resources(module):
    require(isinstance(module, dict), "invalid prior state module")
    resources, children = module.get("resources", []), module.get("child_modules", [])
    require(isinstance(resources, list) and isinstance(children, list), "invalid prior state resources")
    return any(isinstance(item, dict) and item.get("mode") == "managed" for item in resources) or any(
        has_managed_resources(child) for child in children
    )


def check_switches(plan, values):
    names = ("reports_accepted", "developer_reports_accepted", "reads_accepted", "badge_reads_accepted", "auth_routes_accepted", "claim_route_accepted")
    current = {name: variable(plan, name) for name in names}
    require(all(type(value) is bool for value in current.values()), "switches must be known booleans")
    for name in ("reports_provisioned", "reports_publish_accepted", "reports_views_accepted"):
        current[name] = variable(plan, name)
        require(type(current[name]) is bool, f"{name} must be a known boolean")
    current["reports_active"] = current["reports_publish_accepted"] or current["reports_views_accepted"]
    require(not current["reports_active"] or current["reports_provisioned"],
            "reports switches require provisioned resources")
    outputs = values.get("outputs")
    if outputs is None:
        outputs = {}
    require(isinstance(outputs, dict), "invalid prior outputs")
    for name in names:
        prior = outputs.get(name, {"value": False})
        require(isinstance(prior, dict) and type(prior.get("value")) is bool,
                f"invalid prior {name} output")
    require(not current["developer_reports_accepted"],
            "developer report intake stays disabled (STOOP-REPORT-01, STOOP-DELETE-01)")
    require(not current["auth_routes_accepted"],
            "delete stays disabled until a reviewed change removes this lock (STOOP-DELETE-01, STOOP-LIMIT-01)")
    planned = plan.get("planned_values")
    require(isinstance(planned, dict) and isinstance(planned.get("outputs"), dict),
            "missing planned outputs")
    auth_output = planned["outputs"].get("auth_routes_accepted")
    require(isinstance(auth_output, dict) and type(auth_output.get("value")) is bool
            and auth_output["value"] is current["auth_routes_accepted"],
            "planned auth_routes_accepted output must match the configured switch")
    claim_output = planned["outputs"].get("claim_route_accepted")
    require(isinstance(claim_output, dict) and type(claim_output.get("value")) is bool
            and claim_output["value"] is current["claim_route_accepted"],
            "planned claim_route_accepted output must match the configured switch")
    badge_output = planned["outputs"].get("badge_reads_accepted")
    require(isinstance(badge_output, dict) and type(badge_output.get("value")) is bool
            and badge_output["value"] is current["badge_reads_accepted"],
            "planned badge_reads_accepted output must match the configured switch")
    audience = planned["outputs"].get("report_audience")
    require(isinstance(audience, dict) and audience.get("value") == "https://metrics.stoop.build/v1/reports",
            "planned report_audience output must match the report endpoint")
    return current


def check_run(after, change, project, switches, plan):
    for key in ("project", "name", "location", "ingress", "invoker_iam_disabled", "default_uri_disabled"):
        known(change, key)
    require(after.get("project") == project and after.get("name") == "stoop-metrics"
            and after.get("location") == "us-central1", "unexpected Cloud Run service")
    require(after.get("ingress") == "INGRESS_TRAFFIC_ALL" and after.get("invoker_iam_disabled") is True
            and after.get("default_uri_disabled") is False, "incorrect Cloud Run ingress or public URL")
    template = one(after.get("template"), "Cloud Run template")
    for key in ("service_account", "containers", "scaling", "volumes"):
        # Image and environment are checked separately; unrelated computed container fields may be unknown.
        if key not in ("containers", "scaling"):
            known(change, "template", 0, key)
    require(template.get("service_account") == f"stoop-metrics-run@{project}.iam.gserviceaccount.com",
            "incorrect Cloud Run runtime identity")
    require(empty(template.get("volumes")), "Cloud Run volumes are not allowed")
    scaling = one(template.get("scaling"), "Cloud Run scaling")
    known(change, "template", 0, "scaling", 0, "max_instance_count")
    maximum = scaling.get("max_instance_count")
    require(type(maximum) is int and 1 <= maximum <= 2, "Cloud Run maximum instances must be 1 to 2")
    container = one(template.get("containers"), "Cloud Run containers")
    for key in ("image", "env", "volume_mounts"):
        known(change, "template", 0, "containers", 0, key)
    pattern = rf"us-central1-docker\.pkg\.dev/{re.escape(project)}/collector/stoop-metrics@sha256:[0-9a-f]{{64}}"
    require(isinstance(container.get("image"), str) and re.fullmatch(pattern, container["image"]),
            "Cloud Run image must be this project's digest-pinned collector image")
    require(empty(container.get("volume_mounts")), "Cloud Run volume mounts are not allowed")
    env = container.get("env")
    require(isinstance(env, list) and all(isinstance(item, dict) and isinstance(item.get("name"), str)
                                          for item in env), "invalid Cloud Run environment")
    by_name = {item["name"]: item for item in env}
    denied = variable(plan, "report_denied")
    require(isinstance(denied, str) and denied == os.environ.get("TF_VAR_report_denied", ""),
            "plan deny list does not match configured deny list")
    entries = denied.split(",") if denied not in ("", "none") else []
    require(len(entries) <= 200 and all(re.fullmatch(r"(?:repo|owner):[1-9][0-9]*", entry) for entry in entries)
            and len(set(entries)) == len(entries), "invalid report deny list")
    expected = {
        "GOOGLE_CLOUD_PROJECT": project,
        "FIRESTORE_DATABASE": "(default)",
        "REPORTS_ACCEPTED": str(switches["reports_accepted"]).lower(),
        "DEVELOPER_REPORTS_ACCEPTED": str(switches["developer_reports_accepted"]).lower(),
        "READS_ACCEPTED": str(switches["reads_accepted"]).lower(),
        "BADGE_READS_ACCEPTED": str(switches["badge_reads_accepted"]).lower(),
        "AUTH_ROUTES_ACCEPTED": str(switches["auth_routes_accepted"]).lower(),
        "CLAIM_ROUTE_ACCEPTED": str(switches["claim_route_accepted"]).lower(),
        "PUBLIC_ORIGIN": "https://metrics.stoop.build",
        "DELETE_AUDIENCE": "https://metrics.stoop.build/v1/delete",
        "REPORT_AUDIENCE": "https://metrics.stoop.build/v1/reports",
        "REPORT_DENIED": denied or "none",
    }
    require(len(env) == len(by_name) and set(by_name) == set(expected) | {"PKEY_SECRET"},
            "Cloud Run environment names must match the contract exactly")
    for name, value in expected.items():
        entry = by_name[name]
        require(entry.get("value") == value and empty(entry.get("value_source")),
                f"incorrect Cloud Run environment value: {name}")
    secret = by_name["PKEY_SECRET"]
    require(empty(secret.get("value")), "PKEY_SECRET must use a secret reference")
    source = one(secret.get("value_source"), "PKEY_SECRET source")
    key = one(source.get("secret_key_ref"), "PKEY_SECRET reference")
    require(key.get("secret") == "stoop-metrics-pkey" and key.get("version") == "1",
            "PKEY_SECRET must use collector secret version 1")


def check_pass_run(after, change, project, plan):
    for key in ("project", "name", "location", "ingress", "invoker_iam_disabled", "default_uri_disabled",
                "deletion_protection", "labels"):
        known(change, key)
    number = variable(plan, "project_number")
    enabled = variable(plan, "passes_enabled")
    require(isinstance(number, str) and re.fullmatch(r"[0-9]+", number),
            "passes project number must be known")
    require(type(enabled) is bool and variable(plan, "passes_provisioned") is True,
            "passes service requires provisioned owner resources")
    repositories = variable(plan, "passes_repositories")
    require(isinstance(repositories, dict) and repositories, "passes repositories must be a nonempty map")
    quotas = {}
    for repo_id, config in repositories.items():
        require(isinstance(repo_id, str) and re.fullmatch(TENANT, repo_id),
                "passes repository ID is invalid")
        require(isinstance(config, dict) and set(config) == {"quota_bytes"},
                "passes repository settings differ")
        quota = config["quota_bytes"]
        require(quota is None or (type(quota) is int and 0 < quota <= 9223372036854775807),
                "passes repository quota is invalid")
        quotas[repo_id] = quota
    # Pin the approved tenants with null allowances when enabled. Leave
    # disabled plans deployable for containment even if quotas change.
    encoded_quotas = json.dumps(quotas, sort_keys=True, separators=(",", ":"))
    hosted, providers = pass_settings(plan, enabled, project)
    if enabled:
        require(hashlib.sha256(encoded_quotas.encode("utf-8")).hexdigest()
                == "2823b77621accd0c361b991b6c3a3c44a761fc2df7d7aec8738fa20eaea75794",
                "enabled passes require the approved repository allowlist and quotas")
    require(after.get("project") == project and after.get("name") == "stoop-passes"
            and after.get("location") == "us-central1", "unexpected passes service")
    require(after.get("ingress") == "INGRESS_TRAFFIC_ALL" and after.get("invoker_iam_disabled") is True
            and after.get("default_uri_disabled") is False and after.get("deletion_protection") is False,
            "incorrect passes ingress, URL or deletion protection")
    require(after.get("labels", {}).get("stoop-commit") == variable(plan, "commit_sha"),
            "passes revision must carry the tested commit")
    if "create" in change.get("actions", []):
        require(not enabled, "passes must be off when its service is created")
    template = one(after.get("template"), "passes template")
    known(change, "template", 0, "service_account")
    require(template.get("service_account") == f"stoop-metrics-passes-run@{project}.iam.gserviceaccount.com",
            "incorrect passes runtime identity")
    require(empty(template.get("volumes")), "passes volumes are not allowed")
    scaling = one(template.get("scaling"), "passes scaling")
    known(change, "template", 0, "scaling", 0, "max_instance_count")
    instances = variable(plan, "passes_max_instances")
    require(type(instances) is int and 1 <= instances <= 3
            and scaling.get("max_instance_count") == instances and scaling.get("min_instance_count") in (0, None),
            "passes must keep a bounded instance cap for cost control")
    require(template.get("max_instance_request_concurrency") == 10 and template.get("timeout") == "60s",
            "incorrect passes concurrency or timeout")
    container = one(template.get("containers"), "passes container")
    for key in ("image", "env", "command", "volume_mounts"):
        known(change, "template", 0, "containers", 0, key)
    image = container.get("image")
    pattern = rf"us-central1-docker\.pkg\.dev/{re.escape(project)}/collector/stoop-metrics@sha256:[0-9a-f]{{64}}"
    require(isinstance(image, str) and re.fullmatch(pattern, image) and image == variable(plan, "image"),
            "passes image must equal the tested digest")
    require(container.get("command") == ["/stoop-passes"] and empty(container.get("volume_mounts")),
            "unexpected passes command or mount")
    env = container.get("env")
    require(isinstance(env, list) and all(isinstance(e, dict) and isinstance(e.get("name"), str) for e in env),
            "invalid passes environment")
    expected = {
        "GOOGLE_CLOUD_PROJECT": project,
        "FIRESTORE_DATABASE": "(default)",
        "PASSES_BUCKET": f"{project}-passes",
        "PASSES_ORIGIN": f"https://stoop-passes-{number}.us-central1.run.app",
        "PASSES_ACCOUNT": f"stoop-metrics-passes-run@{project}.iam.gserviceaccount.com",
        "PASSES_REPOSITORIES": encoded_quotas,
        "PASSES_IDLE_DAYS": "5",
        "PASSES_ENABLED": str(enabled).lower(),
        "PASSES_SEALED": "true",
        **hosted,
    }
    by_name = {e["name"]: e for e in env}
    names = set(expected) | ({"PASSES_PROVIDERS"} if providers else set())
    require(len(env) == len(by_name) and set(by_name) == names, "passes environment differs")
    for name, value in expected.items():
        require(by_name[name].get("value") == value and empty(by_name[name].get("value_source")),
                f"incorrect passes environment value: {name}")
    if providers:
        entry = by_name["PASSES_PROVIDERS"]
        try:
            configured = json.loads(entry.get("value"))
        except (TypeError, ValueError):
            configured = None
        require(configured == providers and empty(entry.get("value_source")),
                "incorrect passes environment value: PASSES_PROVIDERS")


def check_providers(providers, tenants):
    """Refuse provider settings and tenant keys the server rejects at startup."""
    gitlab, issuers = providers.get("gitlab"), []
    if gitlab is not None:
        require(set(gitlab) in ({"issuer"}, {"issuers"}), "invalid passes GitLab issuers")
        issuers = [gitlab["issuer"]] if "issuer" in gitlab else gitlab["issuers"]
        require(isinstance(issuers, list) and issuers and all(
            isinstance(i, str) and re.fullmatch(ISSUER, i) and not i.startswith("https://oidc.circleci.com")
            and i not in ("https://token.actions.githubusercontent.com", "https://agent.buildkite.com",
                          "https://reports.stoop.build")
            for i in issuers) and len(set(issuers)) == len(issuers), "invalid passes GitLab issuers")
    circle = providers.get("circleci")
    require(circle is None or circle == {} or set(circle) == {"org_id"}
            and isinstance(circle["org_id"], str) and re.fullmatch(UUID, circle["org_id"]),
            "invalid passes CircleCI organization")
    require(providers.get("buildkite") in (None, {}), "invalid passes Buildkite settings")
    require(providers.get("bitbucket") in (None, {}), "invalid passes Bitbucket settings")
    stoop = providers.get("stoop") or {}
    denied = stoop.get("denied_keys", [])
    require(set(stoop) <= {"denied_keys"} and isinstance(denied, list)
            and all(isinstance(k, str) and re.fullmatch(r"[A-Za-z0-9_-]{22}", k) for k in denied),
            "invalid passes Stoop settings")
    for tenant in tenants:
        parts = tenant.split(":")
        if parts[0] == "gitlab":
            served = "https://" + ":".join(parts[1:-1]) in issuers
        elif parts[0] == "circleci":
            served = circle is not None and circle.get("org_id", parts[1]) == parts[1]
        else:
            served = parts[0] not in ("buildkite", "bitbucket") or parts[0] in providers
        require(served, "passes repository names a provider that is off")


# Each open ceiling's environment name and the most a variable may set it to.
OPEN_CEILINGS = {
    "daily_operations": ("PASSES_OPEN_DAILY_OPERATIONS", 9_000_000),
    "daily_download_bytes": ("PASSES_OPEN_DAILY_DOWNLOAD_BYTES", 2 << 30),
    "tenant_daily_operations": ("PASSES_OPEN_TENANT_DAILY_OPERATIONS", 9_000_000),
    "tenant_daily_download_bytes": ("PASSES_OPEN_TENANT_DAILY_DOWNLOAD_BYTES", 2 << 30),
    "max_age_days": ("PASSES_OPEN_MAX_AGE_DAYS", 7),
}


def buildkite_pins(plan):
    """Report whether the reports service pins Buildkite sources with the pass service."""
    def on(name):
        value = variable(plan, name)
        require(type(value) is bool, f"{name} must be a known boolean")
        return value
    return on("reports_buildkite") and on("reports_provisioned") and on("passes_provisioned") and on("passes_session_accepted")


def pass_settings(plan, enabled, project):
    """Return the environment the hosted pass settings add, and the providers apart."""
    session = variable(plan, "passes_session_accepted")
    require(type(session) is bool, "passes_session_accepted must be a known boolean")
    admission = variable(plan, "passes_admission")
    require(admission in ("allowlist", "open"), "invalid passes admission")
    # These bounds cap what a configuration change alone can spend.
    ceiling = variable(plan, "passes_open_daily_bytes")
    require(type(ceiling) is int and 0 <= ceiling <= 10 << 30, "invalid passes daily byte ceiling")
    # One instance and the server's own defaults keep open use within the
    # approved monthly cost; OPERATIONS.md states the sums.
    require(admission == "allowlist" or variable(plan, "passes_max_instances") == 1,
            "open admission allows one instance")
    ceilings = variable(plan, "passes_open_ceilings")
    require(isinstance(ceilings, dict) and set(ceilings) <= set(OPEN_CEILINGS)
            and all(value is None or (type(value) is int and 1 <= value <= OPEN_CEILINGS[name][1])
                    for name, value in ceilings.items()), "invalid passes open ceilings")
    require(admission == "allowlist" or ceiling > 0, "open admission requires a daily byte ceiling")
    quota = variable(plan, "passes_open_quota_bytes")
    require(type(quota) is int and 0 < quota <= 10 << 30, "invalid passes open project quota")
    rate = variable(plan, "passes_open_requests_per_second")
    require(type(rate) is int and 1 <= rate <= 30, "invalid passes open request rate")
    release = variable(plan, "passes_key_release")
    require(type(release) is bool, "passes_key_release must be a known boolean")
    released = variable(plan, "passes_key_release_providers")
    require(isinstance(released, list) and released and len(set(released)) == len(released)
            and set(released) <= {"github", "gitlab", "circleci", "buildkite", "bitbucket"},
            "invalid passes key release providers")
    require(session or not release, "passes key release requires the session")
    deny = variable(plan, "passes_deny")
    require(isinstance(deny, list) and all(isinstance(t, str) and re.fullmatch(DENY, t) for t in deny),
            "invalid passes deny list")
    issuers = variable(plan, "passes_ci_issuers")
    require(isinstance(issuers, dict) and set(issuers) <= {"gitlab", "circleci", "buildkite", "bitbucket", "stoop"}
            and all(value is None or isinstance(value, dict) for value in issuers.values()),
            "invalid passes CI issuers")
    providers = {name: {key: value for key, value in settings.items() if value is not None}
                 for name, settings in issuers.items() if settings is not None}
    check_providers(providers, variable(plan, "passes_repositories"))
    # Jobs from other providers reach the hosted service through a session.
    require(session or not providers, "passes CI issuers require the session")
    env = {}
    if session:
        env["PASSES_JOB_AUDIENCE"] = "https://passes.stoop.build"
    if buildkite_pins(plan):
        env["PASSES_REPORTS_ACCOUNT"] = f"stoop-metrics-reports-run@{project}.iam.gserviceaccount.com"
    if admission != "allowlist":
        env["PASSES_ADMISSION"] = admission
    if ceiling:
        env["PASSES_OPEN_DAILY_BYTES"] = str(ceiling)
    if deny:
        env["PASSES_DENY"] = ",".join(deny)
    if quota != 1 << 30:
        env["PASSES_OPEN_QUOTA_BYTES"] = str(quota)
    if rate != 10:
        env["PASSES_OPEN_REQUESTS_PER_SECOND"] = str(rate)
    for name, value in ceilings.items():
        if value is not None:
            env[OPEN_CEILINGS[name][0]] = str(value)
    if release:
        env["PASSES_KEY_RELEASE"] = "true"
        env["PASSES_KEY_RELEASE_PROVIDERS"] = ",".join(released)
    return env, providers


def check_hosted_reports_run(after, change, project, switches, plan):
    for key in ("project", "name", "location", "ingress", "invoker_iam_disabled",
                "default_uri_disabled", "deletion_protection", "labels"):
        known(change, key)
    require(switches["reports_provisioned"], "reports resources not provisioned")
    publish = switches["reports_publish_accepted"]
    views = switches["reports_views_accepted"]
    if switches["reports_active"]:
        require(change["actions"] in (["update"], ["no-op"]),
                "reports switches must be off on service creation and replacement")
    require(after.get("project") == project and after.get("name") == "stoop-reports"
            and after.get("location") == "us-central1"
            and after.get("ingress") == "INGRESS_TRAFFIC_ALL"
            and after.get("invoker_iam_disabled") is True
            and after.get("default_uri_disabled") is False
            and after.get("deletion_protection") is True,
            "incorrect reports service configuration")
    require(after.get("labels", {}).get("stoop-commit") == variable(plan, "commit_sha"),
            "reports revision must carry the tested commit")
    template = one(after.get("template"), "reports template")
    known(change, "template", 0, "service_account")
    require(template.get("service_account") == f"stoop-metrics-reports-run@{project}.iam.gserviceaccount.com"
            and empty(template.get("volumes")), "incorrect reports identity or volumes")
    scaling = one(template.get("scaling"), "reports scaling")
    known(change, "template", 0, "scaling", 0, "max_instance_count")
    require(scaling.get("max_instance_count") == 1 and scaling.get("min_instance_count") in (0, None)
            and template.get("timeout") == "30s" and template.get("max_instance_request_concurrency") == 80,
            "incorrect reports scaling or timeout")
    container = one(template.get("containers"), "reports container")
    for key in ("image", "env", "command", "volume_mounts"):
        known(change, "template", 0, "containers", 0, key)
    image = container.get("image")
    pattern = rf"us-central1-docker\.pkg\.dev/{re.escape(project)}/collector/stoop-metrics@sha256:[0-9a-f]{{64}}"
    require(isinstance(image, str) and re.fullmatch(pattern, image) and image == variable(plan, "image")
            and container.get("command") == ["/stoop-reports"] and empty(container.get("volume_mounts")),
            "incorrect reports image, command or mounts")
    app_id = variable(plan, "reports_github_app_id")
    client_id = variable(plan, "reports_github_client_id")
    require(isinstance(app_id, str) and re.fullmatch(r"[1-9][0-9]*", app_id)
            and isinstance(client_id, str) and re.fullmatch(r"[A-Za-z0-9_][A-Za-z0-9_.-]*", client_id),
            "reports GitHub App identifiers must be configured")
    github_id = r"[1-9][0-9]{0,15}"
    owners = variable(plan, "reports_owners")
    ids = owners.split(",") if isinstance(owners, str) else []
    require(1 <= len(ids) <= 100 and len(set(ids)) == len(ids)
            and all(re.fullmatch(github_id, owner) for owner in ids),
            "invalid reports owner allowlist")
    repositories = variable(plan, "reports_repositories")
    require(isinstance(repositories, str), "invalid reports repository allowlist")
    pairs = repositories.split(",") if repositories else []
    require(len(pairs) <= 100, "invalid reports repository allowlist")
    seen = set()
    for pair in pairs:
        match = re.fullmatch(rf"({github_id})/({github_id})", pair)
        require(match and match[1] not in ids and match[2] not in seen,
                "invalid reports repository allowlist")
        seen.add(match[2])
    expected = {
        "GOOGLE_CLOUD_PROJECT": project,
        "FIRESTORE_DATABASE": "reports",
        "PUBLIC_ORIGIN": "https://reports.stoop.build",
        "PUBLISH_AUDIENCE": "https://reports.stoop.build/v1/runs",
        "PUBLISH_ACCEPTED": str(publish).lower(),
        "VIEWS_ACCEPTED": str(views).lower(),
        "GITHUB_APP_ID": app_id,
        "GITHUB_CLIENT_ID": client_id,
        "REPORTS_OWNERS": owners,
    }
    if repositories:
        expected["REPORTS_REPOSITORIES"] = repositories
    providers = report_provider_env(plan)
    require(views or "REPORTS_ISSUER" not in providers, "the reports issuer requires accepted views")
    gitlab = providers.pop("REPORTS_GITLAB", None)
    expected.update(providers)
    secrets = {
        "APP_KEY": "stoop-reports-app-key",
        "OAUTH_SECRET": "stoop-reports-oauth-secret",
        "SESSION_KEY": "stoop-reports-session-key",
    }
    if "REPORTS_BITBUCKET_CLIENT_ID" in providers:
        secrets["REPORTS_BITBUCKET_CLIENT_SECRET"] = "stoop-reports-bitbucket-secret"
    if "REPORTS_ISSUER" in providers:
        secrets["REPORTS_SIGNING_KEY"] = "stoop-reports-signing-key"
    env = container.get("env")
    require(isinstance(env, list) and all(isinstance(e, dict) and isinstance(e.get("name"), str) for e in env),
            "invalid reports environment")
    by_name = {e["name"]: e for e in env}
    names = set(expected) | set(secrets) | ({"REPORTS_GITLAB"} if gitlab else set())
    require(len(env) == len(by_name) and set(by_name) == names,
            "reports environment names must match the contract exactly")
    for name, value in expected.items():
        require(by_name[name].get("value") == value and empty(by_name[name].get("value_source")),
                f"incorrect reports environment value: {name}")
    if gitlab:
        entry = by_name["REPORTS_GITLAB"]
        try:
            configured = json.loads(entry.get("value"))
        except (TypeError, ValueError):
            configured = None
        require(configured == gitlab and empty(entry.get("value_source")),
                "incorrect reports environment value: REPORTS_GITLAB")
    for name, secret_name in secrets.items():
        entry = by_name[name]
        require(empty(entry.get("value")), f"{name} must use a secret reference")
        source = one(entry.get("value_source"), f"{name} source")
        key = one(source.get("secret_key_ref"), f"{name} reference")
        require(key.get("secret") == secret_name and key.get("version") == "1",
                f"incorrect {name} secret reference")


def report_provider_env(plan):
    """Return the environment the providers beyond GitHub add, GitLab's as a map."""
    gitlab = variable(plan, "reports_gitlab")
    require(isinstance(gitlab, dict) and all(
        host != "github.com" and re.fullmatch(r"[a-z0-9.-]+(?::[0-9]+)?", host)
        and isinstance(client, str) and re.fullmatch(r"[A-Za-z0-9_.-]{1,128}", client)
        for host, client in gitlab.items()), "invalid reports GitLab instances")
    env = {}
    if gitlab:
        env["REPORTS_GITLAB"] = gitlab
    for name in ("circleci", "buildkite", "bitbucket"):
        enabled = variable(plan, f"reports_{name}")
        require(type(enabled) is bool, f"reports_{name} must be a known boolean")
        if enabled:
            env[f"REPORTS_{name.upper()}"] = "true"
    client = variable(plan, "reports_bitbucket_client_id")
    require(isinstance(client, str) and re.fullmatch(r"[A-Za-z0-9_.-]{0,128}", client),
            "invalid reports Bitbucket consumer")
    if client:
        env["REPORTS_BITBUCKET_CLIENT_ID"] = client
    issuer = variable(plan, "reports_issuer")
    require(type(issuer) is bool, "reports_issuer must be a known boolean")
    if issuer:
        env["REPORTS_ISSUER"] = "true"
    projects = variable(plan, "reports_projects")
    require(isinstance(projects, list) and all(
        isinstance(t, str) and re.fullmatch(TENANT, t) and ":" in t for t in projects),
            "invalid reports project list")
    if projects:
        env["REPORTS_PROJECTS"] = ",".join(projects)
    admission = variable(plan, "reports_admission")
    require(admission in ("allowlist", "open"), "invalid reports admission")
    if admission == "open":
        env["REPORTS_ADMISSION"] = "open"
    # The pass deny list refuses the same tenants reports.
    deny = variable(plan, "passes_deny")
    require(isinstance(deny, list) and all(isinstance(t, str) and re.fullmatch(DENY, t) for t in deny),
            "invalid reports deny list")
    if deny:
        env["REPORTS_DENY"] = ",".join(deny)
    if buildkite_pins(plan):
        env["REPORTS_PASSES_PINS"] = f"https://stoop-passes-{variable(plan, 'project_number')}.us-central1.run.app/v1/pins"
    return env


def check_scheduler(after, change, project):
    for key in ("project", "name", "region", "schedule", "time_zone", "attempt_deadline"):
        known(change, key)
    require(after.get("project") == project and after.get("name") == "stoop-metrics-totals-refresh"
            and after.get("region") == "us-central1", "unexpected scheduler job")
    require(after.get("schedule") == "*/15 * * * *" and after.get("time_zone") == "Etc/UTC"
            and after.get("attempt_deadline") == "30s", "incorrect scheduler cadence")
    # Retries stay off through the API default. The provider cannot read back a declared
    # retry_count of 0, so any retry_config block is either a perpetual diff or a retry.
    require(empty(after.get("retry_config")), "scheduler must not declare retry_config; the API default is no retries")
    target = one(after.get("http_target"), "scheduler target")
    for key in ("http_method", "oidc_token", "oauth_token"):
        known(change, "http_target", 0, key)
    require(target.get("http_method") == "GET" and empty(target.get("oidc_token"))
            and empty(target.get("oauth_token")), "scheduler must use an unauthenticated GET")
    uri = target.get("uri")
    if unknown_at(change.get("after_unknown", {}), "http_target", 0, "uri"):
        require(uri is None, "unknown scheduler URI has a conflicting value")
    else:
        require(isinstance(uri, str) and re.fullmatch(r"https://[^/?#]+/v1/totals", uri),
                "scheduler URI must use HTTPS and end in /v1/totals")


def check_hosting_version(after, change, project):
    known(change, "site_id")
    known(change, "config", 0, "rewrites")
    site = after.get("site_id")
    require(site in {f"{project}-metrics", f"{project}-reports"}, "incorrect Hosting site")
    config = one(after.get("config"), "Hosting config")
    require(empty(config.get("redirects")), "Hosting redirects are not allowed")
    rewrite = one(config.get("rewrites"), "Hosting rewrites")
    run = one(rewrite.get("run"), "Hosting rewrite target")
    service = "stoop-metrics" if site == f"{project}-metrics" else "stoop-reports"
    require(rewrite.get("glob") == "**" and run.get("service_id") == service
            and run.get("region") == "us-central1", "Hosting must rewrite all paths to its service")
    require(empty(rewrite.get("function")) and empty(rewrite.get("dynamic_links")),
            "unexpected Hosting rewrite target")


def check_reports_hosting_binding(plan, version, release):
    require(version.get("address") == "module.hosted_reports[0].google_firebase_hosting_version.reports"
            and release.get("address") == "module.hosted_reports[0].google_firebase_hosting_release.reports",
            "reports Hosting resources must use the reviewed module addresses")
    version_change, release_change = version["change"], release["change"]
    version_name = version_change["after"].get("name")
    release_name = release_change["after"].get("version_name")
    version_unknown = unknown_at(version_change.get("after_unknown", {}), "name")
    release_unknown = unknown_at(release_change.get("after_unknown", {}), "version_name")
    if not version_unknown and not release_unknown:
        require(isinstance(version_name, str) and version_name and version_name == release_name,
                "reports Hosting release must reference its checked version")
        return
    require(version_unknown and release_unknown and version_name is None and release_name is None,
            "reports Hosting version binding is partially unknown")
    configuration = plan.get("configuration") or {}
    root = configuration.get("root_module") or {}
    module_call = (root.get("module_calls") or {}).get("hosted_reports") or {}
    resources = (module_call.get("module") or {}).get("resources") or []
    require(isinstance(resources, list), "reports Hosting configuration is missing")
    matches = [item for item in resources if isinstance(item, dict)
               and item.get("address") == "google_firebase_hosting_release.reports"]
    require(len(matches) == 1, "reports Hosting release configuration is missing or duplicated")
    expression = (matches[0].get("expressions") or {}).get("version_name")
    require(isinstance(expression, dict) and set(expression) == {"references"}
            and isinstance(expression["references"], list), "reports Hosting release reference is missing")
    references = expression["references"]
    require("google_firebase_hosting_version.reports.name" in references
            and set(references) <= {"google_firebase_hosting_version.reports",
                                    "google_firebase_hosting_version.reports.name"}
            and len(references) == len(set(references)),
            "reports Hosting release must reference the checked version configuration")


def check_registry(after, change, project):
    for key in ("project", "location", "repository_id", "format", "deletion_policy", "docker_config",
                "cleanup_policy_dry_run", "cleanup_policies"):
        known(change, key)
    require(after.get("project") == project and after.get("location") == "us-central1"
            and after.get("repository_id") == "collector" and after.get("format") == "DOCKER"
            and after.get("deletion_policy") == "PREVENT", "incorrect protected collector registry")
    require(empty(after.get("docker_config")) and after.get("cleanup_policy_dry_run") is False,
            "registry protection tags must be movable and cleanup enforced")
    policies = after.get("cleanup_policies")
    require(isinstance(policies, list) and len(policies) == 3 and all(isinstance(p, dict) for p in policies),
            "registry must have exactly three cleanup policies")
    by_id = {p.get("id"): p for p in policies}
    require(set(by_id) == {"keep-recent", "keep-protected", "delete-untagged"}, "unexpected registry cleanup policies")
    keep, protected, delete = by_id["keep-recent"], by_id["keep-protected"], by_id["delete-untagged"]
    recent = one(keep.get("most_recent_versions"), "registry recent versions")
    condition = one(delete.get("condition"), "registry delete condition")
    tagged = one(protected.get("condition"), "registry protection condition")
    require(keep.get("action") == "KEEP" and recent.get("keep_count") == 10
            and empty(recent.get("package_name_prefixes")) and empty(keep.get("condition")),
            "registry must keep the 10 most recent versions")
    require(protected.get("action") == "KEEP" and tagged.get("tag_state") == "TAGGED"
            and isinstance(tagged.get("tag_prefixes"), list)
            and sorted(tagged["tag_prefixes"]) == ["candidate", "rollback", "serving"]
            and empty(protected.get("most_recent_versions"))
            and all(empty(tagged.get(key)) for key in
                    ("version_name_prefixes", "package_name_prefixes", "older_than", "newer_than")),
            "registry must keep the protection tags")
    require(delete.get("action") == "DELETE" and condition.get("tag_state") == "UNTAGGED"
            and condition.get("older_than") == "604800s" and empty(delete.get("most_recent_versions"))
            and all(empty(condition.get(key)) for key in
                    ("tag_prefixes", "version_name_prefixes", "package_name_prefixes", "newer_than")),
            "registry may delete only untagged versions older than seven days")


def check_after(kind, after, change, project, switches, plan):
    require(isinstance(after, dict), "managed resource is missing planned values")
    if kind == "google_cloud_run_v2_service":
        if after.get("name") == "stoop-passes":
            check_pass_run(after, change, project, plan)
        elif after.get("name") == "stoop-reports":
            check_hosted_reports_run(after, change, project, switches, plan)
        else:
            check_run(after, change, project, switches, plan)
    elif kind == "google_cloud_scheduler_job":
        check_scheduler(after, change, project)
    elif kind == "google_firebase_hosting_version":
        check_hosting_version(after, change, project)
    elif kind == "google_artifact_registry_repository":
        check_registry(after, change, project)
    elif kind == "google_firestore_database":
        for key in ("project", "name", "location_id", "type", "delete_protection_state", "deletion_policy"):
            known(change, key)
        require(after.get("project") == project and after.get("name") in {"(default)", "reports"}
                and after.get("location_id") == "us-central1" and after.get("type") == "FIRESTORE_NATIVE"
                and after.get("delete_protection_state") == "DELETE_PROTECTION_ENABLED"
                and after.get("deletion_policy") == "PREVENT", "incorrect protected Firestore database")
    elif kind == "google_firestore_index":
        for key in ("project", "database", "query_scope"):
            known(change, key)
        require(after.get("project") == project and after.get("database") == "(default)"
                and after.get("query_scope") == "COLLECTION", "index must target the default database and COLLECTION scope")
    elif kind == "google_firestore_field":
        for key in ("project", "database", "collection", "field", "index_config"):
            known(change, key)
        database, collection, field = after.get("database"), after.get("collection"), after.get("field")
        require(after.get("project") == project and (
            (database == "(default)" and collection in {"jobs", "projects", "passes", "pathsets", "reservations"} and field == "expire_at")
            or (database == "reports" and collection in {"repos", "names", "runs", "login_states", "login_requests", "logins", "usage", "counted", "seen"} and field == "expire_at")
            or (database == "reports" and collection == "runs" and field == "record")
        ), "incorrect Firestore field")
        mask = change.get("after_unknown") or {}
        require(isinstance(mask, dict) and mask.get("ttl_config") is not True, "TTL configuration is unknown")
        if field == "expire_at":
            ttl = one(after.get("ttl_config"), "TTL config")
            require(empty(ttl.get("expiration_offset")), "TTL expiration offset must not be set")
        else:
            require(empty(after.get("ttl_config")), "record must not have TTL")
        require(empty(one(after.get("index_config"), "field index config").get("indexes")),
                "protected fields must not be indexed")
    elif kind == "google_secret_manager_secret_version":
        for key in ("secret", "deletion_policy", "secret_data_wo_version", "is_secret_data_base64", "secret_data", "enabled"):
            known(change, key)
        require(after.get("secret") in {"stoop-metrics-pkey", f"projects/{project}/secrets/stoop-metrics-pkey"}
                and after.get("deletion_policy") == "PREVENT" and after.get("secret_data_wo_version") == "1"
                and after.get("is_secret_data_base64") is False and empty(after.get("secret_data"))
                and after.get("enabled") is True,
                "collector secret must be protected and written only as base64 text")
        require(after.get("version") in (None, "1"), "collector secret must be version 1")
        if change.get("actions") != ["create"]:
            known(change, "version")
            require(after.get("version") == "1", "existing collector secret must be version 1")
    elif kind == "google_firebase_hosting_site":
        for key in ("project", "site_id", "deletion_policy"):
            known(change, key)
        require(after.get("project") == project and after.get("site_id") in {f"{project}-metrics", f"{project}-reports"}
                and after.get("deletion_policy") == "PREVENT", "incorrect protected Hosting site")
    elif kind == "google_firebase_hosting_custom_domain":
        for key in ("project", "site_id", "custom_domain", "deletion_policy"):
            known(change, key)
        require(after.get("project") == project and (
            (after.get("site_id"), after.get("custom_domain")) in {
                (f"{project}-metrics", "metrics.stoop.build"),
                (f"{project}-reports", "reports.stoop.build")
            }) and after.get("deletion_policy") == "PREVENT", "incorrect protected Hosting domain")
    elif kind == "google_firebase_hosting_release":
        known(change, "site_id")
        require(after.get("site_id") in {f"{project}-metrics", f"{project}-reports"},
                "incorrect Hosting release site")
    elif kind == "google_firebaserules_ruleset":
        known(change, "project")
        known(change, "source")
        source = one(after.get("source"), "Firestore rules source")
        file = one(source.get("files"), "Firestore rules file")
        require(after.get("project") == project and file.get("name") == "firestore.rules"
                and file.get("content") == RULES, "Firestore rules must deny all client access")
    elif kind == "google_firebaserules_release":
        known(change, "project")
        known(change, "name")
        require(after.get("project") == project and after.get("name") in {"cloud.firestore", "cloud.firestore/reports"},
                "incorrect Firestore rules release")
    elif kind == "google_logging_project_exclusion":
        for key in ("project", "name", "filter", "disabled"):
            known(change, key)
        names = {"stoop-metrics-requests": "stoop-metrics", "stoop-reports-requests": "stoop-reports"}
        name = after.get("name")
        service = names.get(name)
        if name == "stoop-reports-hosting-requests":
            escaped_project = project.replace(".", r"\.")
            expected = ('resource.type="firebase_domain" AND log_id("firebasehosting.googleapis.com/webrequests") '
                        'AND httpRequest.requestUrl=~"(?i)^https?://(reports\\\\.stoop\\\\.build|'
                        f'{escaped_project}-reports\\\\.web\\\\.app|{escaped_project}-reports\\\\.firebaseapp\\\\.com)'
                        '\\\\.?(:[0-9]+)?([/?]|$)"')
        else:
            expected = f'resource.type="cloud_run_revision" AND resource.labels.service_name="{service}" AND log_id("run.googleapis.com/requests")'
        require(after.get("project") == project and (service is not None or name == "stoop-reports-hosting-requests")
                and after.get("filter") == expected and after.get("disabled") in (False, None),
                "incorrect request log exclusion")


def check_plan(root, plan):
    require(isinstance(plan, dict) and plan.get("errored") is False,
            "plan errored or is missing its error status")
    require(plan.get("complete") is True and not plan.get("deferred_changes"),
            "plan is incomplete or has deferred changes")
    project = variable(plan, "project_id")
    require(isinstance(project, str) and re.fullmatch(r"[a-z][a-z0-9-]{4,28}[a-z0-9]", project),
            "invalid project_id")
    prior = plan.get("prior_state")
    require(prior is None or isinstance(prior, dict), "invalid prior state")
    values = (prior or {}).get("values") or {}
    require(isinstance(values, dict), "invalid prior state values")
    first_plan = not has_managed_resources(values.get("root_module") or {})
    switches = check_switches(plan, values) if root == "runtime" else None
    changes = plan.get("resource_changes", [])
    require(isinstance(changes, list), "invalid resource changes")
    count = 0
    singletons = set()
    reports_fields = set()
    services = {}
    reports_hosting = {}
    rules = {}
    for resource in changes:
        require(isinstance(resource, dict) and resource.get("mode") in {"data", "managed"},
                "invalid resource change")
        change = resource.get("change")
        require(isinstance(change, dict), "invalid resource action")
        require(change.get("importing") is None, "imports require a separate reviewed change")
        if resource["mode"] == "data":
            continue
        kind, actions = resource.get("type"), change.get("actions")
        require(kind in ALLOWED[root], "resource type is not allowed")
        require(isinstance(actions, list), "invalid resource action")
        if kind not in {"google_firestore_field", "google_firestore_index"}:
            after = change.get("after") or {}
            if kind in {"google_cloud_run_v2_service", "google_firestore_database", "google_firebaserules_release", "google_logging_project_exclusion"}:
                singleton = (kind, after.get("name"))
            elif kind in {"google_firebase_hosting_version", "google_firebase_hosting_release", "google_firebase_hosting_site", "google_firebase_hosting_custom_domain"}:
                singleton = (kind, after.get("site_id"))
            else:
                singleton = kind
            require(singleton not in singletons, "duplicate singleton resource type is not allowed")
            singletons.add(singleton)
        if kind == "google_cloud_run_v2_service" and change.get("after"):
            services[change["after"].get("name")] = change["after"]
        if kind in {"google_firebase_hosting_version", "google_firebase_hosting_release"} and (change.get("after") or {}).get("site_id") == f"{project}-reports":
            reports_hosting[kind] = resource
        if kind == "google_firestore_field" and (change.get("after") or {}).get("database") == "reports":
            after = change["after"]
            field_key = (after.get("collection"), after.get("field"))
            require(field_key not in reports_fields, "duplicate reports Firestore field")
            reports_fields.add(field_key)
        if kind == "google_firebaserules_ruleset":
            rules["ruleset"] = change
        elif kind == "google_firebaserules_release":
            rules[(change.get("after") or {}).get("name")] = change
        count += 1
        if first_plan:
            require(actions == ["create"], "an initial plan may only create managed resources")
        elif actions in (["no-op"], ["create"], ["update"]):
            pass
        elif actions in (["delete", "create"], ["create", "delete"]):
            require(kind in REPLACEABLE, "replacement of this resource type is not allowed")
        elif actions == ["delete"]:
            require(kind in DELETABLE, "deletion of this resource type is not allowed")
        else:
            raise ValueError("unknown resource action")
        if (kind == "google_cloud_run_v2_service" and "create" in actions
                and (change.get("after") or {}).get("name") == "stoop-metrics"):
            require(not any(switches[name] for name in
                            ("reports_accepted", "reads_accepted", "badge_reads_accepted", "claim_route_accepted")),
                    "Cloud Run creation and replacement require report, read, badge and claim routes off")
        if actions != ["delete"]:
            check_after(kind, change.get("after"), change, project, switches, plan)
    if root == "runtime" and "passes_enabled" in plan.get("variables", {}):
        enabled = variable(plan, "passes_enabled")
        require(type(enabled) is bool, "passes enabled must be a known boolean")
        require(not enabled or ("passes_provisioned" in plan.get("variables", {})
                                and variable(plan, "passes_provisioned") is True),
                "enabled passes require owner provisioning")
    if root == "runtime" and "passes_provisioned" in plan.get("variables", {}):
        provisioned = variable(plan, "passes_provisioned")
        require(type(provisioned) is bool, "passes provisioning must be a known boolean")
        require((("google_cloud_run_v2_service", "stoop-passes") in singletons) == provisioned,
                "passes service presence must match owner provisioning")
    if root == "runtime":
        provisioned = switches["reports_provisioned"]
        require((("google_cloud_run_v2_service", "stoop-reports") in singletons) == provisioned,
                "reports service presence must match owner provisioning")
        require((("google_firebase_hosting_version", f"{project}-reports") in singletons) == provisioned
                and (("google_firebase_hosting_release", f"{project}-reports") in singletons) == provisioned,
                "reports hosting presence must match owner provisioning")
        if provisioned:
            check_reports_hosting_binding(plan, reports_hosting["google_firebase_hosting_version"],
                                          reports_hosting["google_firebase_hosting_release"])
            require("stoop-metrics" in services, "reports require the reviewed metrics service in the plan")
            metrics_template = one(services["stoop-metrics"].get("template"), "metrics template")
            metrics_container = one(metrics_template.get("containers"), "metrics container")
            reports_template = one(services["stoop-reports"].get("template"), "reports template")
            reports_container = one(reports_template.get("containers"), "reports container")
            require(metrics_container.get("image") == reports_container.get("image"),
                    "reports and metrics must use the same reviewed image")
        else:
            require(variable(plan, "reports_owners") == "" and variable(plan, "reports_repositories") == "",
                    "reports allowlist requires provisioned resources")
    if root == "runtime" and (switches["reports_accepted"] or switches["reads_accepted"]):
        require(("google_cloud_run_v2_service", "stoop-metrics") in singletons,
                "enabling reports or totals requires an existing Cloud Run service in the plan")
    if root == "bootstrap":
        require(set(rules) in ({"ruleset", "cloud.firestore"}, {"ruleset", "cloud.firestore", "cloud.firestore/reports"}),
                "Firestore ruleset and required releases must be present")
        ruleset = rules["ruleset"]
        ruleset_name = ruleset["after"].get("name")
        for key in set(rules) - {"ruleset"}:
            release = rules[key]
            release_name = release["after"].get("ruleset_name")
            if ruleset_name is None and release_name is None:
                require(ruleset.get("actions") == ["create"] and release.get("actions") == ["create"]
                        and unknown_at(ruleset.get("after_unknown", {}), "name")
                        and unknown_at(release.get("after_unknown", {}), "ruleset_name"),
                        "unknown Firestore ruleset binding")
            else:
                require(isinstance(ruleset_name, str) and ruleset_name and ruleset_name == release_name,
                        "Firestore release must reference the managed ruleset")
        reports_enabled = ("google_firestore_database", "reports") in singletons
        reports_resources = (
            ("google_firebaserules_release", "cloud.firestore/reports"),
            ("google_firebase_hosting_site", f"{project}-reports"),
            ("google_firebase_hosting_custom_domain", f"{project}-reports"),
            ("google_logging_project_exclusion", "stoop-reports-requests"),
            ("google_logging_project_exclusion", "stoop-reports-hosting-requests"),
        )
        require(all((resource in singletons) == reports_enabled for resource in reports_resources),
                "reports substrate must include its database, rules, site, domain and logging exclusions")
        require(reports_fields == ({("repos", "expire_at"), ("names", "expire_at"),
                                   ("runs", "expire_at"), ("login_states", "expire_at"),
                                   ("login_requests", "expire_at"), ("logins", "expire_at"), ("usage", "expire_at"),
                                   ("counted", "expire_at"), ("seen", "expire_at"),
                                   ("runs", "record")} if reports_enabled else set()),
                "reports Firestore fields must match the retention and index contract")
    return count, first_plan, switches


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
        count, first_plan, switches = check_plan(args.root, plan)
    except (OSError, json.JSONDecodeError, TypeError, AttributeError, ValueError) as error:
        print(f"plan rejected: {error}", file=sys.stderr)
        return 1
    print(f"plan accepted: {args.root}, {count} managed changes, {'initial' if first_plan else 'existing'} state")
    if args.root == "runtime":
        names = ("reports_accepted", "developer_reports_accepted", "reads_accepted", "badge_reads_accepted", "auth_routes_accepted", "claim_route_accepted")
        print("switches: " + ", ".join(f"{name}={str(switches[name]).lower()}" for name in names))
        print(f"reports_active={str(switches['reports_active']).lower()}")
    actions = {"create": 0, "update": 0, "replace": 0, "delete": 0, "no-op": 0}
    for resource in plan.get("resource_changes", []):
        if resource.get("mode") != "managed":
            continue
        change = resource["change"]["actions"]
        label = "replace" if len(change) == 2 else change[0]
        actions[label] += 1
    print("actions: " + ", ".join(f"{name}={count}" for name, count in actions.items()))
    return 0


if __name__ == "__main__":
    sys.exit(main())
