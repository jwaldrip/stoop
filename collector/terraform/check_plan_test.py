import copy
import json
import os
import pathlib
import subprocess
import sys
import unittest


GUARD = pathlib.Path(__file__).with_name("check-plan.py")
PROJECT = "stoop-ci-test"
DIGEST = "a" * 64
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


def change(kind, after, actions=None, **extra):
    return {"mode": "managed", "type": kind,
            "change": {"actions": actions or ["create"], "after": after, **extra}}


def fixtures():
    bootstrap = [
        change("google_artifact_registry_repository", {
            "project": PROJECT, "location": "us-central1", "repository_id": "collector", "format": "DOCKER",
            "deletion_policy": "PREVENT", "cleanup_policy_dry_run": False,
            "docker_config": [],
            "cleanup_policies": [
                {"id": "keep-recent", "action": "KEEP", "most_recent_versions": [{"keep_count": 10}]},
                {"id": "keep-protected", "action": "KEEP", "condition": [{"tag_state": "TAGGED", "tag_prefixes": ["serving", "rollback", "candidate"]}]},
                {"id": "delete-untagged", "action": "DELETE", "condition": [{"tag_state": "UNTAGGED", "older_than": "604800s"}]},
            ],
        }),
        change("google_firestore_database", {
            "project": PROJECT, "name": "(default)", "location_id": "us-central1", "type": "FIRESTORE_NATIVE",
            "delete_protection_state": "DELETE_PROTECTION_ENABLED", "deletion_policy": "PREVENT",
        }),
        change("google_firestore_field", {
            "project": PROJECT, "database": "(default)", "collection": "jobs", "field": "expire_at",
            "ttl_config": [{}], "index_config": [{"indexes": []}],
        }),
        change("google_firebaserules_ruleset", {
            "project": PROJECT, "name": f"projects/{PROJECT}/rulesets/test-rules", "source": [{"files": [{"name": "firestore.rules", "content": RULES}]}],
        }),
        change("google_firebaserules_release", {"project": PROJECT, "name": "cloud.firestore", "ruleset_name": f"projects/{PROJECT}/rulesets/test-rules"}),
        change("google_logging_project_exclusion", {
            "project": PROJECT, "name": "stoop-metrics-requests", "disabled": False,
            "filter": 'resource.type="cloud_run_revision" AND resource.labels.service_name="stoop-metrics" AND log_id("run.googleapis.com/requests")',
        }),
        change("google_secret_manager_secret_version", {
            "secret": f"projects/{PROJECT}/secrets/stoop-metrics-pkey", "version": "1", "deletion_policy": "PREVENT",
            "secret_data_wo_version": "1", "is_secret_data_base64": False, "secret_data": None, "enabled": True,
        }),
        change("google_firebase_hosting_site", {"project": PROJECT, "site_id": f"{PROJECT}-metrics", "deletion_policy": "PREVENT"}),
        change("google_firebase_hosting_custom_domain", {
            "project": PROJECT, "site_id": f"{PROJECT}-metrics", "custom_domain": "metrics.stoop.build", "deletion_policy": "PREVENT",
        }),
    ]
    env_values = {
        "GOOGLE_CLOUD_PROJECT": PROJECT, "FIRESTORE_DATABASE": "(default)", "REPORTS_ACCEPTED": "false",
        "DEVELOPER_REPORTS_ACCEPTED": "false", "READS_ACCEPTED": "false", "AUTH_ROUTES_ACCEPTED": "false",
        "PUBLIC_ORIGIN": "https://metrics.stoop.build",
        "DELETE_AUDIENCE": "https://metrics.stoop.build/v1/delete",
        "BADGE_READS_ACCEPTED": "false",
        "REPORT_AUDIENCE": "https://metrics.stoop.build/v1/reports",
        "REPORT_DENIED": "none",
        "CLAIM_ROUTE_ACCEPTED": "false",
    }
    env = [{"name": name, "value": value} for name, value in env_values.items()]
    env.append({"name": "PKEY_SECRET", "value_source": [{"secret_key_ref": [{"secret": "stoop-metrics-pkey", "version": "1"}]}]})
    runtime = [
        change("google_cloud_run_v2_service", {
            "project": PROJECT, "name": "stoop-metrics", "location": "us-central1", "ingress": "INGRESS_TRAFFIC_ALL",
            "invoker_iam_disabled": True, "default_uri_disabled": False,
            "template": [{"service_account": f"stoop-metrics-run@{PROJECT}.iam.gserviceaccount.com", "volumes": [],
                          "scaling": [{"max_instance_count": 2}],
                          "containers": [{"image": f"us-central1-docker.pkg.dev/{PROJECT}/collector/stoop-metrics@sha256:{DIGEST}",
                                          "env": env, "volume_mounts": []}]}],
        }),
        change("google_firebase_hosting_version", {
            "site_id": f"{PROJECT}-metrics", "config": [{"rewrites": [{"glob": "**", "run": [{"service_id": "stoop-metrics", "region": "us-central1"}]}]}],
        }),
        change("google_firebase_hosting_release", {"site_id": f"{PROJECT}-metrics"}),
        change("google_cloud_scheduler_job", {
            "project": PROJECT, "name": "stoop-metrics-totals-refresh", "region": "us-central1",
            "schedule": "*/15 * * * *", "time_zone": "Etc/UTC", "attempt_deadline": "30s",
            "retry_config": [],
            "http_target": [{"http_method": "GET", "uri": "https://stoop-metrics-test.run.app/v1/totals", "oidc_token": [], "oauth_token": []}],
        }),
        change("google_firestore_index", {"project": PROJECT, "database": "(default)", "query_scope": "COLLECTION"}),
    ]
    return {"bootstrap": bootstrap, "runtime": runtime}


def plan(root, *, existing=False, **overrides):
    resources = fixtures()[root]
    for resource in resources:
        resource["change"]["actions"] = ["no-op"] if existing else ["create"]
    variables = {"project_id": {"value": PROJECT}}
    if root == "runtime":
        variables.update({"reports_accepted": {"value": False}, "developer_reports_accepted": {"value": False},
                          "reports_provisioned": {"value": False}, "reports_owners": {"value": ""},
                          "reports_repositories": {"value": ""},
                          "reports_publish_accepted": {"value": False}, "reports_views_accepted": {"value": False},
                          "reads_accepted": {"value": False}, "badge_reads_accepted": {"value": False}, "auth_routes_accepted": {"value": False},
                          "claim_route_accepted": {"value": False}, "report_denied": {"value": ""}})
    prior = {"values": {"root_module": {"resources": [{"mode": "managed"}]},
                        "outputs": {"reports_accepted": {"value": False}, "developer_reports_accepted": {"value": False},
                                    "auth_routes_accepted": {"value": False}}}} if existing else None
    planned = {"outputs": {"auth_routes_accepted": {"value": False, "type": "bool", "sensitive": False},
                           "claim_route_accepted": {"value": False, "type": "bool", "sensitive": False},
                           "badge_reads_accepted": {"value": False, "type": "bool", "sensitive": False},
                           "report_audience": {"value": "https://metrics.stoop.build/v1/reports"}}} if root == "runtime" else {}
    return {"errored": False, "complete": True, "variables": variables, "prior_state": prior,
            "planned_values": planned, "resource_changes": resources, **overrides}


def resource(candidate, kind):
    return next(item for item in candidate["resource_changes"] if item["type"] == kind)


def set_path(obj, path, value):
    for key in path[:-1]:
        obj = obj[key]
    obj[path[-1]] = value


def check(root, candidate, *, configured_denied=None):
    denied = candidate.get("variables", {}).get("report_denied", {}).get("value", "")
    env = os.environ | {"TF_VAR_report_denied": denied if isinstance(denied, str) else ""}
    if configured_denied is not None:
        env["TF_VAR_report_denied"] = configured_denied
    return subprocess.run([sys.executable, str(GUARD), root, "-"], input=json.dumps(candidate),
                          text=True, capture_output=True, check=False, env=env)


class PlanGuardTest(unittest.TestCase):
    def assert_accepts(self, root, candidate):
        result = check(root, candidate)
        self.assertEqual(result.returncode, 0, result.stderr)

    def assert_rejects(self, root, candidate):
        result = check(root, candidate)
        self.assertNotEqual(result.returncode, 0, result.stdout)

    def test_passing_initial_and_repeat_plans(self):
        for root in ("bootstrap", "runtime"):
            for existing in (False, True):
                with self.subTest(root=root, existing=existing):
                    self.assert_accepts(root, plan(root, existing=existing))

    def test_steady_state_plans_after_the_first_deploy(self):
        # The next run starts from existing state: the service changes (commit label, image), the rest is unchanged.
        candidate = plan("runtime", existing=True)
        resource(candidate, "google_cloud_run_v2_service")["change"]["actions"] = ["update"]
        result = check("runtime", candidate)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("existing state", result.stdout)
        self.assertIn("actions: create=0, update=1, replace=0, delete=0, no-op=4", result.stdout)
        result = check("runtime", plan("runtime", existing=True))
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("actions: create=0, update=0, replace=0, delete=0, no-op=5", result.stdout)
        # The drift that failed the post-apply clean-plan gate: a scheduler update that declares retry_config.
        candidate = plan("runtime", existing=True)
        scheduler = resource(candidate, "google_cloud_scheduler_job")
        scheduler["change"]["actions"] = ["update"]
        scheduler["change"]["after"]["retry_config"] = [{"retry_count": 0}]
        result = check("runtime", candidate)
        self.assertNotEqual(result.returncode, 0, result.stdout)
        self.assertIn("scheduler must not declare retry_config", result.stderr)

    def test_report_contract_and_badge_switch(self):
        candidate = plan("runtime")
        candidate["variables"]["badge_reads_accepted"]["value"] = True
        self.assert_rejects("runtime", candidate)
        candidate = plan("runtime", existing=True)
        candidate["variables"]["badge_reads_accepted"]["value"] = True
        candidate["planned_values"]["outputs"]["badge_reads_accepted"]["value"] = True
        change = resource(candidate, "google_cloud_run_v2_service")["change"]
        change["actions"] = ["update"]
        env = change["after"]["template"][0]["containers"][0]["env"]
        next(item for item in env if item["name"] == "BADGE_READS_ACCEPTED")["value"] = "true"
        result = check("runtime", candidate)
        self.assertEqual(result.returncode, 0, result.stderr)
        for name, value in (("REPORT_AUDIENCE", "https://example.com/v1/reports"),
                            ("REPORT_DENIED", "*"),
                            ("BADGE_READS_ACCEPTED", "true")):
            candidate = plan("runtime")
            env = resource(candidate, "google_cloud_run_v2_service")["change"]["after"]["template"][0]["containers"][0]["env"]
            next(item for item in env if item["name"] == name)["value"] = value
            self.assert_rejects("runtime", candidate)

    def test_summary_contains_actions_but_not_values(self):
        candidate = plan("runtime")
        result = check("runtime", candidate)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("actions: create=5, update=0, replace=0, delete=0, no-op=0", result.stdout)
        self.assertNotIn(PROJECT, result.stdout)
        self.assertNotIn(DIGEST, result.stdout)

    def test_iam_and_unlisted_types_are_always_rejected(self):
        for root in ("bootstrap", "runtime"):
            for kind in ("google_project_iam_member", "google_project_iam_binding", "google_project_iam_policy",
                         "google_secret_manager_secret_iam_member", "google_secret_manager_secret_iam_binding",
                         "google_secret_manager_secret_iam_policy", "google_service_account_iam_member",
                         "google_service_account_iam_binding", "google_service_account_iam_policy",
                         "google_storage_bucket_iam_member", "google_cloud_run_v2_service_iam_member",
                         "google_project_service", "google_service_account", "google_secret_manager_secret"):
                with self.subTest(root=root, kind=kind):
                    candidate = plan(root)
                    candidate["resource_changes"].append(change(kind, {}))
                    self.assert_rejects(root, candidate)

    def test_actions_and_imports(self):
        for root in ("bootstrap", "runtime"):
            for kind in (item["type"] for item in fixtures()[root]):
                for action in (["delete", "create"], ["create", "delete"], ["delete"]):
                    with self.subTest(root=root, kind=kind, action=action):
                        candidate = plan(root, existing=True)
                        target = resource(candidate, kind)["change"]
                        target["actions"] = action
                        if action == ["delete"]:
                            target["after"] = None
                        allowed = kind in {"google_cloud_run_v2_service", "google_firebase_hosting_version",
                                           "google_firebase_hosting_release", "google_firestore_index"}
                        if action == ["delete"]:
                            allowed = kind == "google_firestore_index"
                        (self.assert_accepts if allowed else self.assert_rejects)(root, candidate)
        candidate = plan("bootstrap")
        resource(candidate, "google_firestore_database")["change"]["actions"] = ["update"]
        self.assert_rejects("bootstrap", candidate)
        candidate = plan("runtime", existing=True)
        resource(candidate, "google_firestore_index")["change"]["actions"] = ["forget"]
        self.assert_rejects("runtime", candidate)
        candidate = plan("runtime")
        resource(candidate, "google_firestore_index")["change"]["importing"] = {"id": "index"}
        self.assert_rejects("runtime", candidate)

    def test_runtime_content_negative_controls(self):
        run = "google_cloud_run_v2_service"
        sched = "google_cloud_scheduler_job"
        hosting = "google_firebase_hosting_version"
        idx = "google_firestore_index"
        cases = [
            (run, ["name"], "other"), (run, ["location"], "us-east1"), (run, ["ingress"], "INGRESS_TRAFFIC_INTERNAL_ONLY"),
            (run, ["invoker_iam_disabled"], False), (run, ["default_uri_disabled"], True),
            (run, ["template", 0, "service_account"], "other@example.com"),
            (run, ["template", 0, "scaling", 0, "max_instance_count"], 4),
            (run, ["template", 0, "volumes"], [{"name": "data"}]),
            (run, ["template", 0, "containers", 0, "volume_mounts"], [{"name": "data"}]),
            (run, ["template", 0, "containers", 0, "image"], f"us-central1-docker.pkg.dev/other/collector/stoop-metrics@sha256:{DIGEST}"),
            (run, ["template", 0, "containers", 0, "image"], f"us-central1-docker.pkg.dev/{PROJECT}/collector/stoop-metrics:latest"),
            (run, ["template", 0, "containers", 0, "env", 0, "name"], "EXTRA"),
            (run, ["template", 0, "containers", 0, "env", 2, "value"], "true"),
            (sched, ["http_target", 0, "http_method"], "POST"),
            (sched, ["http_target", 0, "oidc_token"], [{"service_account_email": "other"}]),
            (sched, ["http_target", 0, "oauth_token"], [{"service_account_email": "other"}]),
            (sched, ["http_target", 0, "uri"], "https://example.com/not-totals"),
            (sched, ["retry_config"], [{"retry_count": 0}]), (sched, ["retry_config"], [{"retry_count": 3}]),
            (sched, ["schedule"], "* * * * *"),
            (hosting, ["config", 0, "rewrites", 0, "glob"], "/api/**"),
            (hosting, ["config", 0, "rewrites", 0, "run", 0, "service_id"], "other"),
            (hosting, ["config", 0, "rewrites", 0, "run", 0, "region"], "us-east1"),
            (idx, ["database"], "other"), (idx, ["query_scope"], "COLLECTION_GROUP"),
        ]
        for kind, path, value in cases:
            with self.subTest(kind=kind, path=path, value=value):
                candidate = plan("runtime")
                set_path(resource(candidate, kind)["change"]["after"], path, value)
                self.assert_rejects("runtime", candidate)
        for field, value in (("secret", "other"), ("version", "latest")):
            with self.subTest(secret_field=field):
                candidate = plan("runtime")
                env = resource(candidate, run)["change"]["after"]["template"][0]["containers"][0]["env"]
                secret = next(entry for entry in env if entry["name"] == "PKEY_SECRET")
                secret["value_source"][0]["secret_key_ref"][0][field] = value
                self.assert_rejects("runtime", candidate)
        candidate = plan("runtime")
        container = resource(candidate, run)["change"]["after"]["template"][0]["containers"]
        container.append(copy.deepcopy(container[0]))
        self.assert_rejects("runtime", candidate)
        candidate = plan("runtime")
        env = resource(candidate, run)["change"]["after"]["template"][0]["containers"][0]["env"]
        env.append(copy.deepcopy(env[0]))
        self.assert_rejects("runtime", candidate)
        candidate = plan("runtime")
        rewrites = resource(candidate, hosting)["change"]["after"]["config"][0]["rewrites"]
        rewrites.append(copy.deepcopy(rewrites[0]))
        self.assert_rejects("runtime", candidate)

    def test_bootstrap_content_negative_controls(self):
        repo, db, field = "google_artifact_registry_repository", "google_firestore_database", "google_firestore_field"
        secret = "google_secret_manager_secret_version"
        cases = [
            (repo, ["format"], "MAVEN"), (repo, ["repository_id"], "other"),
            (repo, ["deletion_policy"], "DELETE"), (repo, ["cleanup_policy_dry_run"], True),
            (repo, ["docker_config"], [{"immutable_tags": True}]),
            (repo, ["docker_config"], [{"immutable_tags": False}]),
            (repo, ["cleanup_policies", 0, "most_recent_versions", 0, "keep_count"], 9),
            (repo, ["cleanup_policies", 1, "condition", 0, "tag_prefixes"], ["serving"]),
            (repo, ["cleanup_policies", 2, "condition", 0, "tag_state"], "ANY"),
            (repo, ["cleanup_policies", 2, "condition", 0, "older_than"], "3600s"),
            (repo, ["cleanup_policies", 2, "action"], "KEEP"),
            (db, ["type"], "DATASTORE_MODE"), (db, ["name"], "other"),
            (db, ["delete_protection_state"], "DELETE_PROTECTION_DISABLED"), (db, ["deletion_policy"], "DELETE"),
            (field, ["database"], "other"), (field, ["collection"], "other"), (field, ["ttl_config"], []),
            (field, ["index_config", 0, "indexes"], [{"query_scope": "COLLECTION"}]),
            (secret, ["secret"], f"projects/{PROJECT}/secrets/other"), (secret, ["deletion_policy"], "DELETE"),
            (secret, ["secret_data_wo_version"], "2"), (secret, ["is_secret_data_base64"], True),
            (secret, ["enabled"], False), (secret, ["version"], "2"),
            (secret, ["secret_data"], "payload-must-not-enter-state"),
            ("google_firebase_hosting_site", ["deletion_policy"], "DELETE"),
            ("google_firebase_hosting_custom_domain", ["custom_domain"], "other.example"),
            ("google_firebaserules_ruleset", ["source", 0, "files", 0, "content"], "allow read: if true;"),
            ("google_firebaserules_release", ["name"], "other"),
            ("google_firebaserules_release", ["ruleset_name"], f"projects/{PROJECT}/rulesets/other"),
            ("google_logging_project_exclusion", ["disabled"], True),
        ]
        for kind, path, value in cases:
            with self.subTest(kind=kind, path=path, value=value):
                candidate = plan("bootstrap")
                set_path(resource(candidate, kind)["change"]["after"], path, value)
                self.assert_rejects("bootstrap", candidate)
        candidate = plan("bootstrap", existing=True)
        resource(candidate, secret)["change"]["after"]["version"] = "2"
        self.assert_rejects("bootstrap", candidate)
        candidate = plan("bootstrap")
        resource(candidate, repo)["change"]["after"]["cleanup_policies"].append({"id": "delete-all", "action": "DELETE"})
        self.assert_rejects("bootstrap", candidate)
        candidate = plan("bootstrap")
        candidate["resource_changes"].append(copy.deepcopy(resource(candidate, secret)))
        self.assert_rejects("bootstrap", candidate)

    def test_report_switch_requires_existing_service_and_can_be_disabled(self):
        for name, env_index in (("reports_accepted", 2),):
            for actions in (["create"], ["delete", "create"], ["create", "delete"], ["update"], ["no-op"]):
                for enabled in (False, True):
                    with self.subTest(switch=name, actions=actions, enabled=enabled):
                        candidate = plan("runtime", existing=True)
                        candidate["variables"][name]["value"] = enabled
                        change = resource(candidate, "google_cloud_run_v2_service")["change"]
                        change["actions"] = actions
                        change["after"]["template"][0]["containers"][0]["env"][env_index]["value"] = str(enabled).lower()
                        if enabled and "create" in actions:
                            self.assert_rejects("runtime", candidate)
                        else:
                            self.assert_accepts("runtime", candidate)
            candidate = plan("runtime")
            candidate["variables"][name]["value"] = True
            resource(candidate, "google_cloud_run_v2_service")["change"]["after"]["template"][0]["containers"][0]["env"][env_index]["value"] = "true"
            self.assert_rejects("runtime", candidate)
            candidate = plan("runtime", existing=True)
            candidate["variables"][name]["value"] = True
            candidate["resource_changes"] = [item for item in candidate["resource_changes"]
                                               if item["type"] != "google_cloud_run_v2_service"]
            self.assert_rejects("runtime", candidate)

        for name, env_index, finding in (
            ("developer_reports_accepted", 3, "STOOP-REPORT-01"),
            ("auth_routes_accepted", 5, "STOOP-DELETE-01"),
        ):
            with self.subTest(switch=name):
                candidate = plan("runtime", existing=True)
                candidate["variables"][name]["value"] = True
                env = resource(candidate, "google_cloud_run_v2_service")["change"]["after"]["template"][0]["containers"][0]["env"]
                env[env_index]["value"] = "true"
                result = check("runtime", candidate)
                self.assertNotEqual(result.returncode, 0, result.stdout)
                self.assertIn(finding, result.stderr)

                candidate["variables"][name]["value"] = False
                env[env_index]["value"] = "false"
                candidate["prior_state"]["values"]["outputs"][name] = {"value": True}
                self.assert_accepts("runtime", candidate)

        malformed = plan("runtime", existing=True)
        malformed["prior_state"]["values"]["outputs"] = []
        self.assert_rejects("runtime", malformed)

    def enabled_intake(self):
        """The plan the deploy produces once intake is enabled: the existing service updates REPORTS_ACCEPTED."""
        candidate = plan("runtime", existing=True)
        candidate["variables"]["reports_accepted"]["value"] = True
        candidate["prior_state"]["values"]["outputs"]["reports_accepted"] = {"value": False}
        change = resource(candidate, "google_cloud_run_v2_service")["change"]
        change["actions"] = ["update"]
        env = change["after"]["template"][0]["containers"][0]["env"]
        next(item for item in env if item["name"] == "REPORTS_ACCEPTED")["value"] = "true"
        return candidate, env

    def test_enabled_intake_plan_is_accepted_only_with_exactly_the_intended_values(self):
        candidate, env = self.enabled_intake()
        result = check("runtime", candidate)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("switches: reports_accepted=true, developer_reports_accepted=false, reads_accepted=false, "
                      "badge_reads_accepted=false, auth_routes_accepted=false", result.stdout)
        self.assertIn("actions: create=0, update=1, replace=0, delete=0, no-op=4", result.stdout)
        values = {item["name"]: item.get("value") for item in env}
        self.assertEqual(values["REPORT_DENIED"], "none")

        def set_env(name, value):
            def edit(candidate, env):
                next(item for item in env if item["name"] == name)["value"] = value
            return edit

        def switch(name, env_name):
            def edit(candidate, env):
                candidate["variables"][name]["value"] = True
                next(item for item in env if item["name"] == env_name)["value"] = "true"
            return edit

        def passes_enabled(candidate, env):
            candidate["variables"]["passes_enabled"] = {"value": True}

        cases = {
            "developer reports on": switch("developer_reports_accepted", "DEVELOPER_REPORTS_ACCEPTED"),
            "auth routes on": switch("auth_routes_accepted", "AUTH_ROUTES_ACCEPTED"),
            "unconfigured denied repository": set_env("REPORT_DENIED", "repo:123"),
            "unconfigured denied owner": set_env("REPORT_DENIED", "owner:456"),
            "invalid deny list": set_env("REPORT_DENIED", "*"),
            "empty runtime deny list": set_env("REPORT_DENIED", ""),
            "other report audience": set_env("REPORT_AUDIENCE", "https://example.com/v1/reports"),
            "variable and environment disagree": set_env("REPORTS_ACCEPTED", "false"),
            "extra environment value": lambda c, e: e.append({"name": "EXTRA_SWITCH", "value": "true"}),
            "passes enabled": passes_enabled,
        }
        for label, edit in cases.items():
            with self.subTest(label=label):
                candidate, env = self.enabled_intake()
                edit(candidate, env)
                self.assert_rejects("runtime", candidate)

    def test_denied_reports_and_enabled_routes(self):
        candidate, env = self.enabled_intake()
        candidate["variables"]["report_denied"]["value"] = "repo:123,owner:456"
        next(item for item in env if item["name"] == "REPORT_DENIED")["value"] = "repo:123,owner:456"
        for name, env_name in (("reads_accepted", "READS_ACCEPTED"),
                               ("badge_reads_accepted", "BADGE_READS_ACCEPTED"),
                               ("claim_route_accepted", "CLAIM_ROUTE_ACCEPTED")):
            candidate["variables"][name]["value"] = True
            next(item for item in env if item["name"] == env_name)["value"] = "true"
            if name in ("badge_reads_accepted", "claim_route_accepted"):
                candidate["planned_values"]["outputs"][name]["value"] = True
        self.assert_accepts("runtime", candidate)
        self.assertNotEqual(check("runtime", candidate, configured_denied="repo:999").returncode, 0)
        for name, env_name in (("reports_accepted", "REPORTS_ACCEPTED"),
                               ("reads_accepted", "READS_ACCEPTED"),
                               ("badge_reads_accepted", "BADGE_READS_ACCEPTED"),
                               ("claim_route_accepted", "CLAIM_ROUTE_ACCEPTED")):
            for actions in (["create"], ["delete", "create"], ["create", "delete"]):
                modified = plan("runtime", existing=True)
                modified["variables"][name]["value"] = True
                if name in ("badge_reads_accepted", "claim_route_accepted"):
                    modified["planned_values"]["outputs"][name]["value"] = True
                service = resource(modified, "google_cloud_run_v2_service")["change"]
                service["actions"] = actions
                next(item for item in service["after"]["template"][0]["containers"][0]["env"] if item["name"] == env_name)["value"] = "true"
                self.assert_rejects("runtime", modified)
        for actions in (["create"], ["delete", "create"], ["create", "delete"]):
            modified = copy.deepcopy(candidate)
            resource(modified, "google_cloud_run_v2_service")["change"]["actions"] = actions
            self.assert_rejects("runtime", modified)
        for denied in ("*", "repo:123,", " repo:123", "repo:123,repo:123",
                       "repo:0", "repo:01", "owner:0", "none,repo:1",
                       ",".join(f"repo:{i}" for i in range(1, 202))):
            with self.subTest(denied=denied):
                modified = copy.deepcopy(candidate)
                modified["variables"]["report_denied"]["value"] = denied
                next(item for item in resource(modified, "google_cloud_run_v2_service")["change"]["after"]["template"][0]["containers"][0]["env"] if item["name"] == "REPORT_DENIED")["value"] = denied
                self.assert_rejects("runtime", modified)
        modified = copy.deepcopy(candidate)
        next(item for item in resource(modified, "google_cloud_run_v2_service")["change"]["after"]["template"][0]["containers"][0]["env"] if item["name"] == "REPORT_DENIED")["value"] = "repo:999"
        self.assert_rejects("runtime", modified)

    def test_enabled_intake_is_refused_on_a_created_or_replaced_service(self):
        for actions in (["create"], ["delete", "create"], ["create", "delete"]):
            with self.subTest(actions=actions):
                candidate, _ = self.enabled_intake()
                resource(candidate, "google_cloud_run_v2_service")["change"]["actions"] = actions
                result = check("runtime", candidate)
                self.assertNotEqual(result.returncode, 0, result.stdout)
                self.assertIn("Cloud Run creation and replacement require report, read, badge and claim routes off", result.stderr)

    def test_intake_can_be_switched_back_off(self):
        candidate = plan("runtime", existing=True)
        candidate["prior_state"]["values"]["outputs"]["reports_accepted"] = {"value": True}
        resource(candidate, "google_cloud_run_v2_service")["change"]["actions"] = ["update"]
        self.assert_accepts("runtime", candidate)

    def test_auth_routes_plan_lock_and_wiring(self):
        lock = "delete stays disabled until a reviewed change removes this lock (STOOP-DELETE-01, STOOP-LIMIT-01)"
        for existing in (False, True):
            with self.subTest(existing=existing):
                candidate = plan("runtime", existing=existing)
                candidate["variables"]["auth_routes_accepted"]["value"] = True
                env = resource(candidate, "google_cloud_run_v2_service")["change"]["after"]["template"][0]["containers"][0]["env"]
                next(item for item in env if item["name"] == "AUTH_ROUTES_ACCEPTED")["value"] = "true"
                result = check("runtime", candidate)
                self.assertNotEqual(result.returncode, 0, result.stdout)
                self.assertIn(lock, result.stderr)

        candidate = plan("runtime", existing=True)
        del candidate["prior_state"]["values"]["outputs"]["auth_routes_accepted"]
        self.assert_accepts("runtime", candidate)

        for value in (None, "false", 0, 1, [], {}):
            with self.subTest(invalid_variable=value):
                candidate = plan("runtime")
                candidate["variables"]["auth_routes_accepted"]["value"] = value
                result = check("runtime", candidate)
                self.assertNotEqual(result.returncode, 0, result.stdout)
                self.assertIn("switches must be known booleans", result.stderr)

        for missing in ("variable", "value"):
            with self.subTest(missing=missing):
                candidate = plan("runtime")
                if missing == "variable":
                    del candidate["variables"]["auth_routes_accepted"]
                else:
                    del candidate["variables"]["auth_routes_accepted"]["value"]
                result = check("runtime", candidate)
                self.assertNotEqual(result.returncode, 0, result.stdout)
                self.assertIn("missing plan variable auth_routes_accepted", result.stderr)

        candidate = plan("runtime", existing=True)
        candidate["prior_state"]["values"]["outputs"]["auth_routes_accepted"] = {"value": "false"}
        result = check("runtime", candidate)
        self.assertNotEqual(result.returncode, 0, result.stdout)
        self.assertIn("invalid prior auth_routes_accepted output", result.stderr)

        candidate = plan("runtime")
        env = resource(candidate, "google_cloud_run_v2_service")["change"]["after"]["template"][0]["containers"][0]["env"]
        next(item for item in env if item["name"] == "AUTH_ROUTES_ACCEPTED")["value"] = "true"
        result = check("runtime", candidate)
        self.assertNotEqual(result.returncode, 0, result.stdout)
        self.assertIn("incorrect Cloud Run environment value: AUTH_ROUTES_ACCEPTED", result.stderr)

        candidate = plan("runtime")
        env = resource(candidate, "google_cloud_run_v2_service")["change"]["after"]["template"][0]["containers"][0]["env"]
        env[:] = [item for item in env if item["name"] != "AUTH_ROUTES_ACCEPTED"]
        result = check("runtime", candidate)
        self.assertNotEqual(result.returncode, 0, result.stdout)
        self.assertIn("Cloud Run environment names must match the contract exactly", result.stderr)

        for value in (True, "false", None):
            with self.subTest(invalid_output=value):
                candidate = plan("runtime")
                candidate["planned_values"]["outputs"]["auth_routes_accepted"]["value"] = value
                result = check("runtime", candidate)
                self.assertNotEqual(result.returncode, 0, result.stdout)
                self.assertIn("planned auth_routes_accepted output must match the configured switch", result.stderr)

        for missing in ("planned_values", "outputs", "auth_routes_accepted", "value"):
            with self.subTest(missing_output=missing):
                candidate = plan("runtime")
                if missing == "planned_values":
                    del candidate["planned_values"]
                elif missing == "outputs":
                    del candidate["planned_values"]["outputs"]
                elif missing == "auth_routes_accepted":
                    del candidate["planned_values"]["outputs"]["auth_routes_accepted"]
                else:
                    del candidate["planned_values"]["outputs"]["auth_routes_accepted"]["value"]
                self.assert_rejects("runtime", candidate)

    def test_unknown_values_and_scheduler_uri(self):
        candidate = plan("runtime")
        job = resource(candidate, "google_cloud_scheduler_job")["change"]
        job["after"]["http_target"][0].pop("uri")
        job["after_unknown"] = {"http_target": [{"uri": True}]}
        self.assert_accepts("runtime", candidate)
        job["after_unknown"] = {"http_target": [{"oidc_token": True, "uri": True}]}
        self.assert_rejects("runtime", candidate)
        candidate = plan("runtime")
        resource(candidate, "google_cloud_run_v2_service")["change"]["after_unknown"] = {"template": [{"volumes": True}]}
        self.assert_rejects("runtime", candidate)
        candidate = plan("bootstrap")
        resource(candidate, "google_artifact_registry_repository")["change"]["after_unknown"] = {"cleanup_policies": True}
        self.assert_rejects("bootstrap", candidate)
        candidate = plan("bootstrap")
        field = resource(candidate, "google_firestore_field")["change"]
        field["after_unknown"] = {"ttl_config": [{"state": True, "expiration_offset": True}]}
        self.assert_accepts("bootstrap", candidate)
        field["after_unknown"] = {"ttl_config": True}
        self.assert_rejects("bootstrap", candidate)
        candidate = plan("bootstrap")
        ruleset = resource(candidate, "google_firebaserules_ruleset")["change"]
        release = resource(candidate, "google_firebaserules_release")["change"]
        ruleset["after"].pop("name")
        release["after"].pop("ruleset_name")
        ruleset["after_unknown"] = {"name": True}
        release["after_unknown"] = {"ruleset_name": True}
        self.assert_accepts("bootstrap", candidate)
        release["after_unknown"] = {}
        self.assert_rejects("bootstrap", candidate)

    def test_incomplete_state_and_data(self):
        for kwargs in ({"errored": True}, {"complete": False}, {"deferred_changes": [{}]}):
            self.assert_rejects("runtime", plan("runtime", **kwargs))
        candidate = plan("bootstrap")
        candidate["resource_changes"].append({"mode": "data", "type": "google_secret_manager_secret", "change": {"actions": ["read"]}})
        self.assert_accepts("bootstrap", candidate)
        candidate = plan("runtime", existing=True)
        candidate["prior_state"]["values"]["root_module"] = {"child_modules": [{"resources": [{"mode": "managed"}]}]}
        self.assert_accepts("runtime", candidate)


class PassesPlanGuardTest(unittest.TestCase):
    def candidate(self):
        candidate = plan("runtime", existing=True)
        candidate["variables"].update(project_number={"value": "123456"}, passes_provisioned={"value": True},
                                      passes_enabled={"value": False}, commit_sha={"value": "a"*40},
                                      image={"value": f"us-central1-docker.pkg.dev/{PROJECT}/collector/stoop-metrics@sha256:{DIGEST}"},
                                      passes_session_accepted={"value": True}, passes_admission={"value": "allowlist"},
                                      passes_open_daily_bytes={"value": 0}, passes_deny={"value": []},
                                      passes_open_quota_bytes={"value": 1 << 30},
                                      passes_open_requests_per_second={"value": 10},
                                      passes_open_ceilings={"value": {}},
                                      passes_max_instances={"value": 1}, passes_key_release={"value": True},
                                      passes_key_release_providers={"value": ["github", "gitlab", "circleci", "buildkite"]},
                                      reports_buildkite={"value": False},
                                      reports_bitbucket={"value": False},
                                      passes_ci_issuers={"value": {"buildkite": {}, "circleci": {"org_id": None},
                                          "gitlab": {"issuer": None, "issuers": ["https://gitlab.com"]}}})
        candidate["variables"]["passes_repositories"] = {"value": {
            repo_id: {"quota_bytes": None} for repo_id in APPROVED_REPOSITORIES
        }}
        values = {
            "PASSES_JOB_AUDIENCE": "https://passes.stoop.build",
            "PASSES_PROVIDERS": json.dumps({"buildkite": {}, "circleci": {}, "gitlab": {"issuers": ["https://gitlab.com"]}}),
            "PASSES_KEY_RELEASE": "true",
            "PASSES_KEY_RELEASE_PROVIDERS": "github,gitlab,circleci,buildkite",
            "GOOGLE_CLOUD_PROJECT": PROJECT,
            "FIRESTORE_DATABASE": "(default)",
            "PASSES_BUCKET": f"{PROJECT}-passes",
            "PASSES_ORIGIN": "https://stoop-passes-123456.us-central1.run.app",
            "PASSES_ACCOUNT": f"stoop-metrics-passes-run@{PROJECT}.iam.gserviceaccount.com",
            "PASSES_REPOSITORIES": json.dumps(dict.fromkeys(APPROVED_REPOSITORIES), sort_keys=True, separators=(",", ":")),
            "PASSES_IDLE_DAYS": "5",
            "PASSES_ENABLED": "false",
            "PASSES_SEALED": "true",
        }
        candidate["resource_changes"].append(change("google_cloud_run_v2_service", {
            "project": PROJECT, "name": "stoop-passes", "location": "us-central1",
            "ingress": "INGRESS_TRAFFIC_ALL", "invoker_iam_disabled": True,
            "default_uri_disabled": False, "deletion_protection": False, "labels": {"stoop-commit": "a"*40},
            "template": [{"service_account": values["PASSES_ACCOUNT"], "timeout": "60s",
                          "max_instance_request_concurrency": 10, "volumes": [],
                          "scaling": [{"max_instance_count": 1, "min_instance_count": 0}],
                          "containers": [{"image": f"us-central1-docker.pkg.dev/{PROJECT}/collector/stoop-metrics@sha256:{DIGEST}",
                                          "command": ["/stoop-passes"], "volume_mounts": [],
                                          "env": [{"name": k, "value": v} for k, v in values.items()]}]}],
        }))
        return candidate

    def test_provisioning_switch_requires_native_boolean(self):
        present = self.candidate()
        absent = self.candidate()
        absent["resource_changes"].pop()
        absent["variables"]["passes_provisioned"]["value"] = False
        for candidate in (present, absent):
            result = check("runtime", candidate)
            self.assertEqual(result.returncode, 0, result.stderr)
        for candidate, text, message in (
            (present, "true", "passes service requires provisioned owner resources"),
            (absent, "false", "passes provisioning must be a known boolean"),
        ):
            with self.subTest(value=text):
                bad = copy.deepcopy(candidate)
                bad["variables"]["passes_provisioned"]["value"] = text
                result = check("runtime", bad)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn(message, result.stderr)

    def test_exact_service_and_negative_controls(self):
        good = self.candidate()
        self.assertEqual(check("runtime", good).returncode, 0)
        for mutate in (
            lambda c: c["resource_changes"][-1]["change"]["after"].update(name="other-service"),
            lambda c: c["resource_changes"][-1]["change"]["after"]["template"][0]["scaling"][0].update(max_instance_count=2),
            lambda c: c["resource_changes"][-1]["change"]["after"]["template"][0].update(service_account="other@example.invalid"),
            lambda c: c["variables"]["passes_enabled"].update(value=True),
            lambda c: c["variables"]["passes_provisioned"].update(value=False),
            lambda c: c["resource_changes"][-1]["change"]["after"]["labels"].update({"stoop-commit": "b"*40}),
            lambda c: c["variables"]["image"].update(value=f"us-central1-docker.pkg.dev/{PROJECT}/collector/stoop-metrics@sha256:{'b'*64}"),
            lambda c: c["resource_changes"].pop(),
            lambda c: c["resource_changes"][-1]["change"]["after"]["template"][0]["containers"][0]["env"][-2].update(value="*"),
        ):
            bad = copy.deepcopy(good)
            mutate(bad)
            self.assertNotEqual(check("runtime", bad).returncode, 0)

    def test_enabled_service_requires_approved_allowlist_and_sealing(self):
        candidate = self.candidate()
        candidate["variables"]["passes_enabled"]["value"] = True
        change = candidate["resource_changes"][-1]["change"]
        env = change["after"]["template"][0]["containers"][0]["env"]
        next(item for item in env if item["name"] == "PASSES_ENABLED")["value"] = "true"
        for actions in (["update"], ["no-op"]):
            change["actions"] = actions
            self.assertEqual(check("runtime", candidate).returncode, 0)
        change["actions"] = ["create"]
        self.assertNotEqual(check("runtime", candidate).returncode, 0)
        change["actions"] = ["update"]
        for mutate in (
            lambda c: next(e for e in c["resource_changes"][-1]["change"]["after"]["template"][0]["containers"][0]["env"] if e["name"] == "PASSES_SEALED").update(value="false"),
            lambda c: next(e for e in c["resource_changes"][-1]["change"]["after"]["template"][0]["containers"][0]["env"] if e["name"] == "PASSES_IDLE_DAYS").update(value="7"),
            lambda c: next(e for e in c["resource_changes"][-1]["change"]["after"]["template"][0]["containers"][0]["env"] if e["name"] == "PASSES_REPOSITORIES").update(value='{"123":null}'),
        ):
            bad = copy.deepcopy(candidate)
            mutate(bad)
            self.assertNotEqual(check("runtime", bad).returncode, 0)
        for rate in ("30", "10", "0", ""):
            with self.subTest(rate=rate):
                env.append({"name": "PASSES_REQUESTS_PER_SECOND", "value": rate})
                result = check("runtime", candidate)
                env.pop()
                self.assertNotEqual(result.returncode, 0)
                self.assertIn("passes environment differs", result.stderr)
        # Change both the input and environment so only the independent pin can reject them.
        approved = dict.fromkeys(candidate["variables"]["passes_repositories"]["value"])
        old_quotas = dict.fromkeys(approved, 50_000_000_000)
        for quotas in (
            {"123": None},
            {"1278135054": None},
            {"1278135054": None, "123": None},
            {**approved, "123": None},
            {key: value for key, value in approved.items() if key != "1044537650"},
            {**{key: value for key, value in approved.items() if key != "1044537650"}, "123": None},
            {**approved, "1461965814": 2147483648},
            old_quotas,
        ):
            with self.subTest(quotas=quotas):
                candidate["variables"]["passes_repositories"]["value"] = {
                    key: {"quota_bytes": value} for key, value in quotas.items()
                }
                next(e for e in env if e["name"] == "PASSES_REPOSITORIES")["value"] = json.dumps(
                    quotas, sort_keys=True, separators=(",", ":"))
                result = check("runtime", candidate)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn("approved repository allowlist and quotas", result.stderr)
        # The same old quotas must not block turning sharing off.
        candidate["variables"]["passes_enabled"]["value"] = False
        next(item for item in env if item["name"] == "PASSES_ENABLED")["value"] = "false"
        self.assertEqual(check("runtime", candidate).returncode, 0)

    def test_hosted_settings_match_their_variables(self):
        def enabled():
            candidate = self.candidate()
            candidate["variables"]["passes_enabled"]["value"] = True
            candidate["resource_changes"][-1]["change"]["actions"] = ["update"]
            next(e for e in self.env(candidate) if e["name"] == "PASSES_ENABLED")["value"] = "true"
            return candidate

        candidate = enabled()
        deny = ["1044537650", "gitlab:gitlab.com:42"]
        candidate["variables"].update(passes_deny={"value": deny})
        self.env(candidate).append({"name": "PASSES_DENY", "value": ",".join(deny)})
        result = check("runtime", candidate)
        self.assertEqual(result.returncode, 0, result.stderr)
        for name in ("PASSES_JOB_AUDIENCE", "PASSES_DENY", "PASSES_PROVIDERS", "PASSES_KEY_RELEASE"):
            with self.subTest(missing=name):
                bad = copy.deepcopy(candidate)
                self.env(bad).remove(next(e for e in self.env(bad) if e["name"] == name))
                self.assertIn("passes environment differs", check("runtime", bad).stderr)
            with self.subTest(changed=name):
                bad = copy.deepcopy(candidate)
                next(e for e in self.env(bad) if e["name"] == name)["value"] = "{}"
                self.assertIn(f"incorrect passes environment value: {name}", check("runtime", bad).stderr)
        for mutate, message in (
            (lambda c: (c["variables"]["passes_session_accepted"].update(value=False),
                        c["variables"]["passes_key_release"].update(value=False)), "require the session"),
            (lambda c: c["variables"]["passes_admission"].update(value="open"), "requires a daily byte ceiling"),
            (lambda c: c["variables"]["passes_open_daily_bytes"].update(value=(100 << 30) + 1), "daily byte ceiling"),
            (lambda c: c["variables"]["passes_open_quota_bytes"].update(value=11 << 30), "open project quota"),
            (lambda c: c["variables"]["passes_open_requests_per_second"].update(value=31), "open request rate"),
            (lambda c: c["variables"]["passes_max_instances"].update(value=4), "instance cap"),
            (lambda c: c["variables"]["passes_open_ceilings"].update(value={"daily_operations": 9_000_001}), "open ceilings"),
            (lambda c: c["variables"]["passes_open_ceilings"].update(value={"max_age_days": 8}), "open ceilings"),
            (lambda c: c["variables"]["passes_key_release_providers"].update(value=["jenkins"]), "key release providers"),
            (lambda c: c["variables"]["passes_deny"].update(value=["x"]), "deny list"),
            (lambda c: c["variables"]["passes_ci_issuers"]["value"].update(jenkins={}), "CI issuers"),
            (lambda c: c["variables"]["passes_ci_issuers"]["value"].update(bitbucket={"workspace": "acme"}), "Bitbucket settings"),
            (lambda c: c["variables"]["passes_ci_issuers"]["value"].update(stoop={"denied_keys": ["mistyped"]}), "Stoop settings"),
            (lambda c: c["variables"]["passes_ci_issuers"]["value"]["circleci"].update(org_id="mine"), "CircleCI organization"),
            (lambda c: c["variables"]["passes_ci_issuers"]["value"]["gitlab"].update(issuers=[]), "GitLab issuers"),
            (lambda c: c["variables"]["passes_ci_issuers"]["value"]["gitlab"].update(issuers=["https://gitlab.com/"]), "GitLab issuers"),
            (lambda c: c["variables"]["passes_ci_issuers"]["value"]["gitlab"].update(issuers=["https://reports.stoop.build"]), "GitLab issuers"),
            (lambda c: c["variables"]["passes_repositories"]["value"].update(
                {"gitlab:gitlab.example:42": {"quota_bytes": None}}), "a provider that is off"),
        ):
            with self.subTest(message=message):
                bad = copy.deepcopy(candidate)
                mutate(bad)
                self.assertIn(message, check("runtime", bad).stderr)
        # Open admission and key release are set by their variables alone.
        opened = copy.deepcopy(candidate)
        next(e for e in self.env(opened) if e["name"] == "PASSES_KEY_RELEASE_PROVIDERS")["value"] = "github,gitlab"
        opened["variables"].update(
            passes_admission={"value": "open"}, passes_open_daily_bytes={"value": 5 << 30},
            passes_open_quota_bytes={"value": 2 << 30}, passes_open_requests_per_second={"value": 5},
            passes_open_ceilings={"value": {"daily_operations": 1_000_000, "max_age_days": None}},
            passes_max_instances={"value": 1}, passes_key_release={"value": True},
            passes_key_release_providers={"value": ["github", "gitlab"]})
        self.env(opened).extend({"name": k, "value": v} for k, v in {
            "PASSES_ADMISSION": "open", "PASSES_OPEN_DAILY_BYTES": str(5 << 30),
            "PASSES_OPEN_DAILY_OPERATIONS": "1000000",
            "PASSES_OPEN_QUOTA_BYTES": str(2 << 30), "PASSES_OPEN_REQUESTS_PER_SECOND": "5"}.items())
        result = check("runtime", opened)
        self.assertEqual(result.returncode, 0, result.stderr)
        crowded = copy.deepcopy(opened)
        crowded["variables"]["passes_max_instances"]["value"] = 2
        self.assertIn("open admission allows one instance", check("runtime", crowded).stderr)
        # An environment setting that no variable asked for is refused.
        for name, value in (("PASSES_ADMISSION", "open"), ("PASSES_OPEN_DAILY_BYTES", "1"),
                            ("PASSES_DENY", "42"), ("PASSES_REPORTS_ACCOUNT", "other@example.iam.gserviceaccount.com")):
            with self.subTest(unasked=name):
                bad = enabled()
                self.env(bad).append({"name": name, "value": value})
                self.assertIn("passes environment differs", check("runtime", bad).stderr)

    @staticmethod
    def env(candidate):
        return candidate["resource_changes"][-1]["change"]["after"]["template"][0]["containers"][0]["env"]

    def test_no_storage_resource_is_allowed_for_passes(self):
        for kind in ("google_storage_bucket", "google_storage_bucket_object", "google_storage_bucket_iam_member"):
            with self.subTest(kind=kind):
                candidate = self.candidate()
                candidate["resource_changes"].append(change(kind, {"name": "stoop-metrics-passes"}))
                self.assertNotEqual(check("runtime", candidate).returncode, 0)

    def test_unprovisioning_would_delete_the_service_and_is_refused(self):
        # Setting STOOP_PASSES_PROVISIONED=false plans a delete of the existing stoop-passes service.
        candidate = self.candidate()
        candidate["variables"]["passes_provisioned"]["value"] = False
        change = candidate["resource_changes"][-1]["change"]
        change["actions"], change["after"] = ["delete"], None
        result = check("runtime", candidate)
        self.assertNotEqual(result.returncode, 0, result.stdout)
        self.assertIn("deletion of this resource type is not allowed", result.stderr)


class HostedReportsPlanGuardTest(unittest.TestCase):
    def candidate(self, owners="1,2", *, repositories="", publish=False, views=False, actions=None):
        candidate = plan("runtime", existing=True)
        image = f"us-central1-docker.pkg.dev/{PROJECT}/collector/stoop-metrics@sha256:{DIGEST}"
        values = {
            "reports_provisioned": True, "reports_publish_accepted": publish,
            "reports_views_accepted": views, "reports_github_app_id": "123",
            "reports_github_client_id": "Iv1.example", "reports_owners": owners,
            "reports_repositories": repositories,
            "commit_sha": "a" * 40, "image": image,
            "reports_gitlab": {}, "reports_circleci": False, "reports_buildkite": False, "reports_projects": [],
            "reports_bitbucket": False, "reports_bitbucket_client_id": "", "reports_issuer": False,
            "reports_admission": "allowlist", "passes_deny": [],
        }
        candidate["variables"].update({key: {"value": value} for key, value in values.items()})
        env_values = {
            "GOOGLE_CLOUD_PROJECT": PROJECT, "FIRESTORE_DATABASE": "reports",
            "PUBLIC_ORIGIN": "https://reports.stoop.build",
            "PUBLISH_AUDIENCE": "https://reports.stoop.build/v1/runs",
            "PUBLISH_ACCEPTED": str(publish).lower(), "VIEWS_ACCEPTED": str(views).lower(),
            "GITHUB_APP_ID": "123", "GITHUB_CLIENT_ID": "Iv1.example", "REPORTS_OWNERS": owners,
        }
        if repositories:
            env_values["REPORTS_REPOSITORIES"] = repositories
        env = [{"name": name, "value": value} for name, value in env_values.items()]
        for name, secret in (("APP_KEY", "stoop-reports-app-key"),
                             ("OAUTH_SECRET", "stoop-reports-oauth-secret"),
                             ("SESSION_KEY", "stoop-reports-session-key")):
            env.append({"name": name, "value_source": [{"secret_key_ref": [{"secret": secret, "version": "1"}]}]})
        candidate["resource_changes"].extend([
            change("google_cloud_run_v2_service", {
                "project": PROJECT, "name": "stoop-reports", "location": "us-central1",
                "ingress": "INGRESS_TRAFFIC_ALL", "invoker_iam_disabled": True,
                "default_uri_disabled": False, "deletion_protection": True,
                "labels": {"stoop-commit": "a" * 40},
                "template": [{"service_account": f"stoop-metrics-reports-run@{PROJECT}.iam.gserviceaccount.com",
                              "volumes": [], "timeout": "30s", "max_instance_request_concurrency": 80,
                              "scaling": [{"min_instance_count": 0, "max_instance_count": 1}],
                              "containers": [{"image": image, "command": ["/stoop-reports"],
                                              "env": env, "volume_mounts": []}]}],
            }, actions),
            change("google_firebase_hosting_version", {
                "site_id": f"{PROJECT}-reports", "config": [{"rewrites": [
                    {"glob": "**", "run": [{"service_id": "stoop-reports", "region": "us-central1"}]}]}],
            }),
            change("google_firebase_hosting_release", {"site_id": f"{PROJECT}-reports"}),
        ])
        version, release = candidate["resource_changes"][-2:]
        version["address"] = "module.hosted_reports[0].google_firebase_hosting_version.reports"
        release["address"] = "module.hosted_reports[0].google_firebase_hosting_release.reports"
        version["change"]["after_unknown"] = {"name": True}
        release["change"]["after_unknown"] = {"version_name": True}
        candidate["configuration"] = {"root_module": {"module_calls": {"hosted_reports": {"module": {
            "resources": [{"address": "google_firebase_hosting_release.reports",
                           "expressions": {"version_name": {"references": [
                               "google_firebase_hosting_version.reports.name",
                               "google_firebase_hosting_version.reports",
                           ]}}}],
        }}}}}
        return candidate

    def assert_summary(self, stdout, active):
        lines = stdout.splitlines()
        self.assertEqual(stdout.count("reports_active="), 1)
        self.assertEqual(lines[-2], f"reports_active={str(active).lower()}")
        self.assertTrue(lines[-1].startswith("actions: "))
        for excluded in (PROJECT, "Iv1.example", "1,2", "43/9", "stoop-reports-app-key",
                         "REPORTS_OWNERS", "REPORTS_REPOSITORIES"):
            self.assertNotIn(excluded, stdout)

    def test_reports_summary_only_on_accepted_runtime_plans(self):
        for candidate in (plan("runtime"), self.candidate(), self.candidate(actions=["update"])):
            result = check("runtime", candidate)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assert_summary(result.stdout, False)
        result = check("bootstrap", plan("bootstrap"))
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertNotIn("reports_active=", result.stdout)

    def test_hosted_switches_are_required_native_booleans(self):
        for name in ("reports_provisioned", "reports_publish_accepted", "reports_views_accepted"):
            for value in (None, 0, 1, "false", "true"):
                with self.subTest(name=name, value=value):
                    candidate = plan("runtime")
                    candidate["variables"][name]["value"] = value
                    result = check("runtime", candidate)
                    self.assertNotEqual(result.returncode, 0)
                    self.assertIn(f"{name} must be a known boolean", result.stderr)
                    self.assertEqual(result.stdout, "")
            candidate = plan("runtime")
            del candidate["variables"][name]
            result = check("runtime", candidate)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn(f"missing plan variable {name}", result.stderr)
            self.assertEqual(result.stdout, "")

    def test_unprovisioned_reports_cannot_activate(self):
        for name in ("reports_publish_accepted", "reports_views_accepted"):
            candidate = plan("runtime", existing=True)
            candidate["variables"][name]["value"] = True
            result = check("runtime", candidate)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("reports switches require provisioned resources", result.stderr)
            self.assertEqual(result.stdout, "")

    def test_repository_allowlist_boundaries(self):
        for value in ("", "43/9", "9999999999999999/9999999999999999",
                      ",".join(f"43/{i}" for i in range(1, 101))):
            with self.subTest(value=value):
                result = check("runtime", self.candidate(repositories=value, publish=True, views=True,
                                                         actions=["update"]))
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assert_summary(result.stdout, True)
                self.assertEqual(result.stderr, "")

    def test_invalid_repository_allowlist_is_rejected(self):
        for value in (None, 0, "43", "43/", "/9", "43/9/1", "43/9,", " 43/9", "+43/9", "43/9\n",
                      "043/9", "43/09", "10000000000000000/9", "43/10000000000000000",
                      "43/9,44/9", "43/9,2/10", ",".join(f"43/{i}" for i in range(1, 102))):
            with self.subTest(value=value):
                result = check("runtime", self.candidate(repositories=value))
                self.assertNotEqual(result.returncode, 0)
                self.assertEqual(result.stderr, "plan rejected: invalid reports repository allowlist\n")
                self.assertEqual(result.stdout, "")

    def test_repository_allowlist_requires_provisioning(self):
        candidate = plan("runtime")
        candidate["variables"]["reports_repositories"]["value"] = "43/9"
        result = check("runtime", candidate)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("reports allowlist requires provisioned resources", result.stderr)
        self.assertNotIn("43/9", result.stderr)
        self.assertEqual(result.stdout, "")

    def test_repository_env_presence_must_match_the_allowlist(self):
        for configured, deployed in (("43/9", ""), ("", "43/9")):
            with self.subTest(configured=configured):
                candidate = self.candidate(repositories=deployed)
                candidate["variables"]["reports_repositories"]["value"] = configured
                result = check("runtime", candidate)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn("environment names must match", result.stderr)
                self.assertNotIn("43/9", result.stderr)
                self.assertEqual(result.stdout, "")

    def test_creation_and_replacement_require_both_switches_off(self):
        for actions in (["create"], ["create", "delete"], ["delete", "create"]):
            for switch in ("publish", "views"):
                with self.subTest(actions=actions, switch=switch):
                    result = check("runtime", self.candidate(actions=actions, **{switch: True}))
                    self.assertNotEqual(result.returncode, 0)
                    self.assertIn("off on service creation and replacement", result.stderr)
                    self.assertEqual(result.stdout, "")

    def test_denies_environment_and_isolation_drift(self):
        for name, value in (("FIRESTORE_DATABASE", "(default)"), ("PUBLISH_ACCEPTED", "true"),
                            ("REPORTS_OWNERS", "1,3"), ("REPORTS_REPOSITORIES", "43/10"),
                            ("PUBLIC_ORIGIN", "https://metrics.stoop.build")):
            with self.subTest(name=name):
                candidate = self.candidate(repositories="43/9")
                env = candidate["resource_changes"][-3]["change"]["after"]["template"][0]["containers"][0]["env"]
                next(item for item in env if item["name"] == name)["value"] = value
                result = check("runtime", candidate)
                self.assertNotEqual(result.returncode, 0)
                self.assertNotIn("43/9", result.stdout + result.stderr)
                self.assertNotIn("43/10", result.stdout + result.stderr)
        for field, value in (("secret", "stoop-metrics-pkey"), ("version", "latest")):
            with self.subTest(field=field):
                candidate = self.candidate()
                env = candidate["resource_changes"][-3]["change"]["after"]["template"][0]["containers"][0]["env"]
                entry = next(item for item in env if item["name"] == "APP_KEY")
                entry["value_source"][0]["secret_key_ref"][0][field] = value
                self.assertNotEqual(check("runtime", candidate).returncode, 0)
        candidate = self.candidate()
        candidate["resource_changes"][-3]["change"]["after"]["template"][0]["containers"][0]["env"].append(
            {"name": "FIRESTORE_EMULATOR_HOST", "value": "localhost:1234"})
        self.assertNotEqual(check("runtime", candidate).returncode, 0)

    def test_reports_providers_must_match_their_variables(self):
        def candidate(**switches):
            result = self.candidate(**switches)
            circle = "circleci:%s:%s:github.com~acme~app" % ("1" * 8 + "-1111-4111-8111-" + "1" * 12, "2" * 8 + "-2222-4222-8222-" + "2" * 12)
            values = {"reports_gitlab": {"gitlab.com": "app-id"}, "reports_circleci": True,
                      "reports_projects": ["gitlab:gitlab.com:42", circle]}
            result["variables"].update({key: {"value": value} for key, value in values.items()})
            env = result["resource_changes"][-3]["change"]["after"]["template"][0]["containers"][0]["env"]
            env.extend([{"name": "REPORTS_GITLAB", "value": '{"gitlab.com":"app-id"}'},
                        {"name": "REPORTS_CIRCLECI", "value": "true"},
                        {"name": "REPORTS_PROJECTS", "value": "gitlab:gitlab.com:42," + circle}])
            return result, env

        accepted, _ = candidate()
        result = check("runtime", accepted)
        self.assertEqual(result.returncode, 0, result.stderr)
        for name, value in (("REPORTS_GITLAB", '{"gitlab.com":"other-app"}'),
                            ("REPORTS_PROJECTS", "gitlab:gitlab.com:42"), ("REPORTS_CIRCLECI", "false")):
            with self.subTest(name=name):
                drifted, env = candidate()
                next(item for item in env if item["name"] == name)["value"] = value
                self.assertNotEqual(check("runtime", drifted).returncode, 0)
        unconfigured, env = candidate()
        env.append({"name": "REPORTS_BUILDKITE", "value": "true"})
        self.assertNotEqual(check("runtime", unconfigured).returncode, 0)
        # Sign-in with Bitbucket takes its consumer key and the secret's mount.
        signing, env = candidate()
        signing["variables"].update(reports_bitbucket={"value": True}, reports_bitbucket_client_id={"value": "consumer"})
        env.extend([{"name": "REPORTS_BITBUCKET", "value": "true"},
                    {"name": "REPORTS_BITBUCKET_CLIENT_ID", "value": "consumer"}])
        self.assertIn("names must match", check("runtime", signing).stderr)
        env.append({"name": "REPORTS_BITBUCKET_CLIENT_SECRET", "value_source": [
            {"secret_key_ref": [{"secret": "stoop-reports-bitbucket-secret", "version": "1"}]}]})
        result = check("runtime", signing)
        self.assertEqual(result.returncode, 0, result.stderr)
        # The issuer takes its signing key's mount, and signs in through views.
        dark, env = candidate()
        dark["variables"]["reports_issuer"] = {"value": True}
        self.assertIn("requires accepted views", check("runtime", dark).stderr)
        issuing, env = candidate(views=True, actions=["update"])
        issuing["variables"]["reports_issuer"] = {"value": True}
        env.append({"name": "REPORTS_ISSUER", "value": "true"})
        self.assertIn("names must match", check("runtime", issuing).stderr)
        env.append({"name": "REPORTS_SIGNING_KEY", "value_source": [
            {"secret_key_ref": [{"secret": "stoop-reports-signing-key", "version": "1"}]}]})
        result = check("runtime", issuing)
        self.assertEqual(result.returncode, 0, result.stderr)
        # Open admission and the pass deny list reach the service, or neither does.
        opened, env = candidate()
        opened["variables"].update(reports_admission={"value": "open"}, passes_deny={"value": ["42", "gitlab:gitlab.com:42"]})
        self.assertIn("names must match", check("runtime", opened).stderr)
        env.extend([{"name": "REPORTS_ADMISSION", "value": "open"},
                    {"name": "REPORTS_DENY", "value": "42,gitlab:gitlab.com:42"}])
        result = check("runtime", opened)
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_hosting_log_exclusion_is_scoped_to_reports(self):
        candidate = plan("bootstrap", existing=True)
        candidate["resource_changes"].extend([
            change("google_firestore_database", {
                "project": PROJECT, "name": "reports", "location_id": "us-central1", "type": "FIRESTORE_NATIVE",
                "delete_protection_state": "DELETE_PROTECTION_ENABLED", "deletion_policy": "PREVENT",
            }),
            change("google_firebaserules_release", {
                "project": PROJECT, "name": "cloud.firestore/reports",
                "ruleset_name": f"projects/{PROJECT}/rulesets/test-rules",
            }),
            change("google_firebase_hosting_site", {
                "project": PROJECT, "site_id": f"{PROJECT}-reports", "deletion_policy": "PREVENT",
            }),
            change("google_firebase_hosting_custom_domain", {
                "project": PROJECT, "site_id": f"{PROJECT}-reports",
                "custom_domain": "reports.stoop.build", "deletion_policy": "PREVENT",
            }),
            change("google_logging_project_exclusion", {
                "project": PROJECT, "name": "stoop-reports-requests", "disabled": False,
                "filter": 'resource.type="cloud_run_revision" AND resource.labels.service_name="stoop-reports" AND log_id("run.googleapis.com/requests")',
            }),
        ])
        for collection in ("repos", "names", "runs", "login_states", "login_requests", "logins", "usage", "counted", "seen"):
            candidate["resource_changes"].append(change("google_firestore_field", {
                "project": PROJECT, "database": "reports", "collection": collection, "field": "expire_at",
                "ttl_config": [{}], "index_config": [{"indexes": []}],
            }))
        candidate["resource_changes"].append(change("google_firestore_field", {
            "project": PROJECT, "database": "reports", "collection": "runs", "field": "record",
            "ttl_config": [], "index_config": [{"indexes": []}],
        }))
        candidate["resource_changes"].append(change("google_logging_project_exclusion", {
            "project": PROJECT, "name": "stoop-reports-hosting-requests", "disabled": False,
            "filter": ('resource.type="firebase_domain" AND log_id("firebasehosting.googleapis.com/webrequests") '
                       'AND httpRequest.requestUrl=~"(?i)^https?://(reports\\\\.stoop\\\\.build|'
                       f'{PROJECT}-reports\\\\.web\\\\.app|{PROJECT}-reports\\\\.firebaseapp\\\\.com)'
                       '\\\\.?(:[0-9]+)?([/?]|$)"'),
        }))
        self.assertEqual(check("bootstrap", candidate).returncode, 0)
        incomplete = copy.deepcopy(candidate)
        del incomplete["resource_changes"][-1]
        self.assertNotEqual(check("bootstrap", incomplete).returncode, 0)
        candidate["resource_changes"][-1]["change"]["after"]["filter"] = 'log_id("firebasehosting.googleapis.com/webrequests")'
        self.assertNotEqual(check("bootstrap", candidate).returncode, 0)

    def test_reports_release_binds_checked_hosting_version(self):
        candidate = self.candidate()
        self.assertEqual(check("runtime", candidate).returncode, 0)
        expression = candidate["configuration"]["root_module"]["module_calls"]["hosted_reports"]["module"]["resources"][0]["expressions"]["version_name"]
        expression["references"] = ["google_firebase_hosting_version.other.name"]
        self.assertNotEqual(check("runtime", candidate).returncode, 0)

        candidate = self.candidate()
        version, release = candidate["resource_changes"][-2:]
        version["change"]["after_unknown"] = {}
        release["change"]["after_unknown"] = {}
        version["change"]["after"]["name"] = "sites/example/versions/checked"
        release["change"]["after"]["version_name"] = "sites/example/versions/checked"
        self.assertEqual(check("runtime", candidate).returncode, 0)
        release["change"]["after"]["version_name"] = "sites/example/versions/stale"
        self.assertNotEqual(check("runtime", candidate).returncode, 0)
        release["change"]["after_unknown"] = {"version_name": True}
        self.assertNotEqual(check("runtime", candidate).returncode, 0)

    def test_reports_must_use_the_same_image_as_metrics(self):
        candidate = self.candidate()
        metrics = candidate["resource_changes"][0]["change"]["after"]["template"][0]["containers"][0]
        metrics["image"] = f"us-central1-docker.pkg.dev/{PROJECT}/collector/stoop-metrics@sha256:{'b' * 64}"
        self.assertNotEqual(check("runtime", candidate).returncode, 0)

    def test_owner_allowlist_boundaries(self):
        for value in ("9999999999999999", "1,2,3", ",".join(map(str, range(1, 101)))):
            with self.subTest(value=value):
                result = check("runtime", self.candidate(value))
                self.assertEqual(result.returncode, 0, result.stderr)

    def test_invalid_allowlist_is_rejected(self):
        for value in ("", "0", "1,2,1", "01,2", "1, 2", "1,2\n", "1,", ",1", "1,,2",
                      "10000000000000000", ",".join(map(str, range(1, 102)))):
            with self.subTest(value=value):
                result = check("runtime", self.candidate(value))
                self.assertNotEqual(result.returncode, 0)
                self.assertIn("invalid reports owner allowlist", result.stderr)

    def test_existing_service_activation_and_rollback(self):
        for actions in (["update"], ["no-op"]):
            for publish, views in ((True, False), (False, True), (True, True), (False, False)):
                with self.subTest(actions=actions, publish=publish, views=views):
                    result = check("runtime", self.candidate(actions=actions, publish=publish, views=views))
                    self.assertEqual(result.returncode, 0, result.stderr)
                    self.assert_summary(result.stdout, publish or views)

    def test_denies_wrong_rewrite_or_provisioning_state(self):
        candidate = self.candidate()
        candidate["resource_changes"][-2]["change"]["after"]["config"][0]["rewrites"][0]["run"][0]["service_id"] = "stoop-metrics"
        self.assertNotEqual(check("runtime", candidate).returncode, 0)
        candidate = self.candidate()
        candidate["variables"]["reports_provisioned"]["value"] = False
        self.assertNotEqual(check("runtime", candidate).returncode, 0)
        candidate = self.candidate()
        del candidate["resource_changes"][-1]
        self.assertNotEqual(check("runtime", candidate).returncode, 0)


if __name__ == "__main__":
    unittest.main()
