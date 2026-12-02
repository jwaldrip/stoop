import json
import pathlib
import subprocess
import sys
import unittest


GUARD = pathlib.Path(__file__).with_name("check-plan.py")


def change(kind, actions, **extra):
    return {"mode": "managed", "type": kind, "change": {"actions": actions, **extra}}


def plan(*changes, existing=True, **overrides):
    prior = {"values": {"root_module": {"resources": [{"mode": "managed"}]}}} if existing else None
    return {"errored": False, "complete": True, "prior_state": prior, "resource_changes": list(changes), **overrides}


def check(root, candidate):
    return subprocess.run(
        [sys.executable, str(GUARD), root, "-"],
        input=json.dumps(candidate), text=True, capture_output=True, check=False,
    )


class PlanGuardTest(unittest.TestCase):
    def assert_accepts(self, root, candidate):
        result = check(root, candidate)
        self.assertEqual(result.returncode, 0, result.stderr)

    def assert_rejects(self, root, candidate):
        result = check(root, candidate)
        self.assertNotEqual(result.returncode, 0, result.stdout)

    def test_initial_plan_creates_only(self):
        self.assert_accepts("bootstrap", plan(change("google_project_service", ["create"]), existing=False))
        self.assert_rejects("bootstrap", plan(change("google_project_service", ["update"]), existing=False))

    def test_ordinary_updates_and_replacements(self):
        self.assert_accepts("runtime", plan(change("google_cloud_scheduler_job", ["update"])))
        for actions in (["delete", "create"], ["create", "delete"]):
            with self.subTest(actions=actions):
                self.assert_accepts("runtime", plan(change("google_cloud_run_v2_service", actions)))
                self.assert_rejects("runtime", plan(change("google_secret_manager_secret_version", actions)))

    def test_only_index_deletion_is_allowed(self):
        self.assert_accepts("runtime", plan(change("google_firestore_index", ["delete"])))
        self.assert_rejects("runtime", plan(change("google_firestore_database", ["delete"])))

    def test_import_and_unknown_type_fail(self):
        self.assert_rejects("runtime", plan(change("google_firestore_database", ["no-op"], importing={"id": "database"})))
        self.assert_rejects("runtime", plan(change("google_project_iam_member", ["create"])))

    def test_only_runtime_gets_the_designated_iam_grants(self):
        account = "serviceAccount:stoop-metrics-run@stoop-ci-test.iam.gserviceaccount.com"
        grant = change("google_project_iam_member", ["create"], after={
            "project": "stoop-ci-test", "role": "roles/datastore.user", "member": account,
        })
        grant["address"] = "google_project_iam_member.runtime_datastore"
        self.assert_accepts("bootstrap", plan(grant, existing=False))
        grant["change"]["after"]["member"] = "serviceAccount:ci@stoop-ci-test.iam.gserviceaccount.com"
        self.assert_rejects("bootstrap", plan(grant, existing=False))
        grant["change"]["after"]["member"] = account
        grant["address"] = "google_project_iam_member.extra"
        self.assert_rejects("bootstrap", plan(grant, existing=False))

        secret = change("google_secret_manager_secret_iam_member", ["create"], after={
            "project": "stoop-ci-test", "role": "roles/secretmanager.secretAccessor",
            "member": account, "secret_id": "stoop-metrics-pkey",
        })
        secret["address"] = "google_secret_manager_secret_iam_member.runtime"
        self.assert_accepts("runtime", plan(secret, existing=False))
        secret["change"]["after"]["secret_id"] = "projects/stoop-ci-test/secrets/stoop-metrics-pkey"
        self.assert_accepts("runtime", plan(secret))
        secret["change"]["after"]["secret_id"] = "projects/other-project/secrets/stoop-metrics-pkey"
        self.assert_rejects("runtime", plan(secret))
        secret["change"]["after"]["secret_id"] = "other"
        self.assert_rejects("runtime", plan(secret, existing=False))

    def test_incomplete_or_errored_plan_fails(self):
        self.assert_rejects("runtime", plan(errored=True))
        self.assert_rejects("runtime", plan(complete=False))
        self.assert_rejects("runtime", plan(deferred_changes=[{}]))

    def test_data_changes_are_not_managed_resources(self):
        candidate = plan({"mode": "data", "type": "google_project", "change": {"actions": ["read"]}}, existing=False)
        self.assert_accepts("bootstrap", candidate)

    def test_child_module_prior_state_is_recognized(self):
        candidate = plan(change("google_cloud_scheduler_job", ["update"]))
        candidate["prior_state"] = {"values": {"root_module": {"child_modules": [{"resources": [{"mode": "managed"}]}]}}}
        self.assert_accepts("runtime", candidate)

    def test_unknown_action_fails(self):
        self.assert_rejects("runtime", plan(change("google_firestore_index", ["forget"])))


if __name__ == "__main__":
    unittest.main()
