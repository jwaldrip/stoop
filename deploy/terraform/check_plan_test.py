import copy
import importlib.util
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

spec = importlib.util.spec_from_file_location("check_plan", Path(__file__).with_name("check-plan.py"))
guard = importlib.util.module_from_spec(spec)
spec.loader.exec_module(guard)


def resource(address, actions, importing=None):
    kind, name = address.split(".", 1)
    value = {"project": "waldrip-net"}
    if kind == "google_dns_managed_zone":
        value.update({"name": "stoop-build", "dns_name": "stoop.build."})
    else:
        value.update({"managed_zone": "stoop-build", "name": f"{name}.stoop.build.", "type": "CNAME"})
    if address in guard.PROTECTED_RECORDS:
        _, _, dns_name, record_type = guard.PROTECTED_RECORDS[address]
        value.update({"name": dns_name, "type": record_type})
    if address == guard.METRICS:
        value.update({"rrdatas": ["stoop-metrics-metrics.web.app."], "ttl": 300})
    if address == guard.REPORTS:
        value.update({"rrdatas": ["stoop-metrics-reports.web.app."], "ttl": 300})
    change = {"actions": actions, "before": None if actions == ["create"] else value.copy(), "after": value}
    if importing:
        change["importing"] = {"id": importing}
    return {"address": address, "mode": "managed", "type": kind, "name": name, "change": change}


def plan():
    changes = [resource(address, ["no-op"], identifier) for address, identifier in guard.IMPORTS.items()]
    changes.append(resource(guard.METRICS, ["create"]))
    configs = [{"address": r["address"], "mode": "managed", "type": r["type"], "name": r["name"],
                "provider_config_key": "google"} for r in changes]
    return {
        "format_version": "1.2", "complete": True, "errored": False,
        "configuration": {"provider_config": {"google": {"full_name": "registry.terraform.io/hashicorp/google"}},
                          "root_module": {"resources": configs}},
        "planned_values": {"root_module": {}},
        "prior_state": {"values": {"root_module": {"resources": [{"address": a} for a in guard.IMPORTS]}}},
        "resource_changes": changes,
    }


class PlanGuardTest(unittest.TestCase):
    def reject(self, sample, message):
        with self.assertRaisesRegex(ValueError, message):
            guard.check(sample)

    def test_initial_imports_and_cname_pass(self):
        guard.check(plan())

    def test_steady_state_record_update_passes(self):
        sample = plan()
        for r in sample["resource_changes"]:
            r["change"].pop("importing", None)
        sample["resource_changes"][-1]["change"]["actions"] = ["update"]
        sample["resource_changes"][-1]["change"]["before"] = sample["resource_changes"][-1]["change"]["after"].copy()
        guard.check(sample)

    def test_metrics_delete_replace_and_forget_rejected(self):
        for actions in (["delete"], ["delete", "create"], ["create", "delete"], ["forget"]):
            with self.subTest(actions=actions):
                sample = plan()
                sample["resource_changes"][-1]["change"]["actions"] = actions
                self.reject(sample, "record action is not allowed")

    def test_duplicate_apex_a_address_rejected(self):
        sample = plan()
        duplicate = resource("google_dns_record_set.duplicate", ["create"])
        duplicate["change"]["after"].update({"name": "STOOP.BUILD.", "type": "a"})
        sample["resource_changes"].append(duplicate)
        sample["configuration"]["root_module"]["resources"].append({
            "address": duplicate["address"], "mode": "managed", "type": duplicate["type"],
            "name": duplicate["name"], "provider_config_key": "google"})
        self.reject(sample, "duplicate DNS record identity|protected DNS record")

    def test_create_at_protected_www_rejected(self):
        sample = plan()
        sample["resource_changes"][-1]["change"]["after"].update({"name": "www.stoop.build.", "type": "CNAME"})
        self.reject(sample, "duplicate DNS record identity|protected DNS record")

    def test_update_cannot_change_record_type(self):
        sample = plan()
        change = sample["resource_changes"][-1]["change"]
        change["before"] = change["after"].copy()
        change["actions"] = ["update"]
        change["after"]["type"] = "A"
        self.reject(sample, "record identity cannot change")

    def test_ns_and_soa_create_or_update_rejected(self):
        for kind in ("NS", "SOA"):
            for actions in (["create"], ["update"]):
                with self.subTest(kind=kind, actions=actions):
                    sample = plan()
                    change = sample["resource_changes"][-1]["change"]
                    change["before"] = change["after"].copy()
                    change["actions"] = actions
                    change["after"]["type"] = kind
                    self.reject(sample, "protected DNS record")

    def test_removed_record_rejected(self):
        sample = plan()
        sample["configuration"]["root_module"]["resources"].pop()
        sample["resource_changes"][-1]["change"]["actions"] = ["delete"]
        self.reject(sample, "unconfigured resource")

    def test_named_destructive_allowance_is_explicit(self):
        sample = plan()
        for item in sample["resource_changes"]:
            item["change"].pop("importing", None)
        sample["configuration"]["root_module"]["resources"].pop()
        change = sample["resource_changes"][-1]["change"]
        change["actions"] = ["delete"]
        change["before"] = change["after"]
        change["after"] = None
        allowance = (guard.METRICS, ("delete",))
        guard.DESTRUCTIVE_RECORD_ACTIONS.add(allowance)
        self.addCleanup(guard.DESTRUCTIVE_RECORD_ACTIONS.discard, allowance)
        guard.check(sample)

    def test_zone_and_imported_record_changes_rejected(self):
        for index in range(4):
            for actions in (["update"], ["delete"], ["delete", "create"], ["create"]):
                with self.subTest(index=index, actions=actions):
                    sample = plan()
                    sample["resource_changes"][index]["change"]["actions"] = actions
                    self.reject(sample, "protected resource must be unchanged")

    def test_wrong_import_id_and_extra_import_rejected(self):
        sample = plan()
        sample["resource_changes"][0]["change"]["importing"]["id"] = "another-zone"
        self.reject(sample, "unapproved import")
        sample = plan()
        sample["resource_changes"][-1]["change"]["importing"] = {"id": "unrelated"}
        self.reject(sample, "unapproved import")

    def test_first_plan_requires_four_imports_and_only_metrics_create(self):
        sample = plan()
        sample["resource_changes"][0]["change"].pop("importing")
        sample["prior_state"]["values"]["root_module"]["resources"] = [
            {"address": r["address"]} for r in sample["resource_changes"][1:4]]
        self.reject(sample, "first plan must import")
        sample = plan()
        extra = resource("google_dns_record_set.other", ["create"])
        sample["resource_changes"].append(extra)
        sample["configuration"]["root_module"]["resources"].append({
            "address": extra["address"], "mode": "managed", "type": extra["type"], "name": extra["name"],
            "provider_config_key": "google"})
        self.reject(sample, "first plan must import")

    def reports_plan(self):
        sample = plan()
        for item in sample["resource_changes"]:
            item["change"].pop("importing", None)
        sample["resource_changes"][-1] = resource(guard.METRICS, ["no-op"])
        sample["prior_state"]["values"]["root_module"]["resources"].append({"address": guard.METRICS})
        reports = resource(guard.REPORTS, ["create"])
        sample["resource_changes"].append(reports)
        sample["configuration"]["root_module"]["resources"].append({
            "address": reports["address"], "mode": "managed", "type": reports["type"],
            "name": reports["name"], "provider_config_key": "google"})
        return sample

    def test_reports_creation_rejects_other_changes(self):
        sample = self.reports_plan()
        metrics = next(r for r in sample["resource_changes"] if r["address"] == guard.METRICS)
        metrics["change"]["actions"] = ["update"]
        metrics["change"]["before"]["ttl"] = 60
        self.reject(sample, "reports CNAME creation must be the only change")

        sample = self.reports_plan()
        protected = sample["resource_changes"][0]
        protected["change"]["importing"] = {"id": guard.IMPORTS[protected["address"]]}
        self.reject(sample, "reports CNAME creation must be the only change")

    def test_reports_cname_must_match_exactly(self):
        sample = self.reports_plan()
        guard.check(sample)

        for field, value in (("name", "wrong.stoop.build."), ("type", "A"),
                             ("rrdatas", ["wrong.example."]), ("ttl", 301)):
            with self.subTest(field=field):
                bad = copy.deepcopy(sample)
                bad["resource_changes"][-1]["change"]["after"][field] = value
                self.reject(bad, "reports record differs")

        bad = copy.deepcopy(sample)
        bad["resource_changes"][-1]["address"] = "google_dns_record_set.other"
        bad["resource_changes"][-1]["name"] = "other"
        bad["configuration"]["root_module"]["resources"][-1].update(
            {"address": "google_dns_record_set.other", "name": "other"})
        self.reject(bad, "reports record differs")

    def test_first_metrics_cname_values_must_match(self):
        sample = plan()
        sample["resource_changes"][-1]["change"]["after"]["rrdatas"] = ["other.example."]
        self.reject(sample, "first metrics record differs")

    def test_wrong_project_or_zone_rejected(self):
        for field, value, message in (("project", "elsewhere", "wrong project"),
                                      ("managed_zone", "other-zone", "wrong managed zone")):
            sample = plan()
            sample["resource_changes"][-1]["change"]["after"][field] = value
            self.reject(sample, message)

    def test_foreign_resource_type_and_zone_rejected(self):
        for address, kind in (("google_storage_bucket.extra", "google_storage_bucket"),
                              ("google_dns_managed_zone.other", "google_dns_managed_zone")):
            sample = plan()
            sample["configuration"]["root_module"]["resources"].append({
                "address": address, "mode": "managed", "type": kind, "name": "other" if kind.endswith("zone") else "extra",
                "provider_config_key": "google"})
            self.reject(sample, "unapproved resource type or zone")

    def test_foreign_or_aliased_provider_rejected(self):
        for provider in ({"full_name": "example.invalid/other"},
                         {"full_name": "registry.terraform.io/hashicorp/google", "alias": "other"}):
            with self.subTest(provider=provider):
                sample = plan()
                sample["configuration"]["provider_config"]["google"] = provider
                self.reject(sample, "unexpected provider")

    def test_data_source_rejected_even_without_change(self):
        sample = plan()
        sample["configuration"]["root_module"]["resources"].append({
            "address": "data.google_dns_managed_zone.other", "mode": "data", "type": "google_dns_managed_zone",
            "name": "other", "provider_config_key": "google"})
        self.reject(sample, "data source")

    def test_outputs_rejected_even_when_harmless_or_unchanged(self):
        for location in ("configuration", "output_changes", "planned_values"):
            sample = plan()
            if location == "configuration":
                sample["configuration"]["root_module"]["outputs"] = {"harmless": {"expression": {"constant_value": "hi"}}}
            elif location == "planned_values":
                sample["planned_values"]["outputs"] = {"harmless": {"value": "hi"}}
            else:
                sample["output_changes"] = {"harmless": {"actions": ["no-op"]}}
            with self.subTest(location=location):
                self.reject(sample, "outputs|output_changes")

    def test_provisioners_actions_modules_and_checks_rejected(self):
        mutations = (
            (lambda p: p["configuration"]["root_module"]["resources"][-1].update({"provisioners": [{"type": "local-exec"}]}), "provisioners"),
            (lambda p: p["configuration"]["root_module"].update({"actions": [{"name": "run"}]}), "configuration actions"),
            (lambda p: p.update({"action_invocations": [{"address": "action.test"}]}), "action_invocations"),
            (lambda p: p.update({"deferred_action_invocations": [{"address": "action.test"}]}), "deferred_action_invocations"),
            (lambda p: p["configuration"]["root_module"].update({"module_calls": {"other": {}}}), "module_calls"),
            (lambda p: p.update({"checks": [{"status": "pass"}]}), "checks"),
        )
        for mutate, message in mutations:
            with self.subTest(message=message):
                sample = plan()
                mutate(sample)
                self.reject(sample, message)

    def test_move_deposed_and_drift_rejected(self):
        for field, value, message in (("previous_address", "google_dns_record_set.old", "moved"),
                                      ("deposed", "bad", "deposed")):
            sample = plan()
            sample["resource_changes"][-1][field] = value
            self.reject(sample, message)
        sample = plan()
        sample["resource_drift"] = [{"address": guard.ZONE, "change": {"actions": ["update"]}}]
        self.reject(sample, "protected resource drift")

    def test_incomplete_and_malformed_plans_rejected(self):
        for sample in ({}, {"format_version": "1.2", "complete": False, "errored": False},
                       {"format_version": "1.2", "complete": True, "errored": True}):
            with self.subTest(sample=sample), self.assertRaises(ValueError):
                guard.check(copy.deepcopy(sample))

    def test_fingerprint_tracks_effects_and_config(self):
        with tempfile.TemporaryDirectory() as directory:
            source = Path(directory) / "plan.json"
            digest = Path(directory) / "digest"
            sample = plan()
            for resource_change in sample["resource_changes"]:
                resource_change["change"].pop("importing", None)
            sample["resource_changes"][-1]["change"]["after"]["rrdatas"] = ["first.example."]
            source.write_text(json.dumps(sample))
            command = [sys.executable, str(Path(__file__).with_name("check-plan.py")), str(source),
                       "--fingerprint", str(digest)]
            subprocess.run(command, check=True, capture_output=True)
            first = digest.read_text()
            sample["resource_changes"].reverse()
            source.write_text(json.dumps(sample))
            subprocess.run(command, check=True, capture_output=True)
            self.assertEqual(first, digest.read_text())
            sample["resource_changes"][0]["change"]["after"]["rrdatas"] = ["second.example."]
            source.write_text(json.dumps(sample))
            subprocess.run(command, check=True, capture_output=True)
            self.assertNotEqual(first, digest.read_text())


if __name__ == "__main__":
    unittest.main()
