import copy
import importlib.util
import json
import subprocess
import sys
import tempfile
from pathlib import Path
import unittest

spec = importlib.util.spec_from_file_location("check_plan", Path(__file__).with_name("check-plan.py"))
guard = importlib.util.module_from_spec(spec)
spec.loader.exec_module(guard)


def change(address, kind, actions, importing=False):
    result = {"address": address, "mode": "managed", "type": kind, "change": {"actions": actions}}
    if importing:
        result["change"]["importing"] = {"id": "existing"}
    return result


def plan():
    return {
        "format_version": "1.2", "complete": True,
        "resource_changes": [
            change("google_dns_managed_zone.stoop_build", "google_dns_managed_zone", ["no-op"], True),
            change("google_dns_record_set.stoop_apex_a", "google_dns_record_set", ["no-op"], True),
            change("google_dns_record_set.stoop_apex_aaaa", "google_dns_record_set", ["no-op"], True),
            change("google_dns_record_set.stoop_www", "google_dns_record_set", ["no-op"], True),
            change("google_dns_record_set.metrics", "google_dns_record_set", ["create"]),
        ],
    }


class PlanGuardTest(unittest.TestCase):
    def test_imports_and_new_record_pass(self):
        guard.check(plan())

    def test_protected_record_delete_rejected(self):
        sample = plan()
        sample["resource_changes"][1]["change"]["actions"] = ["delete"]
        with self.assertRaisesRegex(ValueError, "protected resource"):
            guard.check(sample)

    def test_zone_replacement_rejected(self):
        sample = plan()
        sample["resource_changes"][0]["change"]["actions"] = ["delete", "create"]
        with self.assertRaisesRegex(ValueError, "protected resource"):
            guard.check(sample)

    def test_foreign_type_rejected(self):
        sample = plan()
        sample["resource_changes"].append(change("google_storage_bucket.extra", "google_storage_bucket", ["create"]))
        with self.assertRaisesRegex(ValueError, "unapproved resource type"):
            guard.check(sample)

    def test_import_with_update_rejected(self):
        sample = plan()
        sample["resource_changes"][2]["change"]["actions"] = ["update"]
        with self.assertRaisesRegex(ValueError, "import must match"):
            guard.check(sample)

    def test_protected_missing_resource_cannot_be_recreated(self):
        sample = plan()
        sample["resource_changes"][3]["change"] = {"actions": ["create"]}
        with self.assertRaisesRegex(ValueError, "protected resource"):
            guard.check(sample)

    def test_resource_move_rejected(self):
        sample = plan()
        sample["resource_changes"][-1]["previous_address"] = "google_dns_record_set.stoop_www"
        with self.assertRaisesRegex(ValueError, "resource move"):
            guard.check(sample)

    def test_incomplete_and_malformed_plans_rejected(self):
        for sample in ({}, {"format_version": "1.2", "complete": False, "resource_changes": []},
                       {"format_version": "1.2", "resource_changes": None}):
            with self.subTest(sample=sample), self.assertRaises(ValueError):
                guard.check(copy.deepcopy(sample))

    def test_fingerprint_tracks_plan_values(self):
        with tempfile.TemporaryDirectory() as directory:
            source = Path(directory) / "plan.json"
            digest = Path(directory) / "digest"
            sample = plan()
            sample["resource_changes"][-1]["change"]["after"] = {"rrdatas": ["first.example."]}
            source.write_text(json.dumps(sample))
            command = [sys.executable, str(Path(__file__).with_name("check-plan.py")), str(source),
                       "--fingerprint", str(digest)]
            subprocess.run(command, check=True, capture_output=True)
            first = digest.read_text()
            sample["resource_changes"].reverse()
            source.write_text(json.dumps(sample))
            subprocess.run(command, check=True, capture_output=True)
            self.assertEqual(first, digest.read_text())
            sample["resource_changes"][0]["change"]["after"] = {"rrdatas": ["second.example."]}
            source.write_text(json.dumps(sample))
            subprocess.run(command, check=True, capture_output=True)
            self.assertNotEqual(first, digest.read_text())


if __name__ == "__main__":
    unittest.main()
