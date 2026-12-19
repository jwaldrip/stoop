import importlib.util
from pathlib import Path
import unittest

spec = importlib.util.spec_from_file_location("collision", Path(__file__).with_name("check-collision.py"))
collision = importlib.util.module_from_spec(spec)
spec.loader.exec_module(collision)


def change(name, kind, actions):
    return {"type": "google_dns_record_set", "change": {
        "actions": actions, "after": {"name": name, "type": kind}}}


class CollisionTest(unittest.TestCase):
    def test_absent_name_passes(self):
        collision.check({"resource_changes": [change("metrics.stoop.build.", "CNAME", ["create"])]},
                        [{"name": "www.stoop.build.", "type": "CNAME"}])

    def test_every_create_rejects_existing_matching_name_and_type(self):
        plan = {"resource_changes": [change("metrics.stoop.build.", "CNAME", ["create"]),
                                     change("api.stoop.build.", "A", ["create"])]}
        for record in ({"name": "METRICS.stoop.build.", "type": "cname"},
                       {"name": "api.stoop.build.", "type": "A"}):
            with self.subTest(record=record), self.assertRaisesRegex(ValueError, "already exists"):
                collision.check(plan, [record])

    def test_reports_create_rejects_existing_cname_or_other_type(self):
        plan = {"resource_changes": [change("reports.stoop.build.", "CNAME", ["create"])]}
        for kind in ("CNAME", "A", "AAAA", "TXT"):
            with self.subTest(kind=kind), self.assertRaisesRegex(ValueError, "already exists"):
                collision.check(plan, [{"name": "REPORTS.stoop.build.", "type": kind}])

    def test_reports_update_does_not_collide(self):
        plan = {"resource_changes": [change("reports.stoop.build.", "CNAME", ["update"])]}
        collision.check(plan, [{"name": "reports.stoop.build.", "type": "CNAME"}])

    def test_other_type_and_in_place_update_do_not_block(self):
        plan = {"resource_changes": [change("metrics.stoop.build.", "CNAME", ["create"]),
                                     change("api.stoop.build.", "A", ["update"])]}
        collision.check(plan, [{"name": "metrics.stoop.build.", "type": "A"},
                               {"name": "api.stoop.build.", "type": "A"}])

    def test_invalid_inventory_rejected(self):
        plan = {"resource_changes": [change("metrics.stoop.build.", "CNAME", ["create"])]}
        with self.assertRaisesRegex(ValueError, "invalid plan or DNS record inventory"):
            collision.check(plan, {})
        for record in ({"type": "CNAME"}, {"name": "metrics.stoop.build.", "type": ""}):
            with self.subTest(record=record), self.assertRaisesRegex(ValueError, "malformed DNS record"):
                collision.check(plan, [record])


if __name__ == "__main__":
    unittest.main()
