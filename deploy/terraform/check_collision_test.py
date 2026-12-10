import importlib.util
from pathlib import Path
import unittest

spec = importlib.util.spec_from_file_location("collision", Path(__file__).with_name("check-collision.py"))
collision = importlib.util.module_from_spec(spec)
spec.loader.exec_module(collision)


def plan(actions):
    return {"resource_changes": [{"type": "google_dns_record_set", "change": {
        "actions": actions, "after": {"name": "metrics.stoop.build."}}}]}


class CollisionTest(unittest.TestCase):
    def test_absent_name_passes(self):
        collision.check(plan(["create"]), [{"name": "www.stoop.build.", "type": "CNAME"}])

    def test_any_existing_record_at_name_rejected(self):
        for kind in ("CNAME", "A", "AAAA", "TXT"):
            with self.subTest(kind=kind), self.assertRaisesRegex(ValueError, "already has a record"):
                collision.check(plan(["create"]), [{"name": "METRICS.stoop.build.", "type": kind}])

    def test_existing_name_does_not_block_in_place_update(self):
        collision.check(plan(["update"]), [{"name": "metrics.stoop.build.", "type": "CNAME"}])

    def test_invalid_inventory_rejected(self):
        with self.assertRaisesRegex(ValueError, "invalid plan or DNS record inventory"):
            collision.check(plan(["create"]), {})
        with self.assertRaisesRegex(ValueError, "malformed DNS record inventory"):
            collision.check(plan(["create"]), [{"type": "CNAME"}])


if __name__ == "__main__":
    unittest.main()
