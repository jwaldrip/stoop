import copy
import importlib.util
from pathlib import Path
import unittest

spec = importlib.util.spec_from_file_location("zone_iam", Path(__file__).with_name("merge-zone-iam.py"))
zone_iam = importlib.util.module_from_spec(spec)
spec.loader.exec_module(zone_iam)


class ZoneIamTest(unittest.TestCase):
    def test_addition_preserves_other_bindings_and_etag(self):
        policy = {"etag": "abc", "version": 3, "bindings": [
            {"role": "roles/dns.reader", "members": ["user:existing@example.com"]},
            {"role": "roles/dns.reader", "members": ["user:conditional@example.com"],
             "condition": {"title": "limited", "expression": "true"}},
            {"role": "roles/dns.admin", "members": ["user:owner@example.com"]},
        ]}
        before = copy.deepcopy(policy)
        self.assertTrue(zone_iam.merge(policy))
        self.assertEqual(policy["etag"], "abc")
        self.assertEqual(policy["version"], 3)
        self.assertEqual(policy["bindings"][1:3], before["bindings"][1:3])
        self.assertIn("user:existing@example.com", policy["bindings"][0]["members"])
        settled = copy.deepcopy(policy)
        self.assertFalse(zone_iam.merge(policy))
        self.assertEqual(policy, settled)

    def test_missing_etag_or_malformed_binding_rejected(self):
        for policy in ({}, {"etag": "x", "bindings": [{"role": "roles/dns.reader"}]}):
            with self.subTest(policy=policy), self.assertRaises(ValueError):
                zone_iam.merge(policy)

    def test_conditional_grant_does_not_satisfy_unconditional_grant(self):
        policy = {"etag": "x", "bindings": [{"role": "roles/dns.reader",
            "members": ["serviceAccount:stoop-dns-plan@waldrip-net.iam.gserviceaccount.com"],
            "condition": {"title": "other", "expression": "true"}}]}
        self.assertTrue(zone_iam.merge(policy))
        self.assertEqual(policy["bindings"][0]["condition"]["title"], "other")
        self.assertTrue(any(b["role"] == "roles/dns.reader" and "condition" not in b for b in policy["bindings"]))


if __name__ == "__main__":
    unittest.main()
