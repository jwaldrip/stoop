import copy
import importlib.util
from pathlib import Path
import unittest

spec = importlib.util.spec_from_file_location("zone_iam", Path(__file__).with_name("merge-zone-iam.py"))
zone_iam = importlib.util.module_from_spec(spec)
spec.loader.exec_module(zone_iam)

APPLY = zone_iam.ACCOUNTS["dns-apply"]
PLAN = zone_iam.ACCOUNTS["dns-plan"]


class ZoneIamTest(unittest.TestCase):
    def test_addition_preserves_other_bindings_and_etag(self):
        policy = {"etag": "abc", "version": 3, "bindings": [
            {"role": "roles/dns.reader", "members": ["user:existing@example.com"]},
            {"role": "roles/dns.admin", "members": ["user:owner@example.com"]},
        ]}
        before = copy.deepcopy(policy)
        self.assertTrue(zone_iam.merge(policy))
        self.assertEqual(policy["etag"], "abc")
        self.assertEqual(policy["version"], 3)
        self.assertEqual(policy["bindings"][1], before["bindings"][1])
        self.assertIn("user:existing@example.com", policy["bindings"][0]["members"])
        settled = copy.deepcopy(policy)
        self.assertFalse(zone_iam.merge(policy))
        self.assertEqual(policy, settled)

    def test_version_three_conditional_writer_is_not_broadened(self):
        # The reviewer's fixture: a restricted writer grant for the apply identity.
        condition = {"title": "restricted", "expression": "resource.type == 'dns.googleapis.com/ResourceRecordSet'"}
        policy = {"etag": "v3", "version": 3, "bindings": [
            {"role": "projects/waldrip-net/roles/stoopDnsRecordWriter", "members": [APPLY], "condition": condition},
        ]}
        before = copy.deepcopy(policy)
        with self.assertRaisesRegex(ValueError, "conditional binding already grants"):
            zone_iam.merge(policy)
        self.assertEqual(policy, before)

    def test_conditional_reader_for_plan_blocks_unconditional_addition(self):
        condition = {"title": "limited", "expression": "true"}
        policy = {"etag": "v3", "version": 3, "bindings": [
            {"role": "roles/dns.reader", "members": [PLAN], "condition": condition}]}
        with self.assertRaisesRegex(ValueError, "conditional binding already grants roles/dns.reader"):
            zone_iam.merge(policy)

    def test_missing_etag_or_malformed_binding_rejected(self):
        for policy in ({}, {"etag": "x", "bindings": [{"role": "roles/dns.reader"}]}):
            with self.subTest(policy=policy), self.assertRaises(ValueError):
                zone_iam.merge(policy)


if __name__ == "__main__":
    unittest.main()
