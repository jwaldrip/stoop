import copy
import importlib.util
from pathlib import Path
import unittest

spec = importlib.util.spec_from_file_location("check_environment", Path(__file__).with_name("check-environment.py"))
gate = importlib.util.module_from_spec(spec)
spec.loader.exec_module(gate)


def environment():
    return {
        "name": "stoop-dns-production", "can_admins_bypass": False,
        "deployment_branch_policy": {"protected_branches": False, "custom_branch_policies": True},
        "protection_rules": [{"type": "required_reviewers", "prevent_self_review": False,
                              "reviewers": [{"type": "User", "reviewer": {"id": 43164}}]}],
    }


def policies():
    return {"total_count": 1, "branch_policies": [{"name": "main", "type": "branch"}]}


class EnvironmentGateTest(unittest.TestCase):
    def test_owner_and_main_pass(self):
        gate.check(environment(), policies())

    def test_admin_bypass_rejected(self):
        env = environment()
        env["can_admins_bypass"] = True
        with self.assertRaisesRegex(ValueError, "admin bypass"):
            gate.check(env, policies())

    def test_missing_reviewer_rejected(self):
        env = environment()
        env["protection_rules"] = []
        with self.assertRaisesRegex(ValueError, "owner review"):
            gate.check(env, policies())

    def test_other_reviewer_rejected(self):
        env = environment()
        env["protection_rules"][0]["reviewers"][0]["reviewer"]["id"] = 1
        with self.assertRaisesRegex(ValueError, "Jason"):
            gate.check(env, policies())

    def test_other_branch_rejected(self):
        branches = copy.deepcopy(policies())
        branches["branch_policies"][0]["name"] = "*"
        with self.assertRaisesRegex(ValueError, "main only"):
            gate.check(environment(), branches)


if __name__ == "__main__":
    unittest.main()
