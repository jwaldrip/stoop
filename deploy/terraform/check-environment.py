#!/usr/bin/env python3
"""Refuse DNS apply unless the GitHub environment has the owner gate."""

import json
import sys


def check(environment, policies):
    if not isinstance(environment, dict) or environment.get("name") != "stoop-dns-production":
        raise ValueError("wrong environment")
    if environment.get("can_admins_bypass") is not False:
        raise ValueError("admin bypass must be disabled")
    if environment.get("deployment_branch_policy") != {
        "protected_branches": False, "custom_branch_policies": True,
    }:
        raise ValueError("environment must use an explicit branch policy")
    rules = environment.get("protection_rules")
    if not isinstance(rules, list):
        raise ValueError("environment protection rules missing")
    reviewers = [rule for rule in rules if isinstance(rule, dict) and rule.get("type") == "required_reviewers"]
    if len(reviewers) != 1 or reviewers[0].get("prevent_self_review") is not False:
        raise ValueError("owner review must be required and self-review allowed")
    members = reviewers[0].get("reviewers")
    if not isinstance(members, list) or len(members) != 1 or members[0].get("type") != "User" or members[0].get("reviewer", {}).get("id") != 43164:
        raise ValueError("required reviewer must be Jason")
    if any(not isinstance(rule, dict) or rule.get("type") not in {"required_reviewers", "branch_policy"} for rule in rules):
        raise ValueError("unexpected environment protection rule")
    if not isinstance(policies, dict) or policies.get("total_count") != 1:
        raise ValueError("expected one environment branch policy")
    branches = policies.get("branch_policies")
    if not isinstance(branches, list) or len(branches) != 1 or branches[0].get("name") != "main" or branches[0].get("type") != "branch":
        raise ValueError("environment branch policy must allow main only")
    print("DNS environment gate accepted")


def main():
    if len(sys.argv) != 3:
        print("usage: check-environment.py ENVIRONMENT.json BRANCHES.json", file=sys.stderr)
        return 2
    try:
        with open(sys.argv[1], encoding="utf-8") as stream:
            environment = json.load(stream)
        with open(sys.argv[2], encoding="utf-8") as stream:
            policies = json.load(stream)
        check(environment, policies)
    except (OSError, ValueError, TypeError, AttributeError) as exc:
        print(f"DNS environment gate rejected: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
