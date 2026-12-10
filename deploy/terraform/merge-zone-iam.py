#!/usr/bin/env python3
"""Add the DNS identities to an existing zone policy without dropping bindings."""

import json
import sys


def merge(policy):
    if not isinstance(policy, dict) or not isinstance(policy.get("etag"), str) or not policy["etag"]:
        raise ValueError("zone IAM policy is missing its etag")
    bindings = policy.setdefault("bindings", [])
    if not isinstance(bindings, list):
        raise ValueError("zone IAM bindings must be a list")
    for binding in bindings:
        if (not isinstance(binding, dict) or not isinstance(binding.get("role"), str)
                or not isinstance(binding.get("members"), list)
                or not all(isinstance(member, str) for member in binding["members"])):
            raise ValueError("malformed zone IAM binding")
    grants = {
        "roles/dns.reader": {
            "serviceAccount:stoop-dns-plan@waldrip-net.iam.gserviceaccount.com",
            "serviceAccount:stoop-dns-apply@waldrip-net.iam.gserviceaccount.com",
        },
        "projects/waldrip-net/roles/stoopDnsRecordWriter": {
            "serviceAccount:stoop-dns-apply@waldrip-net.iam.gserviceaccount.com",
        },
    }
    changed = False
    for role, members in grants.items():
        matches = [binding for binding in bindings if binding["role"] == role and not binding.get("condition")]
        present = {member for binding in matches for member in binding["members"]}
        missing = sorted(members - present)
        if not missing:
            continue
        if matches:
            matches[0]["members"].extend(missing)
        else:
            bindings.append({"role": role, "members": missing})
        changed = True
    return changed


def main():
    if len(sys.argv) != 3:
        print("usage: merge-zone-iam.py INPUT.json OUTPUT.json", file=sys.stderr)
        return 2
    try:
        with open(sys.argv[1], encoding="utf-8") as stream:
            policy = json.load(stream)
        if not merge(policy):
            print("Zone IAM bindings already present; no write needed.")
            return 3
        with open(sys.argv[2], "w", encoding="utf-8") as stream:
            json.dump(policy, stream)
    except (OSError, ValueError, TypeError) as exc:
        print(f"Zone IAM merge refused: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
