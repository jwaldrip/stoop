#!/usr/bin/env python3
"""Add the DNS identities to an existing zone policy without dropping bindings."""

import json
import sys

ACCOUNTS = {
    "dns-plan": "serviceAccount:stoop-dns-plan@waldrip-net.iam.gserviceaccount.com",
    "dns-apply": "serviceAccount:stoop-dns-apply@waldrip-net.iam.gserviceaccount.com",
}
GRANTS = {
    "roles/dns.reader": {ACCOUNTS["dns-plan"], ACCOUNTS["dns-apply"]},
    "projects/waldrip-net/roles/stoopDnsRecordWriter": {ACCOUNTS["dns-apply"]},
}


def conflicts(bindings, role, member):
    return any(binding["role"] == role and member in binding["members"] and binding.get("condition")
               for binding in bindings)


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
    for role, members in GRANTS.items():
        for member in sorted(members):
            if conflicts(bindings, role, member):
                raise ValueError(f"conditional binding already grants {role} to {member}; refusing an unconditional grant")
    changed = False
    for role, members in GRANTS.items():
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
    except (OSError, ValueError, TypeError, KeyError) as exc:
        print(f"Zone IAM merge refused: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
