#!/usr/bin/env python3
"""Reject unsafe changes in a Terraform JSON plan for the stoop DNS zone."""

import hashlib
import json
import sys

ALLOWED_TYPES = {"google_dns_managed_zone", "google_dns_record_set"}
PROTECTED = {
    "google_dns_managed_zone.stoop_build",
    "google_dns_record_set.stoop_apex_a",
    "google_dns_record_set.stoop_apex_aaaa",
    "google_dns_record_set.stoop_www",
}
ALLOWED_ACTIONS = {
    ("no-op",), ("create",), ("update",), ("delete",),
    ("delete", "create"), ("create", "delete"),
}


def check(plan):
    if not isinstance(plan, dict) or not str(plan.get("format_version", "")).startswith("1."):
        raise ValueError("invalid Terraform plan format")
    if plan.get("errored") is True or plan.get("complete") is False:
        raise ValueError("Terraform plan is incomplete or errored")
    changes = plan.get("resource_changes")
    if not isinstance(changes, list):
        raise ValueError("resource_changes missing or malformed")
    for resource in changes:
        if not isinstance(resource, dict):
            raise ValueError("malformed resource change")
        address = resource.get("address")
        kind = resource.get("type")
        if resource.get("mode") != "managed" or kind not in ALLOWED_TYPES:
            raise ValueError(f"unapproved resource type at {address}")
        if not isinstance(address, str) or not address:
            raise ValueError("resource address missing")
        if resource.get("previous_address") not in (None, address):
            raise ValueError(f"resource move is not permitted: {address}")
        change = resource.get("change")
        actions = change.get("actions") if isinstance(change, dict) else None
        if not isinstance(actions, list) or tuple(actions) not in ALLOWED_ACTIONS:
            raise ValueError(f"invalid actions for {address}")
        if address in PROTECTED:
            if tuple(actions) not in {("no-op",), ("update",)}:
                raise ValueError(f"protected resource cannot be created, replaced, or deleted: {address}")
            if change.get("importing") is not None and actions != ["no-op"]:
                raise ValueError(f"import must match the existing resource: {address}")
        if kind == "google_dns_managed_zone" and address != "google_dns_managed_zone.stoop_build":
            raise ValueError(f"unapproved DNS zone: {address}")
    print(f"DNS plan accepted: {len(changes)} resource changes checked")


def main():
    if len(sys.argv) not in (2, 4) or (len(sys.argv) == 4 and sys.argv[2] != "--fingerprint"):
        print("usage: check-plan.py PLAN.json [--fingerprint FILE]", file=sys.stderr)
        return 2
    try:
        with open(sys.argv[1], encoding="utf-8") as stream:
            plan = json.load(stream)
        check(plan)
        if len(sys.argv) == 4:
            changes = [
                {key: resource.get(key) for key in ("address", "type", "previous_address", "change")}
                for resource in plan["resource_changes"]
            ]
            canonical = json.dumps(sorted(changes, key=lambda item: item["address"]),
                                   sort_keys=True, separators=(",", ":")).encode()
            with open(sys.argv[3], "w", encoding="utf-8") as stream:
                stream.write(hashlib.sha256(canonical).hexdigest() + "\n")
    except (OSError, ValueError, TypeError) as exc:
        print(f"DNS plan rejected: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
