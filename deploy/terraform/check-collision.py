#!/usr/bin/env python3
"""Reject a proposed first metrics DNS creation if any record already exists."""

import json
import sys


def check(plan, records):
    if not isinstance(plan, dict) or not isinstance(plan.get("resource_changes"), list) or not isinstance(records, list):
        raise ValueError("invalid plan or DNS record inventory")
    creating = False
    for resource in plan["resource_changes"]:
        if not isinstance(resource, dict) or not isinstance(resource.get("change"), dict):
            raise ValueError("malformed resource change")
        change = resource["change"]
        after = change.get("after")
        if (resource.get("type") == "google_dns_record_set" and change.get("actions") == ["create"]
                and isinstance(after, dict) and after.get("name", "").lower().rstrip(".") == "metrics.stoop.build"):
            creating = True
    for record in records:
        if not isinstance(record, dict) or not isinstance(record.get("name"), str):
            raise ValueError("malformed DNS record inventory")
        if creating and record["name"].lower().rstrip(".") == "metrics.stoop.build":
            raise ValueError("metrics.stoop.build already has a record set; refusing create")
    print("DNS creation collision check passed")


def main():
    if len(sys.argv) != 3:
        print("usage: check-collision.py PLAN.json RECORDS.json", file=sys.stderr)
        return 2
    try:
        with open(sys.argv[1], encoding="utf-8") as stream:
            plan = json.load(stream)
        with open(sys.argv[2], encoding="utf-8") as stream:
            records = json.load(stream)
        check(plan, records)
    except (OSError, ValueError, TypeError, AttributeError) as exc:
        print(f"DNS collision check rejected: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
