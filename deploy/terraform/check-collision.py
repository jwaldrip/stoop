#!/usr/bin/env python3
"""Refuse any planned DNS create that collides with a live record set."""

import json
import sys


def key(record):
    if not isinstance(record, dict):
        raise ValueError("malformed DNS record")
    name, kind = record.get("name"), record.get("type")
    if not isinstance(name, str) or not name.endswith(".") or not isinstance(kind, str) or not kind:
        raise ValueError("malformed DNS record name or type")
    return name.lower(), kind.upper()


def check(plan, records):
    if not isinstance(plan, dict) or not isinstance(plan.get("resource_changes"), list) or not isinstance(records, list):
        raise ValueError("invalid plan or DNS record inventory")
    creates = set()
    for resource in plan["resource_changes"]:
        if not isinstance(resource, dict) or not isinstance(resource.get("change"), dict):
            raise ValueError("malformed resource change")
        change = resource["change"]
        if resource.get("type") == "google_dns_record_set" and change.get("actions") == ["create"]:
            creates.add(key(change.get("after")))
    for record in records:
        identity = key(record)
        if identity in creates or (
            identity[0] == "reports.stoop.build."
            and ("reports.stoop.build.", "CNAME") in creates
        ):
            raise ValueError(f"DNS record set {identity[0]} {identity[1]} already exists; refusing create")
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
