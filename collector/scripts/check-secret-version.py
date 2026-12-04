#!/usr/bin/env python3
"""Refuse a bootstrap plan that would create a second key version."""
import json
import sys


def check(plan, versions):
    if not isinstance(plan, dict) or not isinstance(versions, list):
        raise ValueError("invalid plan or version listing")
    matches = [r for r in plan.get("resource_changes", []) if r.get("address") == "google_secret_manager_secret_version.pkey" and r.get("mode") == "managed"]
    if len(matches) != 1:
        raise ValueError("expected exactly one key version resource")
    actions = matches[0].get("change", {}).get("actions")
    names = []
    for version in versions:
        if not isinstance(version, dict) or not isinstance(version.get("name"), str):
            raise ValueError("invalid key version record")
        names.append(version["name"].rsplit("/", 1)[-1])
    if actions == ["create"]:
        if names:
            raise ValueError("refusing to create a key when any version exists")
    elif actions == ["no-op"]:
        if names != ["1"]:
            raise ValueError("the managed key must be the only existing version")
    else:
        raise ValueError("key version replacement or deletion is forbidden")


def main():
    if len(sys.argv) != 3:
        print("usage: check-secret-version.py PLAN_JSON VERSIONS_JSON", file=sys.stderr)
        return 2
    try:
        with open(sys.argv[1], encoding="utf-8") as plan_file, open(sys.argv[2], encoding="utf-8") as versions_file:
            check(json.load(plan_file), json.load(versions_file))
    except (OSError, ValueError, TypeError, AttributeError, json.JSONDecodeError) as err:
        print(f"key preflight failed: {err}", file=sys.stderr)
        return 1
    print("Key version preflight passed.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
