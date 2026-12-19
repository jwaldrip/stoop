#!/usr/bin/env python3
"""Validate the exact allowed Terraform effects for stoop.build DNS."""

import hashlib
import json
import sys

ZONE = "google_dns_managed_zone.stoop_build"
METRICS = "google_dns_record_set.metrics"
REPORTS = "google_dns_record_set.reports"
IMPORTS = {
    ZONE: "projects/waldrip-net/managedZones/stoop-build",
    "google_dns_record_set.stoop_apex_a": "projects/waldrip-net/managedZones/stoop-build/rrsets/stoop.build./A",
    "google_dns_record_set.stoop_apex_aaaa": "projects/waldrip-net/managedZones/stoop-build/rrsets/stoop.build./AAAA",
    "google_dns_record_set.stoop_www": "projects/waldrip-net/managedZones/stoop-build/rrsets/www.stoop.build./CNAME",
}
# Future reviewed changes may add (address, action-tuple) entries here.
DESTRUCTIVE_RECORD_ACTIONS = set()
RECORD_ACTIONS = {("no-op",), ("create",), ("update",)}
PROTECTED_RECORDS = {
    "google_dns_record_set.stoop_apex_a": ("waldrip-net", "stoop-build", "stoop.build.", "A"),
    "google_dns_record_set.stoop_apex_aaaa": ("waldrip-net", "stoop-build", "stoop.build.", "AAAA"),
    "google_dns_record_set.stoop_www": ("waldrip-net", "stoop-build", "www.stoop.build.", "CNAME"),
}


def require(condition, message):
    if not condition:
        raise ValueError(message)

def record_key(value, address):
    require(isinstance(value, dict), f"missing record value: {address}")
    require(value.get("project") == "waldrip-net", f"wrong project: {address}")
    require(value.get("managed_zone") == "stoop-build", f"wrong managed zone: {address}")
    name, kind = value.get("name"), value.get("type")
    require(isinstance(name, str) and name.endswith(".") and len(name) > 1 and
            isinstance(kind, str) and bool(kind), f"record name or type unknown: {address}")
    return "waldrip-net", "stoop-build", name.lower(), kind.upper()



def configuration(plan):
    config = plan.get("configuration")
    require(isinstance(config, dict), "configuration missing")
    providers = config.get("provider_config")
    require(isinstance(providers, dict) and len(providers) == 1, "unexpected provider configuration")
    provider_key, provider = next(iter(providers.items()))
    require(isinstance(provider, dict) and provider.get("full_name") == "registry.terraform.io/hashicorp/google"
            and not provider.get("alias"), "unexpected provider")
    root = config.get("root_module")
    require(isinstance(root, dict), "root module missing")
    for field in ("outputs", "module_calls", "actions"):
        require(not root.get(field), f"configuration {field} are not allowed")
    resources = root.get("resources")
    require(isinstance(resources, list), "configuration resources missing")
    addresses = {}
    for resource in resources:
        require(isinstance(resource, dict), "malformed configuration resource")
        address, kind = resource.get("address"), resource.get("type")
        require(isinstance(address, str) and address not in addresses, "duplicate or missing resource address")
        require(resource.get("mode") == "managed", f"data source is not allowed: {address}")
        require(address == f"{kind}.{resource.get('name')}", f"invalid resource address: {address}")
        require(kind == "google_dns_record_set" or (kind == "google_dns_managed_zone" and address == ZONE),
                f"unapproved resource type or zone: {address}")
        require(resource.get("provider_config_key") == provider_key, f"unexpected provider for {address}")
        require(not resource.get("provisioners"), f"provisioners are not allowed: {address}")
        require(not resource.get("count_expression") and not resource.get("for_each_expression"),
                f"resource expansion is not allowed: {address}")
        addresses[address] = kind
    require(set(IMPORTS).issubset(addresses), "protected configuration resources missing")
    return addresses


def check(plan):
    require(isinstance(plan, dict) and str(plan.get("format_version", "")).startswith("1."),
            "invalid Terraform plan format")
    require(plan.get("complete") is True and plan.get("errored") is False,
            "Terraform plan is incomplete or errored")
    for field in ("output_changes", "action_invocations", "deferred_action_invocations", "deferred_changes", "checks"):
        require(not plan.get(field), f"{field} are not allowed")
    planned = plan.get("planned_values")
    require(isinstance(planned, dict) and not planned.get("outputs"), "planned outputs are not allowed")
    require(not planned.get("root_module", {}).get("child_modules"), "planned modules are not allowed")
    expected = configuration(plan)
    changes = plan.get("resource_changes")
    require(isinstance(changes, list), "resource_changes missing or malformed")
    seen = set()
    imports = set()
    actions_by_address = {}
    values_by_address = {}
    record_keys = set()
    for resource in changes:
        require(isinstance(resource, dict), "malformed resource change")
        address, kind = resource.get("address"), resource.get("type")
        require(isinstance(address, str) and address not in seen, "duplicate or missing resource change address")
        require(kind == "google_dns_record_set" or (kind == "google_dns_managed_zone" and address == ZONE),
                f"unapproved resource type or zone: {address}")
        require("previous_address" not in resource and "deposed" not in resource,
                f"moved or deposed resource is not allowed: {address}")
        change = resource.get("change")
        require(isinstance(change, dict) and isinstance(change.get("actions"), list), f"missing actions for {address}")
        actions = tuple(change["actions"])
        require(all(isinstance(action, str) for action in actions), f"invalid actions for {address}")
        removed = address not in expected
        require(resource.get("mode") == "managed" and
                ((not removed and expected[address] == kind) or
                 (removed and kind == "google_dns_record_set" and actions == ("delete",)
                  and (address, actions) in DESTRUCTIVE_RECORD_ACTIONS)),
                f"unconfigured resource or data source: {address}")
        if address in IMPORTS:
            require(actions == ("no-op",), f"protected resource must be unchanged: {address}")
        else:
            require(kind == "google_dns_record_set" and
                    (actions in RECORD_ACTIONS or (address, actions) in DESTRUCTIVE_RECORD_ACTIONS),
                    f"record action is not allowed: {address}")
        importing = change.get("importing")
        if importing is not None:
            require(address in IMPORTS and isinstance(importing, dict) and
                    importing.get("id") == IMPORTS[address] and actions == ("no-op",),
                    f"unapproved import: {address}")
            imports.add(address)
        value = change.get("after") if actions != ("delete",) else change.get("before")
        require(isinstance(value, dict) and value.get("project") == "waldrip-net", f"wrong project: {address}")
        if kind == "google_dns_record_set":
            key = record_key(value, address)
            if address == REPORTS or key[2] == "reports.stoop.build.":
                require(address == REPORTS and value.get("name") == "reports.stoop.build." and
                        value.get("type") == "CNAME" and
                        value.get("rrdatas") == ["stoop-metrics-reports.web.app."] and
                        value.get("ttl") == 300, "reports record differs from the required CNAME")
            require(key not in record_keys, f"duplicate DNS record identity: {address}")
            record_keys.add(key)
            if address in PROTECTED_RECORDS:
                require(key == PROTECTED_RECORDS[address], f"protected DNS identity changed: {address}")
            if actions in (("create",), ("update",)):
                require(key not in PROTECTED_RECORDS.values() and key[3] not in {"NS", "SOA"},
                        f"protected DNS record cannot be created or updated: {address}")
            if actions == ("update",):
                require(record_key(change.get("before"), address) == key,
                        f"record identity cannot change on update: {address}")
        else:
            require(value.get("name") == "stoop-build" and value.get("dns_name") == "stoop.build.",
                    "wrong managed zone identity")
        seen.add(address)
        actions_by_address[address] = actions
        values_by_address[address] = value
    require(set(expected).issubset(seen), "configured and planned resources differ")
    require(set(IMPORTS).issubset(seen), "protected resource changes missing")
    if actions_by_address.get(REPORTS) == ("create",):
        require(not imports and actions_by_address.get(METRICS) == ("no-op",) and
                all(actions == ("no-op",) for address, actions in actions_by_address.items() if address != REPORTS),
                "reports CNAME creation must be the only change in an established zone")
    for drift in plan.get("resource_drift", []):
        require(isinstance(drift, dict), "malformed resource drift")
        if drift.get("address") in IMPORTS:
            require(drift.get("change", {}).get("actions") == ["no-op"],
                    f"protected resource drift: {drift.get('address')}")
    prior = plan.get("prior_state")
    require(isinstance(prior, dict), "prior state missing")
    values = prior.get("values") or {}
    require(isinstance(values, dict) and not values.get("outputs"), "prior state outputs are not allowed")
    root = values.get("root_module") or {}
    require(isinstance(root, dict) and not root.get("child_modules"), "prior state modules are not allowed")
    prior_resources = root.get("resources", [])
    require(isinstance(prior_resources, list), "prior state resources malformed")
    prior_addresses = set()
    for resource in prior_resources:
        require(isinstance(resource, dict) and isinstance(resource.get("address"), str), "prior state resource malformed")
        prior_addresses.add(resource["address"])
    # Terraform's plan prior_state includes refreshed imports even for an empty backend.
    if not (prior_addresses - imports):
        require(imports == set(IMPORTS) and seen == set(IMPORTS) | {METRICS} and
                actions_by_address.get(METRICS) == ("create",),
                "first plan must import the four existing resources and create only metrics")
        metrics = values_by_address[METRICS]
        require(metrics.get("name") == "metrics.stoop.build." and metrics.get("type") == "CNAME" and
                metrics.get("rrdatas") == ["stoop-metrics-metrics.web.app."] and metrics.get("ttl") == 300,
                "first metrics record differs from the required CNAME")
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
            fields = ("configuration", "resource_changes", "resource_drift", "output_changes",
                      "action_invocations", "deferred_action_invocations", "deferred_changes")
            relevant = {key: plan.get(key) for key in fields}
            relevant["resource_changes"] = sorted(relevant["resource_changes"], key=lambda item: item["address"])
            canonical = json.dumps(relevant, sort_keys=True, separators=(",", ":")).encode()
            with open(sys.argv[3], "w", encoding="utf-8") as stream:
                stream.write(hashlib.sha256(canonical).hexdigest() + "\n")
    except (OSError, ValueError, TypeError, AttributeError) as exc:
        print(f"DNS plan rejected: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
