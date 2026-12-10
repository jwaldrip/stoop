#!/usr/bin/env python3
"""Credential-free gate on the stoop DNS Terraform source, run before any cloud identity.

It parses the HCL this root uses and accepts only the blocks, arguments and literal values
named below. Executable or indirect constructs are refused: data sources, modules, locals,
variables, outputs, provisioners, functions, interpolation, heredocs, overrides and variable
files. The provider, backend, imports and locked provider must match their pinned values.
"""

import fnmatch
import re
import sys
from pathlib import Path

PROVIDER_ADDRESS = "registry.terraform.io/hashicorp/google"
PROVIDER_CONSTRAINT = "~> 8.12.0"
PROVIDER_VERSION = "8.12.0"
PROJECT = "waldrip-net"
BACKEND = {"bucket": "stoop-build-dns-tfstate", "prefix": "dns"}
ZONE_NAME = "google_dns_managed_zone.stoop_build.name"
IMPORTS = {
    "google_dns_managed_zone.stoop_build": "projects/waldrip-net/managedZones/stoop-build",
    "google_dns_record_set.stoop_apex_a": "projects/waldrip-net/managedZones/stoop-build/rrsets/stoop.build./A",
    "google_dns_record_set.stoop_apex_aaaa": "projects/waldrip-net/managedZones/stoop-build/rrsets/stoop.build./AAAA",
    "google_dns_record_set.stoop_www": "projects/waldrip-net/managedZones/stoop-build/rrsets/www.stoop.build./CNAME",
}
RESOURCES = {
    "google_dns_managed_zone": {"project": "project", "name": "string", "dns_name": "string",
                                "visibility": "string"},
    "google_dns_record_set": {"project": "project", "managed_zone": "zone", "name": "string",
                              "type": "string", "ttl": "number", "rrdatas": "strings"},
}
LIFECYCLE = {"prevent_destroy": "bool", "ignore_changes": "names"}
FORBIDDEN_FILES = ("*.tf.json", "*.tfvars", "*.tfvars.json", "*.auto.tfvars", "*_override.tf",
                   "override.tf", "*.tftest.hcl", "*.tfstate", "*.tfstate.*", ".terraformrc", "terraform.rc")
TOKEN = re.compile(r"""
      (?P<space>[ \t\r]+)
    | (?P<comment>\#[^\n]*|//[^\n]*|/\*.*?\*/)
    | (?P<newline>\n)
    | (?P<string>"(?:\\.|[^"\\\n])*")
    | (?P<number>[0-9]+(?:\.[0-9]+)?)
    | (?P<name>[A-Za-z_][A-Za-z0-9_-]*)
    | (?P<symbol>[={}\[\],().])
""", re.VERBOSE | re.DOTALL)


def require(condition, message):
    if not condition:
        raise ValueError(message)


def tokenize(text):
    tokens, position = [], 0
    while position < len(text):
        match = TOKEN.match(text, position)
        if match is None:
            raise ValueError(f"unsupported syntax near {text[position:position + 20]!r}")
        if match.lastgroup not in ("space", "comment"):
            tokens.append((match.lastgroup, match.group()))
        position = match.end()
    return tokens


class Parser:
    def __init__(self, tokens):
        self.tokens = tokens
        self.index = 0

    def peek(self):
        return self.tokens[self.index] if self.index < len(self.tokens) else (None, None)

    def take(self):
        token = self.peek()
        require(token[0] is not None, "unexpected end of file")
        self.index += 1
        return token

    def expect(self, kind, value=None):
        token = self.take()
        require(token[0] == kind and (value is None or token[1] == value),
                f"expected {value or kind}, found {token[1]!r}")
        return token

    def skip_newlines(self):
        while self.peek()[0] == "newline":
            self.index += 1

    def body(self, nested):
        items = []
        while True:
            self.skip_newlines()
            kind, value = self.peek()
            if kind is None:
                require(not nested, "unterminated block")
                return items
            if (kind, value) == ("symbol", "}"):
                require(nested, "unexpected }")
                self.index += 1
                return items
            require(kind == "name", f"unexpected {value!r}")
            self.index += 1
            if self.peek() == ("symbol", "="):
                self.index += 1
                items.append(("attribute", value, self.expression()))
                following = self.peek()
                require(following[0] in (None, "newline") or following == ("symbol", "}"),
                        f"unexpected {following[1]!r} after {value}")
            else:
                labels = []
                while self.peek()[0] == "string":
                    labels.append(self.take()[1][1:-1])
                self.expect("symbol", "{")
                items.append(("block", value, labels, self.body(True)))

    def expression(self):
        kind, value = self.take()
        if kind == "string":
            require("${" not in value and "%{" not in value, "template interpolation is not allowed")
            return ("string", value[1:-1])
        if kind == "number":
            return ("number", value)
        if kind == "name":
            if value in ("true", "false"):
                return ("bool", value)
            segments = [value]
            while self.peek() == ("symbol", "."):
                self.index += 1
                segments.append(self.expect("name")[1])
            require(self.peek() not in (("symbol", "("), ("symbol", "[")),
                    "function calls, indexing and splats are not allowed")
            return ("ref", tuple(segments))
        if (kind, value) == ("symbol", "["):
            items = []
            while True:
                self.skip_newlines()
                if self.peek() == ("symbol", "]"):
                    self.index += 1
                    return ("list", items)
                items.append(self.expression())
                self.skip_newlines()
                if self.peek() == ("symbol", ","):
                    self.index += 1
                else:
                    require(self.peek() == ("symbol", "]"), "list items must be separated by commas")
        if (kind, value) == ("symbol", "{"):
            entries = []
            while True:
                self.skip_newlines()
                if self.peek() == ("symbol", "}"):
                    self.index += 1
                    return ("object", entries)
                key_kind, key = self.take()
                require(key_kind in ("name", "string"), "object keys must be names or strings")
                self.expect("symbol", "=")
                entries.append((key if key_kind == "name" else key[1:-1], self.expression()))
                self.skip_newlines()
                if self.peek() == ("symbol", ","):
                    self.index += 1
        raise ValueError(f"unsupported expression near {value!r}")


def split(body):
    attributes, blocks = {}, []
    for item in body:
        if item[0] == "attribute":
            require(item[1] not in attributes, f"duplicate argument: {item[1]}")
            attributes[item[1]] = item[2]
        else:
            blocks.append(item[1:])
    return attributes, blocks


def allow_keys(found, allowed, where):
    for key in found:
        require(key in allowed, f"{where} argument not allowed: {key}")


def literal(expression, where, expected=None):
    require(expression[0] == "string", f"{where} must be a string")
    if expected is not None:
        require(expression[1] == expected, f"{where} must be {expected!r}")


def check_shape(expression, rule, where):
    kind = expression[0]
    if rule == "project":
        literal(expression, where, PROJECT)
    elif rule == "string":
        require(kind == "string", f"{where} must be a string")
    elif rule == "number":
        require(kind == "number", f"{where} must be a number")
    elif rule == "bool":
        require(expression in (("bool", "true"), ("bool", "false")), f"{where} must be true or false")
    elif rule == "strings":
        require(kind == "list" and all(item[0] == "string" for item in expression[1]),
                f"{where} must be a list of strings")
    elif rule == "names":
        require(kind == "list" and all(item[0] == "ref" and len(item[1]) == 1 for item in expression[1]),
                f"{where} must list attribute names")
    elif rule == "zone":
        require(expression == ("ref", tuple(ZONE_NAME.split("."))),
                f"{where} must reference the managed zone name")


def check_terraform(labels, body):
    require(not labels, "terraform block takes no labels")
    attributes, blocks = split(body)
    allow_keys(attributes, {"required_version"}, "terraform")
    if "required_version" in attributes:
        literal(attributes["required_version"], "required_version")
    kinds = []
    for kind, block_labels, children in blocks:
        kinds.append(kind)
        if kind == "backend":
            require(block_labels == ["gcs"], "only the gcs backend is allowed")
            found, nested = split(children)
            require(not nested, "backend block may not nest blocks")
            allow_keys(found, set(BACKEND), "backend")
            require(set(found) == set(BACKEND), "backend must set bucket and prefix")
            for key, value in BACKEND.items():
                literal(found[key], f"backend {key}", value)
        elif kind == "required_providers":
            require(not block_labels, "required_providers takes no labels")
            found, nested = split(children)
            require(not nested and set(found) == {"google"}, "only the google provider may be required")
            require(found["google"][0] == "object", "google requirement must be an object")
            entries = found["google"][1]
            require(sorted(key for key, _ in entries) == ["source", "version"],
                    "google requirement takes only source and version")
            values = dict(entries)
            literal(values["source"], "google source", "hashicorp/google")
            literal(values["version"], "google version", PROVIDER_CONSTRAINT)
        else:
            raise ValueError(f"terraform block is not allowed: {kind}")
    require(len(kinds) == len(set(kinds)), "duplicate terraform block")


def check_provider(labels, body):
    require(labels == ["google"], "only the google provider configuration is allowed")
    attributes, blocks = split(body)
    require(not blocks, "provider block may not nest blocks")
    allow_keys(attributes, {"project"}, "provider")
    require("project" in attributes, "provider must set project")
    literal(attributes["project"], "provider project", PROJECT)


def check_import(labels, body):
    require(not labels, "import block takes no labels")
    attributes, blocks = split(body)
    require(not blocks, "import block may not nest blocks")
    allow_keys(attributes, {"to", "id"}, "import")
    require(set(attributes) == {"to", "id"}, "import must set to and id")
    require(attributes["to"][0] == "ref", "import to must reference a managed resource")
    address = ".".join(attributes["to"][1])
    require(address in IMPORTS, f"import target is not allowed: {address}")
    literal(attributes["id"], "import id", IMPORTS[address])


def check_resource(labels, body):
    require(len(labels) == 2, "resource block takes a type and a name")
    kind, name = labels
    require(kind in RESOURCES, f"resource type is not allowed: {kind}")
    require(re.fullmatch(r"[A-Za-z_][A-Za-z0-9_-]*", name) is not None, f"resource name is malformed: {name}")
    attributes, blocks = split(body)
    allow_keys(attributes, set(RESOURCES[kind]), kind)
    require(set(attributes) == set(RESOURCES[kind]), f"{kind} must set every required argument")
    for key, rule in RESOURCES[kind].items():
        check_shape(attributes[key], rule, f"{kind} {key}")
    for block_kind, block_labels, children in blocks:
        require(block_kind == "lifecycle" and not block_labels, f"resource block is not allowed: {block_kind}")
        found, nested = split(children)
        require(not nested, "lifecycle block may not nest blocks")
        allow_keys(found, set(LIFECYCLE), "lifecycle")
        for key, expression in found.items():
            check_shape(expression, LIFECYCLE[key], f"lifecycle {key}")


TOP_LEVEL = {"terraform": check_terraform, "provider": check_provider, "import": check_import,
             "resource": check_resource}


def check_configuration(path):
    for item in Parser(tokenize(path.read_text(encoding="utf-8"))).body(False):
        require(item[0] == "block", "top-level argument is not allowed")
        _, kind, labels, body = item
        require(kind in TOP_LEVEL, f"block type is not allowed: {kind}")
        TOP_LEVEL[kind](labels, body)


def check_lock(path):
    tree = Parser(tokenize(path.read_text(encoding="utf-8"))).body(False)
    require(len(tree) == 1 and tree[0][0] == "block" and tree[0][1] == "provider",
            "lock file must hold exactly one provider block")
    _, _, labels, body = tree[0]
    require(labels == [PROVIDER_ADDRESS], "lock file provider is not allowed")
    attributes, blocks = split(body)
    require(not blocks, "lock file provider may not nest blocks")
    allow_keys(attributes, {"version", "constraints", "hashes"}, "lock file")
    literal(attributes.get("version", ("none", "")), "lock file version", PROVIDER_VERSION)
    literal(attributes.get("constraints", ("none", "")), "lock file constraints", PROVIDER_CONSTRAINT)


def check_root(root):
    names = sorted(entry.name for entry in root.iterdir())
    for name in names:
        require(not any(fnmatch.fnmatch(name, pattern) for pattern in FORBIDDEN_FILES),
                f"file is not allowed in the Terraform root: {name}")
    configs = [root / name for name in names if name.endswith(".tf")]
    require(configs, "no Terraform configuration found")
    for path in configs:
        try:
            check_configuration(path)
        except ValueError as exc:
            raise ValueError(f"{path.name}: {exc}") from None
    try:
        check_lock(root / ".terraform.lock.hcl")
    except ValueError as exc:
        raise ValueError(f".terraform.lock.hcl: {exc}") from None
    return configs


def main():
    if len(sys.argv) != 2:
        print("usage: check-source.py TERRAFORM_ROOT", file=sys.stderr)
        return 2
    try:
        configs = check_root(Path(sys.argv[1]))
    except (OSError, ValueError) as exc:
        print(f"Terraform source rejected: {exc}", file=sys.stderr)
        return 1
    print(f"Terraform source accepted: {len(configs)} configuration files")
    return 0


if __name__ == "__main__":
    sys.exit(main())
