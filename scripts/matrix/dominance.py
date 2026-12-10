#!/usr/bin/env python3
"""Compare a ptrace proof with an overlay proof from the same fixture tree."""

import argparse
import json
import os
from pathlib import Path
import sys


OVERLAY_TRACERS = {"overlay-nfs", "overlay-fuse", "overlay-smb"}

# Each allowance is (case, ptrace reason, explanation of overlay replayability).
UNPLANNABLE_ALLOWLIST = ()
EXPECTED_UNPLANNABLE_FIX = {
    "dir-rename": "https://github.com/jwaldrip/stoop/pull/309",
    "rmdir-nonempty": "https://github.com/jwaldrip/stoop/pull/309",
}


def read_proof(path):
    """Read exactly one proof from a fresh stoop store collection."""
    with open(path, encoding="utf-8") as source:
        collection = json.load(source)
    if not isinstance(collection, dict) or not isinstance(collection.get("proofs"), list):
        raise ValueError(f"{path}: expected a proof collection")
    if len(collection["proofs"]) != 1 or not isinstance(collection["proofs"][0], dict):
        raise ValueError(f"{path}: expected exactly one proof in collection")
    return collection["proofs"][0]


def _path(path, checkout):
    path = Path(path)
    if not path.is_absolute():
        path = checkout / path
    return Path(os.path.abspath(os.path.normpath(path)))


def _under(path, root):
    return path == root or root in path.parents


def _entries(proof, field, checkout, target_checkout=None):
    entries = proof.get(field)
    if entries is None and field != "inputs":
        return {}
    if not isinstance(entries, list):
        raise ValueError(f"proof {field} must be a list")
    result = {}
    for entry in entries:
        if (not isinstance(entry, dict) or not isinstance(entry.get("path"), str)
                or not isinstance(entry.get("id"), str)):
            raise ValueError(f"proof {field} contains an invalid path or id")
        path = _path(entry["path"], checkout)
        if target_checkout is not None and _under(path, checkout):
            path = target_checkout / path.relative_to(checkout)
        result.setdefault(path, set()).add(entry["id"])
    return result


def _class(identity):
    if identity == "a":
        return 0
    if identity in {"d", "fk", "xk"}:
        return 1
    if identity.startswith("dl:"):
        return 2
    if identity.startswith(("f:", "x:", "l:")):
        return 3
    return None


def _comparison(overlay_id, trace_id):
    trace_class = _class(trace_id)
    overlay_class = _class(overlay_id)
    if trace_class is None or overlay_class is None or overlay_class < trace_class:
        return "missing-or-weaker"
    if overlay_class == trace_class:
        return "match" if overlay_id == trace_id else "differs"
    compatible = (
        (trace_id == "fk" and overlay_id.startswith("f:"))
        or (trace_id == "xk" and overlay_id.startswith("x:"))
        or (trace_id == "d" and overlay_id.startswith("dl:"))
    )
    return "match" if compatible else "differs"


def _absent_ancestor(path, inputs, roots):
    parent = path.parent
    while parent != path and any(_under(parent, root) for root in roots):
        if "a" in inputs.get(parent, set()):
            return True
        path, parent = parent, parent.parent
    return False


def unplannable_parity(trace, overlay, case):
    trace_reasons = trace.get("unplannable", [])
    overlay_reasons = overlay.get("unplannable", [])
    if (not isinstance(trace_reasons, list) or not isinstance(overlay_reasons, list)
            or any(not isinstance(reason, str) for reason in trace_reasons + overlay_reasons)):
        raise ValueError("proof unplannable reasons must be a list of strings")
    allowed = set()
    for entry_case, reason, explanation in UNPLANNABLE_ALLOWLIST:
        if not all(isinstance(value, str) and value.strip() for value in (entry_case, reason, explanation)):
            raise ValueError("unplannable allowance needs a case, reason and replayability explanation")
        if case == entry_case:
            allowed.add(reason)
    missing = [reason for reason in trace_reasons if reason not in allowed]
    if not missing or overlay_reasons:
        return []
    violation = {"kind": "unplannable-parity", "case": case, "tracer_unplannable": trace_reasons,
                 "overlay_unplannable": overlay_reasons, "unexplained_reasons": missing}
    if case in EXPECTED_UNPLANNABLE_FIX:
        violation["expected_failure"] = {"fix_pr": EXPECTED_UNPLANNABLE_FIX[case]}
    return [violation]


def compare(trace, overlay, roots, checkout, trace_checkout=None, *, case=None):
    """Return input dominance and unplannable-parity violations.

    Relative proof paths are rooted at the checkout, as in stoop's proof store.
    When fixture trees were recorded at different paths, trace_checkout identifies
    the tracer's checkout and its paths are translated to the overlay checkout.
    """
    checkout = _path(checkout, Path.cwd())
    trace_checkout = _path(trace_checkout or checkout, Path.cwd())
    roots = [_path(root, Path.cwd()) for root in roots]
    if not roots:
        raise ValueError("at least one overlay root is required")
    if trace.get("argv") != overlay.get("argv") or not isinstance(trace.get("argv"), list):
        raise ValueError("proofs have different or missing commands")
    if trace.get("cwd") != overlay.get("cwd"):
        raise ValueError("proofs have different working directories")
    if (trace.get("provenance") or {}).get("tracer") != "ptrace-seccomp":
        raise ValueError("tracer proof was not recorded by ptrace-seccomp")
    provenance = overlay.get("provenance") or {}
    if provenance.get("tracer") not in OVERLAY_TRACERS or provenance.get("contract") != 2:
        raise ValueError("overlay proof needs an overlay tracer and contract 2")

    trace_inputs = _entries(trace, "inputs", trace_checkout, checkout)
    inputs = _entries(overlay, "inputs", checkout)
    priors = _entries(overlay, "priors", checkout)
    outputs = _entries(overlay, "outputs", checkout)
    excluded = [Path("/proc"), Path("/sys"), Path("/dev")]
    violations = unplannable_parity(trace, overlay, case)
    for path, identities in sorted(trace_inputs.items(), key=lambda item: str(item[0])):
        if not any(_under(path, root) for root in roots):
            continue
        if any(_under(path, root) for root in excluded):
            continue
        for identity in sorted(identities):
            observed = inputs.get(path, set())
            comparisons = {candidate: _comparison(candidate, identity) for candidate in observed}
            differing = sorted(candidate for candidate, result in comparisons.items() if result == "differs")
            details = {
                "path": str(path),
                "tracer_id": identity,
                "overlay": {
                    "inputs": sorted(observed),
                    "priors": sorted(priors.get(path, set())),
                    "outputs": sorted(outputs.get(path, set())),
                },
                "tried": ["D1", "D2", "D3"],
            }
            if differing:
                for overlay_id in differing:
                    violations.append({**details, "kind": "differs", "overlay_id": overlay_id, "tried": ["D1"]})
                continue
            if "match" in comparisons.values():
                continue
            if identity == "a" and _absent_ancestor(path, inputs, roots):
                continue
            if identity in priors.get(path, set()) and (
                identity in outputs.get(path, set()) or identity in observed
            ):
                continue
            violations.append({**details, "kind": "missing-or-weaker"})
    return violations


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("trace", help="ptrace proof collection")
    parser.add_argument("overlay", help="overlay proof collection")
    parser.add_argument("--checkout", required=True, help="overlay checkout root")
    parser.add_argument("--trace-checkout", help="tracer checkout root, if different")
    parser.add_argument("--root", action="append", required=True, help="overlay root; repeat for each root")
    parser.add_argument("--case", help="case name for explained unplannable allowances")
    args = parser.parse_args(argv)
    try:
        violations = compare(read_proof(args.trace), read_proof(args.overlay), args.root,
                             args.checkout, args.trace_checkout, case=args.case)
    except (OSError, ValueError, TypeError) as error:
        print(f"dominance: {error}", file=sys.stderr)
        return 2
    print(json.dumps(violations, indent=2, sort_keys=True))
    return 1 if violations else 0


if __name__ == "__main__":
    sys.exit(main())
