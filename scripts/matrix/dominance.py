#!/usr/bin/env python3
"""Compare a ptrace proof with an overlay proof from the same fixture tree."""

import argparse
import json
import os
from pathlib import Path
import sys
import unicodedata


OVERLAY_TRACERS = {"overlay-nfs", "overlay-fuse", "overlay-smb"}

# Each allowance is (case, ptrace reason, explanation of overlay replayability).
UNPLANNABLE_ALLOWLIST = ()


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


class Tracked:
    """Classify paths against the checkout's pre-recording Git index."""

    def __init__(self, snapshot):
        if not isinstance(snapshot, dict) or not isinstance(snapshot.get("git"), bool):
            raise ValueError("invalid tracked index snapshot")
        self.git = snapshot["git"]
        self.folds = bool(snapshot.get("folds"))
        self.files = {self._key(path) for path in snapshot.get("files", [])}
        self.nested = {self._key(path) for path in snapshot.get("nested", [])}
        self.dirs = {""}
        for path in self.files:
            parts = path.split("/")
            self.dirs.update("/".join(parts[:index]) for index in range(1, len(parts)))

    def _key(self, path):
        if not isinstance(path, str):
            raise ValueError("invalid tracked path")
        return unicodedata.normalize("NFD", path).casefold() if self.folds else path

    def scope(self, path, checkout):
        if any(part.casefold() == ".git" for part in path.relative_to(checkout).parts):
            return "git"
        if not self.git:
            return "all"
        key = self._key(path.relative_to(checkout).as_posix())
        if key == ".":
            key = ""
        if any(key == nested or key.startswith(nested + "/") for nested in self.nested):
            return "nested"
        return "tracked" if key in self.files or key in self.dirs else "untracked"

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
    return [violation]


def assess(trace, overlay, roots, checkout, trace_checkout=None, *, case=None,
           trace_tracked=None, overlay_tracked=None):
    """Compare recorded paths under the index state captured with each proof."""
    checkout = _path(checkout, Path.cwd())
    trace_checkout = _path(trace_checkout or checkout, Path.cwd())
    roots = [_path(root, Path.cwd()) for root in roots]
    if not roots:
        raise ValueError("at least one overlay root is required")
    if (trace_tracked is None) != (overlay_tracked is None):
        raise ValueError("both tracked snapshots are required")
    if trace_tracked is not None:
        for snapshot, expected_root in ((trace_tracked, trace_checkout), (overlay_tracked, checkout)):
            if not isinstance(snapshot, dict) or snapshot.get("version") != 1 or snapshot.get("root") != str(expected_root):
                raise ValueError("tracked snapshot version or checkout root is invalid")
        if ({key: value for key, value in trace_tracked.items() if key != "root"} !=
                {key: value for key, value in overlay_tracked.items() if key != "root"}):
            raise ValueError("tracked index snapshots differ")
    tracked = Tracked(trace_tracked or {"git": False})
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
    result = {"violations": unplannable_parity(trace, overlay, case),
              "compared": 0, "untracked": [], "listings": []}
    for path, identities in sorted(trace_inputs.items(), key=lambda item: str(item[0])):
        if not _under(path, checkout) or not any(_under(path, root) for root in roots):
            continue
        if any(_under(path, root) for root in excluded):
            continue
        scope = tracked.scope(path, checkout)
        for identity in sorted(identities):
            observed = inputs.get(path, set())
            details = {"path": str(path), "key": path.relative_to(checkout).as_posix(),
                       "scope": scope, "tracer_id": identity,
                       "overlay": {"inputs": sorted(observed), "priors": sorted(priors.get(path, set())),
                                   "outputs": sorted(outputs.get(path, set()))},
                       "tried": ["D1", "D2", "D3"]}
            if scope in {"untracked", "git"}:
                held = ("excluded" if scope == "git" else
                        "input" if "a" in observed else
                        "ancestor" if _absent_ancestor(path, inputs, roots) else
                        "prior" if "a" in priors.get(path, set()) else None)
                result["untracked"].append({**details, "held": held})
                if scope == "untracked" and held is None:
                    result["violations"].append({**details, "kind": "untracked-not-held"})
                continue
            result["compared"] += 1
            if scope == "tracked" and identity.startswith("dl:"):
                overlay_listings = sorted(item for item in observed if item.startswith("dl:"))
                if overlay_listings:
                    result["listings"].append({**details, "overlay_ids": overlay_listings,
                                               "note": "listing on both sides; ids not comparable"})
                    continue
            comparisons = {candidate: _comparison(candidate, identity) for candidate in observed}
            differing = sorted(candidate for candidate, outcome in comparisons.items() if outcome == "differs")
            if differing:
                for overlay_id in differing:
                    result["violations"].append({**details, "kind": "differs", "overlay_id": overlay_id,
                                                 "tried": ["D1"]})
                continue
            if "match" in comparisons.values():
                continue
            if identity == "a" and _absent_ancestor(path, inputs, roots):
                continue
            if identity in priors.get(path, set()) and (
                identity in outputs.get(path, set()) or identity in observed
            ):
                continue
            result["violations"].append({**details, "kind": "missing-or-weaker"})
    return result


def compare(trace, overlay, roots, checkout, trace_checkout=None, *, case=None,
            trace_tracked=None, overlay_tracked=None):
    return assess(trace, overlay, roots, checkout, trace_checkout, case=case,
                  trace_tracked=trace_tracked, overlay_tracked=overlay_tracked)["violations"]

def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("trace", help="ptrace proof collection")
    parser.add_argument("overlay", help="overlay proof collection")
    parser.add_argument("--checkout", required=True, help="overlay checkout root")
    parser.add_argument("--trace-checkout", help="tracer checkout root, if different")
    parser.add_argument("--root", action="append", required=True, help="overlay root; repeat for each root")
    parser.add_argument("--case", help="case name for explained unplannable allowances")
    parser.add_argument("--trace-tracked", type=Path)
    parser.add_argument("--overlay-tracked", type=Path)
    parser.add_argument("--details", action="store_true")
    args = parser.parse_args(argv)
    try:
        trace_tracked = json.loads(args.trace_tracked.read_text()) if args.trace_tracked else None
        overlay_tracked = json.loads(args.overlay_tracked.read_text()) if args.overlay_tracked else None
        result = assess(read_proof(args.trace), read_proof(args.overlay), args.root,
                        args.checkout, args.trace_checkout, case=args.case,
                        trace_tracked=trace_tracked, overlay_tracked=overlay_tracked)
    except (OSError, ValueError, TypeError) as error:
        print(f"dominance: {error}", file=sys.stderr)
        return 2
    print(json.dumps(result if args.details else result["violations"], indent=2, sort_keys=True))
    return 1 if result["violations"] else 0


if __name__ == "__main__":
    sys.exit(main())
