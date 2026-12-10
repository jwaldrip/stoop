#!/usr/bin/env python3
"""Measure the corpus under the CI sandbox without changing its privilege model."""

import argparse
import json
import os
from pathlib import Path
import subprocess
import sys

import cache
import hang
import dominance
import fixtures
import linux

EXTRA_WORKLOADS = ("npm-cache-in-checkout",)


def workloads():
    return fixtures.WORKLOADS + EXTRA_WORKLOADS


def _write(path, value):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(value, indent=2, sort_keys=True) + "\n", encoding="utf-8")


def userns_restriction():
    try:
        return Path("/proc/sys/kernel/apparmor_restrict_unprivileged_userns").read_text().strip()
    except OSError:
        return None


def phase(binary, seed, work, runner, name, watch=None):
    evidence = work / "evidence"
    evidence.mkdir(parents=True, exist_ok=False)
    restriction = userns_restriction()
    results = {"runner": runner, "phase": name, "apparmor_userns": restriction,
               "rows": [], "dominance": [], "failures": []}
    if name == "lifted" and restriction != "0":
        results["failures"].append(f"lifted: unprivileged-userns restriction is {restriction!r}, expected 0")
    env = linux.environment(binary)
    env["CARGO_TARGET_DIR"] = os.environ["MATRIX_CARGO_TARGET"]
    executor = watch or linux.execute
    if watch is not None:
        control_root = (work / "work" / "hang-control").resolve()
        control_root.mkdir(parents=True, exist_ok=True)
        (control_root / "input.txt").write_text("control\n", encoding="utf-8")
        control = watch([str(binary), "run", "--root", str(control_root), "--store", str(evidence / "stores" / "hang-control"),
                         "--key", "control", "--observer", "overlay", "--", "sleep", "3600"],
                        control_root, env, evidence / "logs" / "hang-control", timeout=30)
        problems = []
        detail = getattr(control, "hang", None)
        if detail is None:
            problems.append("the control command was not held by the limit")
        else:
            capture = detail.get("capture", {})
            capture_dir = evidence / detail["capture_dir"]
            tree = json.loads((capture_dir / "tree.json").read_text(encoding="utf-8")) if (capture_dir / "tree.json").exists() else []
            tasks = json.loads((capture_dir / "tasks.json").read_text(encoding="utf-8")) if (capture_dir / "tasks.json").exists() else []
            if capture.get("status") != "complete":
                problems.append(f"capture {capture.get('status')}: {capture.get('missing')}")
            if not any(str(item.get("comm", "")).startswith("stoop") for item in tree):
                problems.append("no stoop process in the captured tree")
            if not any(item.get("kind") == "stack" and item.get("exit") == 0 and str(item.get("output", "")).strip() for item in tasks):
                problems.append("no readable stoop task stack")
            if detail.get("remaining"):
                problems.append(f"processes left after kill: {detail['remaining']}")
        results["hang_control"] = {"hang": detail is not None, "problems": problems}
        results["failures"].extend(f"hang-control {name}: {problem}" for problem in problems)
    for workload in workloads():
        root = (work / "work" / workload).resolve()
        row = {"phase": name, "workload": workload}
        results["rows"].append(row)
        proofs = {}
        for observer in ("ptrace", "overlay"):
            workload_cache = None
            try:
                fingerprint = fixtures.restore(seed, root, workload)
                workload_cache = cache.WorkloadCache(seed, root, workload, env)
                run_env = workload_cache.env
                if workload == "cargo":
                    clean = executor(["cargo", "clean", "--release", "-p", "stoop"], root, run_env,
                                     evidence / "logs" / f"{workload}-{observer}-clean.log")
                    if getattr(clean, "hang", None):
                        row[observer] = {"hang": clean.hang}
                        results["failures"].append(f"{name} {workload} {observer}: HANG clean; capture {clean.hang['capture_dir']}")
                        continue
                    if clean[0]:
                        raise RuntimeError(f"cargo clean failed: {clean[1]}")
                store = evidence / "stores" / f"{workload}-{observer}"
                log = evidence / "logs" / f"{workload}-{observer}"
                run, proof, path = linux.observed(binary, observer, [sys.executable, ".matrix-workload.py", workload],
                                                   root, run_env, store, log, observer,
                                                   "auto" if observer == "overlay" else None, run=executor,
                                                   workload_cache=workload_cache)
                provenance = (proof or {}).get("provenance") or {}
                tracer = provenance.get("tracer")
                item = {**run, "fixture_sha256": fingerprint, "tracer": tracer,
                        "contract": provenance.get("contract"),
                        "unplannable": (proof or {}).get("unplannable"),
                        "proof": str(path.relative_to(evidence)) if path else None}
                row[observer] = item
                if run.get("hang"):
                    detail = run["hang"]
                    results["failures"].append(f"{name} {workload} {observer}: HANG {detail['stage']}; capture {detail['capture_dir']}")
                    if proof is not None:
                        proofs[observer] = (proof, path, linux.roots_for(root), run.get("tracked_snapshot"))
                    continue
                if run["record_exit"] != 0 or run["skip_exit"] != 0 or not run["command_ran"]:
                    results["failures"].append(f"{name} {workload} {observer}: command failed; see {log.name} logs")
                classification = linux.nested_refusal(workload, observer, run["reason"]) if proof is None else None
                if classification:
                    item["classification"] = classification
                    continue
                if observer == "ptrace":
                    if proof is None or tracer != "ptrace-seccomp" or not run["skipped"]:
                        results["failures"].append(f"{name} {workload} ptrace: no valid record and skip; {run['reason']}")
                elif name == "stock":
                    if proof is None and not any("not traced" in reason for reason in run["reason"]):
                        results["failures"].append(f"{name} {workload} overlay: no proof or visible fallback reason")
                    elif proof is not None and (linux.TIERS.get(run["tier"]) is None
                                                or tracer != linux.TIERS[run["tier"]]
                                                or provenance.get("contract") != 2 or not run["skipped"]):
                        results["failures"].append(f"{name} {workload} overlay: invalid record or replay")
                elif (proof is None or tracer != linux.TIERS["fuse-userns"] or provenance.get("contract") != 2
                      or run["tier"] != "fuse-userns" or not run["skipped"]):
                    results["failures"].append(f"{name} {workload} overlay: expected fuse-userns record and skip; {run['reason']}")
                if observer == "overlay" and proof is not None and workload in {"nested", "nested_overlay"}:
                    control = linux.nested_outer_control(binary, root, run_env, store, log, "auto", proof, workload,
                                                         run=executor)
                    item["outer_control"] = control
                    if control.get("hang"):
                        detail = control["hang"]
                        results["failures"].append(f"{name} {workload} overlay: HANG {detail['stage']}; capture {detail['capture_dir']}")
                        continue
                    if not all(control[key] for key in ("read_recorded", "write_recorded",
                                                        "input_change_reran", "output_reflects_change")):
                        results["failures"].append(f"{name} {workload} overlay: nested outer control failed: {control}")
                if proof is not None:
                    proofs[observer] = (proof, path, linux.roots_for(root), run.get("tracked_snapshot"))
            except (OSError, RuntimeError, ValueError, subprocess.SubprocessError) as error:
                row[observer] = {"error": str(error)}
                results["failures"].append(f"{name} {workload} {observer}: {error}")
            finally:
                if workload_cache is not None:
                    workload_cache.close()
        if name == "lifted" and "ptrace" in proofs and "overlay" in proofs:
            tracer, tracer_path, _, trace_tracked = proofs["ptrace"]
            overlay, overlay_path, roots, overlay_tracked = proofs["overlay"]
            try:
                comparison = dominance.assess(tracer, overlay, roots, root, case=workload,
                                              trace_tracked=trace_tracked, overlay_tracked=overlay_tracked)
                results["dominance"].append({"name": f"sandbox {name} / {workload}", **comparison,
                                             "cache_state": cache.comparison(row["ptrace"].get("cache_state"),
                                                                             row["overlay"].get("cache_state")),
                                             "tracer_allow_network": row["ptrace"].get("tracer_allow_network", False),
                                             "trace_proof": str(tracer_path.relative_to(evidence)),
                                             "overlay_proof": str(overlay_path.relative_to(evidence))})
                row["dominance_violations"] = len(comparison["violations"])
            except (ValueError, TypeError) as error:
                results["failures"].append(f"{name} {workload}: cannot compare proofs: {error}")
    _write(work / "sandbox-" / f"{name}.json", results)
    return results


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("operation", choices=("prepare", "phase", "merge", "failure", "watch"))
    parser.add_argument("--binary", type=Path)
    parser.add_argument("--seed", type=Path)
    parser.add_argument("--work", type=Path, required=True)
    parser.add_argument("--runner", required=True)
    parser.add_argument("--phase", choices=("stock", "lifted"))
    parser.add_argument("--reason")
    parser.add_argument("--watch", type=Path)
    parser.add_argument("--parent", type=int)
    args = parser.parse_args()
    try:
        if args.operation == "prepare":
            if args.seed is None:
                raise ValueError("prepare needs a seed path")
            fixtures.prepare(Path(os.environ["GITHUB_WORKSPACE"]), args.seed, workloads())
        elif args.operation == "phase":
            if args.binary is None or args.seed is None or args.phase is None or args.watch is None:
                raise ValueError("phase needs binary, seed, phase and host watcher")
            watch = hang.Watched(args.watch, args.work / "evidence")
            phase(args.binary.resolve(), args.seed, args.work, args.runner, args.phase, watch)
        elif args.operation == "watch":
            if args.parent is None:
                raise ValueError("watch needs parent pid")
            hang.serve(args.work, args.parent)
        elif args.operation == "failure":
            if args.phase is None or not args.reason:
                raise ValueError("failure needs phase and reason")
            _write(args.work / "sandbox-" / f"{args.phase}.json", {"runner": args.runner, "phase": args.phase,
                   "rows": [], "dominance": [], "failures": [f"{args.phase}: not run: {args.reason}"]})
        else:
            phases = []
            for name in ("stock", "lifted"):
                path = args.work / name / "sandbox-" / f"{name}.json"
                if path.is_file():
                    phases.append(json.loads(path.read_text(encoding="utf-8")))
                else:
                    phases.append({"runner": args.runner, "phase": name, "rows": [], "dominance": [],
                                   "failures": [f"{name}: not run: missing phase result"]})
            _write(args.work / "sandbox.json", {"runner": args.runner, "phases": phases})
    except (KeyError, OSError, RuntimeError, ValueError, subprocess.SubprocessError) as error:
        print(f"sandbox matrix: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
