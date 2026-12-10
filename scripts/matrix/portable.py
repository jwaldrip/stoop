#!/usr/bin/env python3
"""Prepare and collect the macOS and Windows Actions step measurements."""

import argparse
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys

import dominance
import fixtures
import linux


BASE = Path(os.environ.get("RUNNER_TEMP", ".")) / "matrix-portable"


def _results(runner):
    return {"runner": runner, "sha": os.environ.get("GITHUB_SHA"), "measurements": {},
            "startup": {}, "checks": {name: [] for name in ("dominance", "reuse", "file_command", "teardown")},
            "observations": {}, "failures": [], "repeat": os.environ.get("MATRIX_REPEAT", "1"),
            "job_name": os.environ.get("MATRIX_JOB_NAME", "")}


def _save(result):
    evidence = BASE / "evidence"
    evidence.mkdir(parents=True, exist_ok=True)
    (evidence / "results.json").write_text(json.dumps(result, indent=2, sort_keys=True) + "\n", encoding="utf-8")


def mount_snapshot():
    command = ["mount"] if sys.platform == "darwin" else ["net", "use"]
    process = subprocess.run(command, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                             text=True, errors="replace")
    if process.returncode:
        raise RuntimeError(f"cannot inspect mounts: {process.stdout}")
    if sys.platform == "darwin":
        return sorted(line for line in process.stdout.splitlines() if "matrix-portable" in line)
    return sorted(line for line in process.stdout.splitlines() if "\\\\127." in line)


def prepare(runner):
    result = _results(runner)
    _save(result)
    try:
        for name in ("stores", "inner", "file-command-store"):
            if (BASE / name).exists():
                raise RuntimeError(f"recording store already exists: {BASE / name}")
        seed = BASE / "seed"
        fixtures.prepare(Path(os.environ["GITHUB_WORKSPACE"]), seed)
        modes = ("native", "dtrace", "overlay") if sys.platform == "darwin" else ("native", "overlay")
        for mode in modes:
            shutil.copytree(seed / ".matrix-cache-seeds" / "npm", BASE / "caches" / mode / "npm")
            (BASE / "caches" / mode / "tmp").mkdir()
            for name in fixtures.WORKLOADS:
                fixtures.restore(seed, BASE / "cases" / mode / name, name)
        (BASE / "startup").mkdir(parents=True, exist_ok=True)
        (BASE / "file-command-root").mkdir(parents=True, exist_ok=True)
        (BASE / "mounts-before.json").write_text(json.dumps(mount_snapshot()), encoding="utf-8")
    except (OSError, RuntimeError, ValueError, subprocess.SubprocessError) as error:
        result["infrastructure_error"] = str(error)
        result["failures"].append(f"fixture preparation failed: {error}")
        _save(result)
        raise


def run_step(observer, workload, phase):
    root = BASE / "cases" / observer / workload
    store = BASE / "stores" / (observer + "-" + workload)
    marker = BASE / "markers" / (observer + "-" + workload)
    env = os.environ.copy()
    env["MATRIX_MARKER"] = str(marker)
    env["MATRIX_OBSERVER"] = "auto" if observer == "native" else observer
    env["MATRIX_INNER_STORE"] = str(BASE / "inner" / (observer + "-" + workload))
    argv = [sys.executable, ".matrix-workload.py", workload]
    if observer != "native":
        argv = [env["MATRIX_BINARY"], "run", "--root", str(root), "--store", str(store),
                "--key", "portable", "--observer", observer, "--", *argv]
    process = subprocess.run(argv, cwd=root, env=env, stdout=subprocess.PIPE,
                             stderr=subprocess.STDOUT, text=True, errors="replace")
    logs = BASE / "evidence" / "logs"
    logs.mkdir(parents=True, exist_ok=True)
    (logs / f"{observer}-{workload}-{phase}.log").write_text(process.stdout, encoding="utf-8")
    print(process.stdout, end="", flush=True)
    return process.returncode


def _proofs(store, destination):
    directory = store / "proofs"
    paths = sorted(directory.glob("*.json")) if directory.is_dir() else []
    if len(paths) != 1:
        return None, None
    destination.mkdir(parents=True, exist_ok=True)
    copy = destination / paths[0].name
    shutil.copy2(paths[0], copy)
    return dominance.read_proof(copy), copy


def collect(runner, steps):
    result = _results(runner)
    original = BASE / "evidence" / "results.json"
    if original.exists():
        earlier = json.loads(original.read_text(encoding="utf-8"))
        if earlier.get("infrastructure_error"):
            return earlier
    evidence = BASE / "evidence"
    modes = ("native", "dtrace", "overlay") if sys.platform == "darwin" else ("native", "overlay")
    dtrace = steps.get("dtrace_probe", {}).get("outputs", {}).get("available") == "true"
    refusal_path = evidence / "refusal.json"
    unsupported = runner == "windows-2022"
    refused = False
    if unsupported:
        if refusal_path.is_file():
            observation = json.loads(refusal_path.read_text(encoding="utf-8"))
            result["observations"]["windows-unsupported"] = observation
            refused = (observation.get("passed") is True
                       and windows_refusal_matches(observation.get("exit"), observation.get("output", ""),
                                                   observation.get("proof")))
        if not refused:
            result["failures"].append("Windows unsupported-build behavior did not match the slice X baseline")
    for workload in fixtures.WORKLOADS:
        row = {}
        result["measurements"][workload] = row
        for mode in modes:
            if mode == "dtrace" and not dtrace:
                continue
            label = "nfs" if mode == "overlay" and sys.platform == "darwin" else "smb" if mode == "overlay" else mode
            store = BASE / "stores" / (mode + "-" + workload)
            marker = BASE / "markers" / (mode + "-" + workload)
            count = len(marker.read_text(encoding="utf-8").splitlines()) if marker.exists() else 0
            step_workload = workload.replace("-", "_")
            record_id, skip_id = f"{mode}_{step_workload}_record", f"{mode}_{step_workload}_skip"
            first = steps.get(record_id, {}).get("outcome", "missing")
            second = steps.get(skip_id, {}).get("outcome", "missing")
            item = {"requested_observer": mode, "requested_tier": label if mode == "overlay" else None,
                    "records": [], "record": None, "skip": None,
                    "step_names": {"record": f"{mode} {workload} record", "skip": f"{mode} {workload} skip"},
                    "outcomes": {"record": first, "skip": second}, "execution_count": count}
            row[label] = item
            if refused and mode == "overlay":
                item["reason"] = "overlay unavailable on this Windows build; see windows-unsupported observation"
                continue
            if mode != "native":
                pair_path = evidence / "pairs" / (mode + "-" + workload + ".json")
                if pair_path.is_file():
                    pair = json.loads(pair_path.read_text(encoding="utf-8"))
                    item["paired_seconds"] = {phase: pair[phase]["seconds"] for phase in ("record", "skip")}
                    item["paired_same_step"] = True
                    if pair["record"]["exit"] or pair["skip"]["exit"] or not pair["skip"]["skipped"]:
                        result["failures"].append(f"{workload} {label}: same-step record/replay did not both succeed and skip")
                else:
                    result["failures"].append(f"{workload} {label}: same-step pair was not measured")
            expected_executions = 2 if mode == "native" else 1
            if first != "success" or second != "success" or count != expected_executions:
                result["failures"].append(f"{workload} {label}: outcomes {first}/{second}, executions {count}; expected {expected_executions}")
            if mode == "native":
                continue
            try:
                proof, path = _proofs(store, evidence / "proofs" / mode / workload)
                if proof is None:
                    result["failures"].append(f"{workload} {label}: no unique proof in {store}")
                    continue
                provenance = proof.get("provenance") or {}
                tracer = provenance.get("tracer")
                expected = "dtrace" if mode == "dtrace" else "overlay-nfs" if label == "nfs" else "overlay-smb"
                if tracer != expected:
                    result["failures"].append(f"{workload} {label}: tracer {tracer!r}, expected {expected}")
                root = BASE / "cases" / mode / workload
                count_inputs = linux.root_count(proof, root, linux.roots_for(root))
                item["records"].append({"tracer": tracer, "tier": label if mode == "overlay" else None,
                                        "contract": provenance.get("contract"), "input_count": count_inputs,
                                        "unplannable": proof.get("unplannable", []),
                                        "duration_ms": proof.get("duration_ms"),
                                        "proof": str(path.relative_to(evidence))})
            except (OSError, ValueError, TypeError) as error:
                result["failures"].append(f"{workload} {label}: invalid proof: {error}")
    if not refused:
        first = steps.get("file_command_first", {})
        second = steps.get("file_command_second", {})
        marker = BASE / "file-command-marker"
        count = len(marker.read_text(encoding="utf-8").splitlines()) if marker.exists() else 0
        proof_dir = BASE / "file-command-store" / "proofs"
        proof_exists = proof_dir.is_dir() and any(proof_dir.glob("*.json"))
        file_passed = (first.get("outcome") == second.get("outcome") == "success"
                       and first.get("outputs", {}).get("matrix") == "seen"
                       and second.get("outputs", {}).get("matrix") == "seen"
                       and count == 2 and not proof_exists)
        result["checks"]["file_command"].append({
            "name": "dynamic output", "passed": file_passed,
            "detail": f"executions={count}; proof={proof_exists}; outputs={first.get('outputs')}/{second.get('outputs')}",
        })
    try:
        before = set(json.loads((BASE / "mounts-before.json").read_text(encoding="utf-8")))
        remaining = sorted(set(mount_snapshot()) - before)
        result["checks"]["teardown"].append({"name": "normal exit mount cleanup", "passed": not remaining,
                                               "detail": "\n".join(remaining)})
    except (OSError, RuntimeError, ValueError) as error:
        result["checks"]["teardown"].append({"name": "normal exit mount cleanup", "passed": False,
                                               "detail": str(error)})
    _save(result)
    return result


def windows_refusal_matches(status, output, proof):
    # Slice X changes this to require the command to run and return exit 7.
    return status == 2 and "26100" in output and "REFUSAL_COMMAND_RAN" not in output and proof is False


def refusal(binary):
    root = BASE / "refusal"
    root.mkdir(parents=True, exist_ok=True)
    store = BASE / "refusal-store"
    command = [str(binary), "run", "--root", str(root), "--store", str(store), "--key", "refusal",
               "--observer", "overlay", "--", os.environ.get("COMSPEC", "cmd.exe"),
               "/d", "/c", "echo REFUSAL_COMMAND_RAN & exit 7"]
    process = subprocess.run(command, cwd=root, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                             text=True, errors="replace")
    proof = (store / "proofs" / "refusal.json").is_file()
    result = {"exit": process.returncode, "output": process.stdout, "proof": proof,
              "command_ran": "REFUSAL_COMMAND_RAN" in process.stdout,
              "passed": windows_refusal_matches(process.returncode, process.stdout, proof)}
    path = BASE / "evidence" / "refusal.json"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(result, indent=2))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("operation", choices=("prepare", "execute", "collect", "refusal"))
    parser.add_argument("--runner", default=os.environ.get("MATRIX_RUNNER", "unknown"))
    parser.add_argument("--observer", choices=("native", "dtrace", "overlay"))
    parser.add_argument("--workload", choices=fixtures.WORKLOADS)
    parser.add_argument("--phase", choices=("record", "skip"))
    parser.add_argument("--binary", type=Path)
    options = parser.parse_args()
    try:
        if options.operation == "prepare":
            prepare(options.runner)
        elif options.operation == "execute":
            if not options.observer or not options.workload or not options.phase:
                raise ValueError("execute needs observer, workload and phase")
            return run_step(options.observer, options.workload, options.phase)
        elif options.operation == "collect":
            steps = json.loads(os.environ.get("MATRIX_STEPS_JSON", "{}"))
            collect(options.runner, steps)
        else:
            if not options.binary:
                raise ValueError("refusal needs --binary")
            refusal(options.binary.resolve())
    except (OSError, RuntimeError, ValueError, subprocess.SubprocessError) as error:
        print(f"portable matrix: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
