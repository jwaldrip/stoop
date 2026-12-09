#!/usr/bin/env python3
"""Collect per-step startup proof identities for the Actions jobs API."""

import argparse
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys

import dominance


BASE = Path(os.environ.get("RUNNER_TEMP", ".")) / "matrix-startup"


def run_windows(binary, index):
    root = BASE / "root"
    store = BASE / "stores" / f"overlay-{index:02}"
    argv = [str(binary), "run", "--root", str(root), "--store", str(store), "--key", "startup",
            "--observer", "overlay", "--", os.environ.get("COMSPEC", "cmd.exe"), "/d", "/c", "exit 0"]
    process = subprocess.run(argv, cwd=root, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                             text=True, errors="replace")
    logs = BASE / "evidence" / "logs"
    logs.mkdir(parents=True, exist_ok=True)
    (logs / f"overlay-{index:02}.log").write_text(process.stdout, encoding="utf-8")
    print(process.stdout, end="")
    return process.returncode


def collect(runner, steps):
    modes = ("native", "dtrace", "overlay") if sys.platform == "darwin" else ("native", "overlay")
    dtrace = steps.get("dtrace_probe", {}).get("outputs", {}).get("available") == "true"
    result = {"runner": runner, "job_name": os.environ.get("MATRIX_JOB_NAME", ""), "modes": {}, "failures": []}
    evidence = BASE / "evidence"
    evidence.mkdir(parents=True, exist_ok=True)
    for mode in modes:
        if mode == "dtrace" and not dtrace:
            continue
        label = "nfs" if mode == "overlay" and sys.platform == "darwin" else "smb" if mode == "overlay" else mode
        item = {"step_names": [], "proof_duration_ms": [], "valid": True}
        result["modes"][label] = item
        for index in range(1, 21):
            step_id = f"startup_{mode}_{index:02}"
            step_name = f"startup {mode} {index:02}"
            item["step_names"].append(step_name)
            outcome = steps.get(step_id, {}).get("outcome", "missing")
            if outcome != "success":
                item["valid"] = False
                result["failures"].append(f"{step_name}: {outcome}")
            if mode == "native":
                continue
            store = BASE / "stores" / f"{mode}-{index:02}" / "proofs"
            paths = sorted(store.glob("*.json")) if store.is_dir() else []
            if len(paths) != 1:
                item["valid"] = False
                result["failures"].append(f"{step_name}: no unique proof")
                continue
            proof = dominance.read_proof(paths[0])
            tracer = (proof.get("provenance") or {}).get("tracer")
            expected = "dtrace" if mode == "dtrace" else "overlay-nfs" if label == "nfs" else "overlay-smb"
            if tracer != expected:
                item["valid"] = False
                result["failures"].append(f"{step_name}: tracer {tracer!r}, expected {expected}")
            item["proof_duration_ms"].append(proof.get("duration_ms"))
            destination = evidence / "proofs" / mode / f"{index:02}"
            destination.mkdir(parents=True, exist_ok=True)
            shutil.copy2(paths[0], destination / paths[0].name)
    (evidence / "startup.json").write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("operation", choices=("prepare", "run-windows", "collect"))
    parser.add_argument("--runner", default=os.environ.get("MATRIX_RUNNER", "unknown"))
    parser.add_argument("--binary", type=Path)
    parser.add_argument("--index", type=int)
    options = parser.parse_args()
    try:
        if options.operation == "prepare":
            (BASE / "root").mkdir(parents=True, exist_ok=True)
            (BASE / "evidence").mkdir(parents=True, exist_ok=True)
        elif options.operation == "run-windows":
            if not options.binary or not options.index:
                raise ValueError("run-windows needs binary and index")
            return run_windows(options.binary.resolve(), options.index)
        else:
            collect(options.runner, json.loads(os.environ.get("MATRIX_STEPS_JSON", "{}")))
    except (OSError, ValueError, subprocess.SubprocessError) as error:
        print(f"startup matrix: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
