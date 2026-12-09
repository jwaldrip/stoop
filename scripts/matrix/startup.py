#!/usr/bin/env python3
"""Measure startup around each process launch with the driver's clock."""

import argparse
import json
import math
import os
from pathlib import Path
import shutil
import statistics
import subprocess
import sys
import time

import dominance


BASE = Path(os.environ.get("RUNNER_TEMP", ".")) / "matrix-startup"
INSTRUMENT = "driver time.perf_counter"


def measure(binary, runner):
    root = BASE / "root"
    root.mkdir(parents=True, exist_ok=True)
    evidence = BASE / "evidence"
    evidence.mkdir(parents=True, exist_ok=True)
    if Path.cwd().resolve() == root.resolve() or root.resolve() in Path.cwd().resolve().parents:
        raise RuntimeError("startup driver must run outside the fixture root")
    env = {key: value for key, value in os.environ.items() if not key.startswith("STOOP_")}
    env.update({"STOOP_SHIMS": "off", "STOOP_REPORT": "off", "STOOP_DEBUG": "1"})
    command = ([os.environ.get("COMSPEC", "cmd.exe"), "/d", "/c", "exit 0"]
               if os.name == "nt" else ["/usr/bin/true"])
    modes = ["native", "overlay"]
    if sys.platform == "darwin":
        capability = subprocess.run(["sudo", "-n", "dtrace", "-V"], stdout=subprocess.PIPE,
                                    stderr=subprocess.STDOUT, text=True, errors="replace")
        if capability.returncode == 0:
            modes.insert(1, "dtrace")
    results = {"runner": runner, "instrument": INSTRUMENT, "modes": {}}
    for mode in modes:
        label = ("nfs" if sys.platform == "darwin" else "smb") if mode == "overlay" else mode
        item = {"instrument": INSTRUMENT, "samples_ms": [], "proof_duration_ms": []}
        results["modes"][label] = item
        for index in range(1, 21):
            store = BASE / "stores" / f"{mode}-{index:02}"
            if mode != "native":
                try:
                    store.mkdir(parents=True, exist_ok=False)
                except FileExistsError:
                    item["reason"] = f"startup store already exists: {store}"
                    break
            argv = command if mode == "native" else [str(binary), "run", "--root", str(root),
                    "--store", str(store), "--key", "startup", "--observer", mode, "--", *command]
            run_env = env.copy()
            if mode == "dtrace":
                run_env["STOOP_MACOS_TRACE"] = "dtrace"
            started = time.perf_counter()
            try:
                process = subprocess.run(argv, cwd=root, env=run_env, stdout=subprocess.PIPE,
                                         stderr=subprocess.STDOUT, text=True, errors="replace", timeout=300)
            except (OSError, subprocess.TimeoutExpired) as error:
                item["reason"] = f"launch failed: {error}"
                break
            elapsed_ms = (time.perf_counter() - started) * 1000
            log = evidence / "logs" / f"{mode}-{index:02}.log"
            log.parent.mkdir(parents=True, exist_ok=True)
            log.write_text(process.stdout, encoding="utf-8")
            if process.returncode != 0:
                item["reason"] = f"exit {process.returncode}: {process.stdout.strip()}"
                break
            if mode != "native":
                paths = list((store / "proofs").glob("*.json")) if (store / "proofs").is_dir() else []
                if len(paths) != 1:
                    item["reason"] = f"no unique proof; exit {process.returncode}: {process.stdout.strip()}"
                    break
                proof = dominance.read_proof(paths[0])
                provenance = proof.get("provenance") or {}
                tracer = provenance.get("tracer")
                expected = "dtrace" if mode == "dtrace" else "overlay-nfs" if label == "nfs" else "overlay-smb"
                if tracer != expected or (mode == "overlay" and provenance.get("contract") != 2):
                    item["reason"] = (f"tracer {tracer!r}, contract {provenance.get('contract')!r}; "
                                      f"expected {expected}, overlay contract 2; exit {process.returncode}: {process.stdout.strip()}")
                    break
                item["proof_duration_ms"].append(proof.get("duration_ms"))
                destination = evidence / "proofs" / mode / f"{index:02}"
                destination.mkdir(parents=True, exist_ok=True)
                shutil.copy2(paths[0], destination / paths[0].name)
            item["samples_ms"].append(elapsed_ms)
        if len(item["samples_ms"]) == 20:
            ordered = sorted(item["samples_ms"])
            item["p50_ms"] = statistics.median(ordered)
            item["p95_ms"] = ordered[math.ceil(0.95 * len(ordered)) - 1]
    (evidence / "startup.json").write_text(json.dumps(results, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return results


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--runner", required=True)
    parser.add_argument("--binary", type=Path, required=True)
    args = parser.parse_args()
    try:
        print(json.dumps(measure(args.binary.resolve(), args.runner), indent=2))
    except (OSError, RuntimeError, ValueError, subprocess.SubprocessError) as error:
        print(f"startup matrix: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
