#!/usr/bin/env python3
"""Prepare and collect the macOS and Windows Actions step measurements."""

import argparse
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys

import proofs
import fixtures
import linux


BASE = Path(os.environ.get("RUNNER_TEMP", ".")) / "matrix-portable"


def _results(runner):
    return {"runner": runner, "sha": os.environ.get("GITHUB_SHA"), "measurements": {},
            "startup": {}, "checks": {name: [] for name in ("reuse", "file_command", "teardown")},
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
        modes = ("native", "overlay")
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
    return proofs.read_proof(copy), copy


def collect(runner, steps):
    result = _results(runner)
    original = BASE / "evidence" / "results.json"
    if original.exists():
        earlier = json.loads(original.read_text(encoding="utf-8"))
        if earlier.get("infrastructure_error"):
            return earlier
    evidence = BASE / "evidence"
    modes = ("native", "overlay")
    refusal_path = evidence / "refusal.json"
    unsupported = runner == "windows-2022"
    if unsupported:
        phase = os.environ.get("MATRIX_EXPECTED_PHASE", "")
        observation = json.loads(refusal_path.read_text(encoding="utf-8")) if refusal_path.is_file() else {}
        result["observations"]["windows-unsupported"] = observation
        for mode in ("default", "auto", "overlay"):
            item = observation.get(mode, {})
            if not windows_refusal_matches(phase, mode, item.get("exit"), item.get("output", ""),
                                           item.get("proof", True), item.get("job", True)):
                result["failures"].append(f"Windows unsupported-build {mode} control failed for phase {phase}")
    for workload in fixtures.WORKLOADS:
        row = {}
        result["measurements"][workload] = row
        for mode in modes:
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
            if unsupported and mode == "overlay":
                phase = os.environ.get("MATRIX_EXPECTED_PHASE", "")
                pair_path = evidence / "pairs" / (mode + "-" + workload + ".json")
                pair = json.loads(pair_path.read_text(encoding="utf-8")) if pair_path.is_file() else {}
                proof_exists = bool(list((store / "proofs").glob("*.json"))) if (store / "proofs").exists() else False
                job_exists = bool(list((store / "jobs").glob("*.json"))) if (store / "jobs").exists() else False
                passed = bool(pair) and all(windows_refusal_matches(
                    phase, "overlay", pair.get(stage, {}).get("exit"), pair.get(stage, {}).get("output", ""),
                    proof_exists, job_exists, 0, "MATRIX_WORKLOAD_START") for stage in ("record", "skip"))
                item["unsupported_control"] = {"phase": phase, "passed": passed, "proof": proof_exists, "job": job_exists,
                                               "pair": pair}
                if not passed:
                    result["failures"].append(f"{workload} {label}: unsupported-build control failed")
                continue
            if unsupported and mode == "native" and workload == "nested_overlay":
                phase = os.environ.get("MATRIX_EXPECTED_PHASE", "")
                captures = []
                for stage in ("record", "skip"):
                    path = evidence / "nested-unsupported" / f"native_nested_overlay_{stage}.json"
                    captures.append(json.loads(path.read_text(encoding="utf-8")) if path.is_file() else {})
                def nested_ok(entry):
                    output = entry.get("output", "")
                    if phase == "pre-flip":
                        return (entry.get("exit") == 1 and not entry.get("proof", True) and not entry.get("job", True)
                                and "unsupported Windows build " in output and "overlay requires build 26100 or later" in output
                                and "returned non-zero exit status 2" in output
                                and not any(line.startswith("INNER_EXECUTED ") for line in output.splitlines()))
                    return windows_refusal_matches(phase, "overlay", entry.get("exit"), output,
                                                   entry.get("proof", True), entry.get("job", True),
                                                   0, "INNER_EXECUTED")
                passed = all(nested_ok(entry) for entry in captures)
                item["unsupported_control"] = {"phase": phase, "passed": passed, "captures": captures}
                if not passed:
                    result["failures"].append("native nested_overlay: unsupported-build inner control failed")
                continue
            if mode != "native":
                pair_path = evidence / "pairs" / (mode + "-" + workload + ".json")
                if pair_path.is_file():
                    pair = json.loads(pair_path.read_text(encoding="utf-8"))
                    item["paired_seconds"] = {phase: pair[phase]["seconds"] for phase in ("record", "skip")}
                    item["paired_same_step"] = True
                    def refusal_lines(output):
                        outer, _ = linux.nested_parts(output)
                        return [line for line in outer.splitlines()
                                if line.startswith("stoop:") and
                                ("not traced" in line.lower() or "running without a proof" in line.lower())]
                    run = {"reason": refusal_lines(pair["record"].get("output", "")),
                           "replay_reason": refusal_lines(pair["skip"].get("output", ""))}
                    item["runs"] = [run]
                    for stage, reasons in (("record", run["reason"]), ("skip", run["replay_reason"])):
                        for reason in reasons:
                            result["failures"].append(f"{workload} {label}: {stage} ran without proof: {reason}")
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
                expected = "overlay-nfs" if label == "nfs" else "overlay-smb"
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
    if not unsupported:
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


def windows_refusal_matches(phase, mode, status, output, proof, job, command_exit=7, marker="REFUSAL_COMMAND_RAN"):
    import re
    if phase not in {"pre-flip", "flip"} or mode not in {"default", "auto", "overlay"} or proof or job:
        return False
    old = re.search(r"unsupported Windows build \d+; overlay requires build 26100 or later", output)
    new = re.search(r"not traced \(overlay could not start: unsupported Windows build \d+; the overlay needs build 26100 or later\); running without a proof", output)
    if phase == "pre-flip":
        if mode == "overlay":
            return status == 2 and bool(old) and marker not in output
        return status == command_exit and marker in output and not old and not new
    return status == command_exit and marker in output and bool(new) and not old


def refusal(binary, phase):
    root = BASE / "refusal"
    root.mkdir(parents=True, exist_ok=True)
    results = {}
    for mode in ("default", "auto", "overlay"):
        store = BASE / ("refusal-store-" + mode)
        command = [str(binary), "run", "--root", str(root), "--store", str(store), "--key", "refusal"]
        if mode != "default":
            command += ["--observer", mode]
        command += ["--", os.environ.get("COMSPEC", "cmd.exe"), "/d", "/c",
                    "echo REFUSAL_COMMAND_RAN & exit 7"]
        process = subprocess.run(command, cwd=root, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                                 text=True, errors="replace")
        proof = bool(list((store / "proofs").glob("*.json"))) if (store / "proofs").exists() else False
        job = bool(list((store / "jobs").glob("*.json"))) if (store / "jobs").exists() else False
        results[mode] = {"phase": phase, "exit": process.returncode, "output": process.stdout,
                         "proof": proof, "job": job,
                         "command_ran": "REFUSAL_COMMAND_RAN" in process.stdout,
                         "passed": windows_refusal_matches(phase, mode, process.returncode, process.stdout, proof, job)}
    path = BASE / "evidence" / "refusal.json"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(results, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(results, indent=2))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("operation", choices=("prepare", "execute", "collect", "refusal"))
    parser.add_argument("--runner", default=os.environ.get("MATRIX_RUNNER", "unknown"))
    parser.add_argument("--observer", choices=("native", "overlay"))
    parser.add_argument("--workload", choices=fixtures.WORKLOADS)
    parser.add_argument("--phase", choices=("record", "skip"))
    parser.add_argument("--binary", type=Path)
    parser.add_argument("--expected-phase", choices=("pre-flip", "flip"), default=os.environ.get("MATRIX_EXPECTED_PHASE"))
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
            result = collect(options.runner, steps)
            for failure in result.get("failures", []):
                print(f"portable matrix: {options.runner}: {failure}", file=sys.stderr)
            if result.get("failures"):
                return 1
        else:
            if not options.binary or not options.expected_phase:
                raise ValueError("refusal needs --binary and --expected-phase")
            refusal(options.binary.resolve(), options.expected_phase)
    except (OSError, RuntimeError, ValueError, subprocess.SubprocessError) as error:
        print(f"portable matrix: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
