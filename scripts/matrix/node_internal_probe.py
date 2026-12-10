#!/usr/bin/env python3
"""Capture the npm fixture's native file syscalls and ptrace proof."""

import json
import os
from pathlib import Path
import subprocess
import sys

import fixtures
import linux


def main():
    source = Path(os.environ["GITHUB_WORKSPACE"])
    base = Path(os.environ["RUNNER_TEMP"]) / "node-internal-probe"
    evidence = base / "evidence"
    evidence.mkdir(parents=True)
    seed = base / "seed"
    root = Path(os.environ["RUNNER_TEMP"]) / "matrix-sandbox" / "lifted" / "work" / "npm"
    binary = (Path(os.environ["RUNNER_TEMP"]) / "matrix-bin" / "stoop").resolve()
    binary.chmod(0o755)
    fixtures.prepare(source, seed, ("npm",))
    fixtures.restore(seed, root, "npm")
    env = linux.environment(binary)
    env["MATRIX_OBSERVER"] = "ptrace"
    env["MATRIX_INNER_STORE"] = str(base / "inner")
    workload = [sys.executable, ".matrix-workload.py", "npm"]
    store = base / "ptrace"
    command = [str(binary), "run", "--root", str(root), "--store", str(store), "--key", "matrix",
               "--observer", "ptrace", "--", *workload]
    (evidence / "commands.txt").write_text(
        "cwd=" + str(root) + "\nptrace=" + repr(command) + "\nnative=" + repr(workload) + "\n",
        encoding="utf-8")
    with (evidence / "ptrace.log").open("w", encoding="utf-8") as output:
        tracer_env = {**env, "MATRIX_NODE_PROBE": "1"}
        observed = subprocess.run(command, cwd=root, env=tracer_env, stdout=output, stderr=subprocess.STDOUT)
    proof_path = store / "proofs" / "matrix.json"
    if proof_path.is_file():
        (evidence / "ptrace-proof.json").write_bytes(proof_path.read_bytes())
    debug = [line for line in (evidence / "ptrace.log").read_text(encoding="utf-8").splitlines()
             if "NODE_PROBE_" in line]
    (evidence / "tracer-debug.log").write_text("\n".join(debug) + "\n", encoding="utf-8")
    for line in debug:
        print(line, flush=True)
    fixtures.restore(seed, root, "npm")
    trace = evidence / "native-strace.log"
    args = ["strace", "-f", "-yy", "-s", "4096", "-ttt", "-e", "trace=%file,chdir,fchdir",
            "-o", str(trace), *workload]
    with (evidence / "native-workload.log").open("w", encoding="utf-8") as output:
        native = subprocess.run(args, cwd=root, env=env, stdout=output, stderr=subprocess.STDOUT)
    matches = []
    total_lines = 0
    with trace.open(encoding="utf-8", errors="replace") as source_file:
        for line in source_file:
            total_lines += 1
            if "node:internal/modules/" in line:
                matches.append(line)
    (evidence / "native-matches.log").write_text("".join(matches), encoding="utf-8")
    proof_inputs = []
    if proof_path.is_file():
        data = json.loads(proof_path.read_text(encoding="utf-8"))
        for proof in data.get("proofs", []):
            proof_inputs.extend(entry for entry in proof.get("inputs", [])
                                if "node:internal" in entry.get("path", ""))
    result = {"cwd": str(root), "ptrace_exit": observed.returncode, "proof": proof_path.is_file(),
              "ptrace_node_inputs": proof_inputs, "native_exit": native.returncode,
              "native_trace_lines": total_lines, "native_matches": len(matches)}
    (evidence / "result.json").write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(result, indent=2), flush=True)
    for line in matches[:40]:
        print(line, end="")
    subprocess.run(["gzip", "-1", str(trace)], check=True)
    if observed.returncode or native.returncode:
        raise SystemExit(1)


if __name__ == "__main__":
    main()
