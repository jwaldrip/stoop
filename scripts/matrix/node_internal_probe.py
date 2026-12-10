#!/usr/bin/env python3
"""Compare cold npm file lookups under native, ptrace and overlay execution."""

import json
import os
from pathlib import Path
import subprocess
import shutil
import tempfile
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
    common_env = linux.environment(binary)
    workload = [sys.executable, ".matrix-workload.py", "npm"]
    results = {}
    for name in ("native", "ptrace", "overlay", "overlay-strace"):
        fixtures.restore(seed, root, "npm")
        temporary = Path(tempfile.mkdtemp(prefix="s3n-", dir="/tmp"))
        env = {**common_env, "TMPDIR": str(temporary), "MATRIX_OBSERVER": name,
               "MATRIX_INNER_STORE": str(base / ("inner-" + name))}
        store = base / ("store-" + name)
        trace = evidence / (name + "-strace.log")
        strace = ["strace", "-f", "-yy", "-s", "4096", "-ttt", "-e", "trace=%file,%process,chdir,fchdir,connect",
                  "-o", str(trace)]
        args = workload
        if name in {"native", "overlay-strace"}:
            args = strace + args
        if name != "native":
            observer = "ptrace" if name == "ptrace" else "overlay"
            if observer == "overlay":
                env["STOOP_OVERLAY_TIERS"] = "fuse-userns"
            else:
                env["MATRIX_NODE_PROBE"] = "1"
            args = [str(binary), "run", "--root", str(root), "--store", str(store), "--key", "matrix",
                    "--observer", observer, "--", *args]
        with (evidence / (name + ".log")).open("w", encoding="utf-8") as output:
            print("CWD", root, file=output)
            print("TMPDIR", temporary, file=output)
            print("COMMAND", repr(args), file=output, flush=True)
            process = subprocess.run(args, cwd=root, env=env, stdout=output, stderr=subprocess.STDOUT)
        record = {"exit": process.returncode, "cwd": str(root), "tmpdir": str(temporary),
                  "node_paths": {}, "strace_matches": None}
        proof_path = store / "proofs" / "matrix.json"
        if proof_path.is_file():
            (evidence / (name + "-proof.json")).write_bytes(proof_path.read_bytes())
            data = json.loads(proof_path.read_text(encoding="utf-8"))
            for proof in data.get("proofs", []):
                record["tracer"] = (proof.get("provenance") or {}).get("tracer")
                record["contract"] = (proof.get("provenance") or {}).get("contract")
                record["proof_cwd"] = proof.get("cwd")
                for section in ("inputs", "outputs", "priors"):
                    record["node_paths"][section] = [entry for entry in proof.get(section, [])
                                                      if "node:internal" in entry.get("path", "")]
        if trace.exists():
            matches = []
            total = 0
            with trace.open(encoding="utf-8", errors="replace") as source_file:
                for line in source_file:
                    total += 1
                    if "node:internal/modules/" in line:
                        matches.append(line)
            (evidence / (name + "-matches.log")).write_text("".join(matches), encoding="utf-8")
            record["strace_matches"] = len(matches)
            record["strace_lines"] = total
            subprocess.run(["gzip", "-1", str(trace)], check=True)
        results[name] = record
        print(name, json.dumps(record, sort_keys=True), flush=True)
        for line in (evidence / (name + ".log")).read_text(encoding="utf-8").splitlines():
            if "NODE_PROBE_" in line or "not recorded" in line or "not traced" in line:
                print(line, flush=True)
        if trace.with_name(name + "-matches.log").exists():
            print((evidence / (name + "-matches.log")).read_text(encoding="utf-8"), flush=True)
        shutil.rmtree(temporary)
    (evidence / "results.json").write_text(json.dumps(results, indent=2) + "\n", encoding="utf-8")
    required = {"ptrace": "ptrace-seccomp", "overlay": "overlay-fuse", "overlay-strace": "overlay-fuse"}
    if any(item["exit"] for item in results.values()) or any(
        results[name].get("tracer") != tracer for name, tracer in required.items()
    ):
        raise SystemExit(1)


if __name__ == "__main__":
    main()
