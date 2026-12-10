#!/usr/bin/env python3
"""Record the Linux corpus, observer comparison and network observation."""

import argparse
from contextlib import ExitStack
import functools
import http.server
import json
import math
import os
import re
from pathlib import Path
import shutil
import statistics
import subprocess
import sys
import tempfile
import threading
import time

import cache
import dominance
import fixtures
import rename_cases
from gate import TIER_TRACERS


TIERS = {tier: TIER_TRACERS[tier] for tier in ("fuse-userns", "fuse-sudo", "fuse-host", "nfs-sudo")}


def roots_for(root):
    return [Path(os.path.abspath(os.path.normpath(root)))]


def environment(binary):
    env = {name: value for name, value in os.environ.items() if not name.startswith("STOOP_")}
    home = Path(env["HOME"])
    env["PATH"] = f"{home}/.cargo/bin:{home}/.npm/bin:" + env["PATH"]
    env["STOOP_SHIMS"] = "off"
    env["STOOP_REPORT"] = "off"
    env["STOOP_DEBUG"] = "1"
    env["CARGO_NET_OFFLINE"] = "true"
    env["CARGO_TERM_COLOR"] = "never"
    env["CARGO_TARGET_DIR"] = str(Path(env["RUNNER_TEMP"]) / "matrix-cargo-target")
    env["PYTEST_DISABLE_PLUGIN_AUTOLOAD"] = "1"
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    env["MATRIX_BINARY"] = str(binary)
    env.pop("PYTEST_ADDOPTS", None)
    env.pop("PYTEST_PLUGINS", None)
    return env


def execute(argv, root, env, log, timeout=5400):
    started = time.perf_counter()
    try:
        process = subprocess.run(argv, cwd=root, env=env, stdout=subprocess.PIPE,
                                 stderr=subprocess.STDOUT, text=True, errors="replace", timeout=timeout)
        status, output = process.returncode, process.stdout
    except subprocess.TimeoutExpired as error:
        status = -1
        text = error.stdout or ""
        output = text.decode(errors="replace") if isinstance(text, bytes) else text
        output += "\nPROCESS TIMED OUT\n"
    seconds = time.perf_counter() - started
    log.parent.mkdir(parents=True, exist_ok=True)
    log.write_text("COMMAND " + repr(argv) + "\nCWD " + str(root) + "\n" + output, encoding="utf-8")
    print(f"{log.name}: exit={status} seconds={seconds:.6f}", flush=True)
    return status, output, seconds


def proof_at(store, key, latest=False):
    path = store / "proofs" / f"{key}.json"
    if not path.is_file():
        return None, None
    if latest:
        collection = json.loads(path.read_text(encoding="utf-8"))
        proofs = collection.get("proofs") if isinstance(collection, dict) else None
        if not isinstance(proofs, list) or not proofs or not isinstance(proofs[0], dict):
            raise ValueError(f"{path}: expected a nonempty proof collection")
        return proofs[0], path
    return dominance.read_proof(path), path


def root_count(proof, root, roots):
    count = 0
    for entry in proof["inputs"]:
        path = Path(entry["path"])
        if not path.is_absolute():
            path = root / path
        path = Path(os.path.normpath(path))
        if any(path == item or item in path.parents for item in roots):
            if not any(path == Path(item) or Path(item) in path.parents for item in ("/proc", "/sys", "/dev")):
                count += 1
    return count


def summary(samples):
    return ({"median_s": statistics.median(samples), "max_s": max(samples), "samples_s": samples,
             "source": "driver time.perf_counter"} if samples else None)


def selected_tier(output):
    start = output.find("MATRIX_WORKLOAD_START")
    end = output.rfind("MATRIX_WORKLOAD_OK")
    if start >= 0 and end > start:
        output = output[:start] + output[end:]
    match = re.search(r"stoop: overlay frontend=\S+ tier=([a-z0-9-]+)", output)
    if match:
        return match.group(1)
    if "stoop: mounted NFS with mount" in output:
        return "nfs-sudo"
    return None


def nested_parts(output):
    match = re.search(r"(?m)^MATRIX_WORKLOAD_START (nested(?:_overlay)?)[ \t]*$", output)
    if not match:
        return output, None
    end = re.search(rf"(?m)^MATRIX_WORKLOAD_OK {re.escape(match.group(1))}[ \t]*$", output[match.end():])
    if not end:
        return output, None
    end_pos = match.end() + end.start()
    return output[:match.start()] + output[match.end() + end.end():], output[match.end():end_pos]

def slim_fallback(run, tier):
    tiers = ("fuse-userns", "fuse-sudo", "nfs-sudo", "fuse-host") if tier == "auto" else (tier,)
    def explains(reasons):
        return any("not traced (overlay could not start:" in line
                   and "); running without a proof" in line
                   and all(f"{name}:" in line for name in tiers) for line in reasons)
    return (run.get("record_exit") == run.get("skip_exit") == 0
            and run.get("command_ran") is True and run.get("replay_command_ran") is True
            and explains(run.get("reason", [])) and explains(run.get("replay_reason", [])))



def observed(binary, label, argv, root, env, store, log, mode, tier=None, run=None, workload_cache=None):
    run = run or execute
    store.mkdir(parents=True, exist_ok=False)
    key = "matrix"
    run_env = env.copy()
    run_env["MATRIX_OBSERVER"] = mode
    run_env["MATRIX_INNER_STORE"] = str(store.parent / (store.name + "-inner"))
    if mode == "overlay" and tier != "auto":
        run_env["STOOP_OVERLAY_TIERS"] = tier
    else:
        run_env.pop("STOOP_OVERLAY_TIERS", None)
    allow_network = mode == "ptrace" and run_env.get("MATRIX_ALLOW_NETWORK") == "1"
    command = [str(binary), "run", "--root", str(root), "--store", str(store), "--key", key,
               "--observer", mode, *(["--allow-network"] if allow_network else []), "--", *argv]
    tracked = fixtures.tracked_snapshot(root)
    cache_states = workload_cache.snapshot() if workload_cache else None
    first = run(command, root, run_env, log.with_name(log.name + "-record.log"))
    hang = getattr(first, "hang", None)
    proof, path = (None, None) if hang else proof_at(store, key)
    if path is not None:
        snapshot = log.parent.parent / "proofs" / f"{log.name}.json"
        snapshot.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(path, snapshot)
        if tracked != fixtures.tracked_snapshot(root):
            raise RuntimeError("Git index changed during recording; cannot compare proof")
        sidecar = snapshot.with_suffix(".tracked.json")
        with sidecar.open("x", encoding="utf-8") as output:
            json.dump(tracked, output, sort_keys=True)
        path = snapshot
    second = (None, "", 0.0) if hang else run(command, root, run_env, log.with_name(log.name + "-skip.log"))
    hang = hang or getattr(second, "hang", None)
    outer, inner = nested_parts(first[1])
    replay_outer, _ = nested_parts(second[1])
    reason = [line for line in outer.splitlines() if "not traced" in line or "not recorded" in line]
    actual_tier = selected_tier(first[1]) if mode == "overlay" else None
    started = (actual_tier is not None and not any("not traced" in line for line in reason)
               if mode == "overlay" else proof is not None)
    result = {"label": label, "record_exit": first[0], "skip_exit": second[0],
              "started": started, "proof_recorded": proof is not None, "reason": reason, "tier": actual_tier,
              "command_ran": "MATRIX_WORKLOAD_OK" in first[1],
              "skipped": "stoop: skip " in replay_outer,
              "record_seconds": first[2], "skip_seconds": second[2], "tracked_snapshot": tracked}
    result["replay_command_ran"] = "MATRIX_WORKLOAD_OK" in second[1]
    result["replay_reason"] = [line for line in replay_outer.splitlines() if "not traced" in line or "not recorded" in line]
    result["tracer_allow_network"] = allow_network
    if cache_states is not None:
        result["cache_state"] = cache_states
    if inner is not None:
        result["inner"] = {
            "tier": selected_tier(inner),
            "untraced": "stoop: not traced" in inner,
            "reasons": [line for line in inner.splitlines()
                        if "not traced" in line or ("overlay tier=" in line and "unavailable" in line)],
        }
    if hang:
        result["hang"] = hang
    return result, proof, path


def _failed(results, message):
    print("FINDING " + message, flush=True)
    results["failures"].append(message)


def nested_refusal(workload, observer, reasons):
    if observer != "ptrace" or not reasons:
        return None
    allowed = ()
    if workload in {"nested", "nested_overlay"}:
        allowed = ("it traced another process", "it connected to a local service")
    elif workload == "git-head":
        allowed = ("it reads .git",)
    if allowed and all(any(text in line for text in allowed) for line in reasons):
        return "tracer refused, not compared"
    return None


def nested_outer_control(binary, root, env, store, log, tier, proof, workload, run=None):
    def has_content(field, name):
        expected = Path(os.path.normpath(root / name))
        for entry in proof.get(field) or []:
            path = Path(entry["path"])
            path = path if path.is_absolute() else root / path
            if Path(os.path.normpath(path)) == expected and entry["id"].startswith(("f:", "x:")):
                return True
        return False

    read_recorded = has_content("inputs", "input.txt") or has_content("priors", "input.txt")
    write_recorded = has_content("outputs", "inner-output.txt")
    changed = "nested input after mutation\n"
    (root / "input.txt").write_text(changed, encoding="utf-8")
    run_env = env.copy()
    run_env["MATRIX_OBSERVER"] = "overlay"
    run_env["MATRIX_INNER_STORE"] = str(store.parent / (store.name + "-inner"))
    if tier != "auto":
        run_env["STOOP_OVERLAY_TIERS"] = tier
    else:
        run_env.pop("STOOP_OVERLAY_TIERS", None)
    argv = [str(binary), "run", "--root", str(root), "--store", str(store), "--key", "matrix",
            "--observer", "overlay", "--", sys.executable, ".matrix-workload.py", workload]
    replay = (run or execute)(argv, root, run_env, log.with_name(log.name + "-changed.log"))
    output = root / "inner-output.txt"
    result = {"read_recorded": read_recorded, "write_recorded": write_recorded,
              "input_change_reran": replay[0] == 0 and "MATRIX_WORKLOAD_OK" in replay[1],
              "output_reflects_change": output.is_file() and output.read_text(encoding="utf-8") == changed,
              "changed_log": str(log.with_name(log.name + "-changed.log"))}
    if getattr(replay, "hang", None):
        result["hang"] = replay.hang
    return result


def git_case_problems(workload, observer, proof, root):
    if workload not in fixtures.GIT_CASES:
        return []
    problems = []
    inputs = {}
    for field in ("inputs", "outputs", "priors"):
        for entry in proof.get(field) or []:
            path = Path(entry["path"])
            if ".git" in path.parts:
                problems.append(f"{field} contains .git: {path}")
            if field == "inputs":
                path = path if path.is_absolute() else root / path
                inputs.setdefault(Path(os.path.normpath(path)), set()).add(entry["id"])
    expected = {
        "git-tracked": ("src/input.txt", ("f:", "x:")),
        "git-untracked-file": ("src/scratch.txt", ("a",)),
        "git-untracked-dir": ("build", ("a",)),
        "git-listing": ("pkg", ("dl:",)),
        "git-head": ("src/input.txt", ("f:", "x:")),
    }
    path, prefixes = expected[workload]
    ids = inputs.get(Path(os.path.normpath(root / path)), set())
    if observer == "ptrace" and workload in {"git-untracked-file", "git-untracked-dir"}:
        raw = "src/scratch.txt" if workload == "git-untracked-file" else "build/out/data.txt"
        ids |= inputs.get(Path(os.path.normpath(root / raw)), set())
        prefixes = ("a", "f:", "x:")
    if not any(any(identity == prefix if prefix == "a" else identity.startswith(prefix) for prefix in prefixes)
               for identity in ids):
        problems.append(f"expected {path} {prefixes}, got {sorted(ids)}")
    return problems


def run_corpus(binary, seed, evidence, results, env, repeats, tiers, workloads):
    work = evidence.parent / "matrix-work"
    work.mkdir(parents=True, exist_ok=True)
    modes = [("native", None), ("ptrace", None)] + [("overlay", tier) for tier in tiers]
    for workload in workloads:
        results["measurements"][workload] = {}
        for repeat in range(1, repeats + 1):
            trace_proof = None
            tracer_refused = False
            pending = []
            for observer, tier in modes:
                label = observer if observer != "overlay" else tier
                mode_data = results["measurements"][workload].setdefault(label, {
                    "requested_observer": observer, "requested_tier": tier,
                    "records": [], "record_samples": [], "skip_samples": [], "runs": [],
                })
                root = work / workload
                workload_cache = None
                try:
                    fingerprint = fixtures.restore(seed, root, workload)
                    workload_cache = cache.WorkloadCache(seed, root, workload, env)
                    run_env = workload_cache.env
                    if workload == "cargo":
                        execute(["cargo", "clean", "--release", "-p", "stoop"], root, run_env,
                                evidence / "logs" / f"{workload}-{label}-{repeat}-clean.log")
                    argv = [sys.executable, ".matrix-workload.py", workload]
                    run_env["MATRIX_OBSERVER"] = observer if observer != "native" else "auto"
                    run_env["MATRIX_INNER_STORE"] = str(evidence / "inner" / f"{workload}-{label}-{repeat}")
                    log = evidence / "logs" / f"{workload}-{label}-{repeat}"
                    if observer == "native":
                        states = workload_cache.snapshot()
                        first = execute(argv, root, run_env, log.with_name(log.name + "-record.log"))
                        second = execute(argv, root, run_env, log.with_name(log.name + "-skip.log"))
                        run = {"record_exit": first[0], "skip_exit": second[0],
                               "command_ran": "MATRIX_WORKLOAD_OK" in first[1], "cache_state": states,
                               "record_seconds": first[2], "skip_seconds": second[2]}
                        proof = path = None
                    else:
                        store = evidence / "stores" / f"{workload}-{label}-{repeat}"
                        run, proof, path = observed(binary, label, argv, root, run_env, store, log, observer, tier,
                                                    workload_cache=workload_cache)
                    run["fixture_sha256"] = fingerprint
                    mode_data["runs"].append(run)
                    mode_data["record_samples"].append(run["record_seconds"])
                    mode_data["skip_samples"].append(run["skip_seconds"])
                    if run["record_exit"] != 0 or not run["command_ran"]:
                        _failed(results, f"{workload} {label} repeat {repeat}: record failed; see {log.name}-record.log")
                    if run["skip_exit"] != 0:
                        _failed(results, f"{workload} {label} repeat {repeat}: second run failed; see {log.name}-skip.log")
                    if observer != "native":
                        if proof is None:
                            if results.get("runner") == "ubuntu-slim" and observer == "overlay":
                                if slim_fallback(run, tier):
                                    run["classification"] = "ran without a proof on this runner"
                                    results["observations"].setdefault("untraced-fallback", []).append(
                                        {"workload": workload, "tier": label, "repeat": repeat,
                                         "record_exit": run["record_exit"], "replay_exit": run["skip_exit"],
                                         "reason": run["reason"], "replay_reason": run["replay_reason"]})
                                else:
                                    _failed(results, f"{workload} {label} repeat {repeat}: invalid untraced fallback; reason {run['reason']}")
                                continue
                            classification = nested_refusal(workload, observer, run["reason"])
                            if classification:
                                run["classification"] = classification
                                tracer_refused |= classification == "tracer refused, not compared"
                            else:
                                _failed(results, f"{workload} {label} repeat {repeat}: no proof; reason {run['reason']}")
                            continue
                        provenance = proof.get("provenance") or {}
                        for problem in git_case_problems(workload, observer, proof, root):
                            _failed(results, f"{workload} {label} repeat {repeat}: {problem}")
                        tracer = provenance.get("tracer")
                        actual_tier = run["tier"] if observer == "overlay" else None
                        expected = "ptrace-seccomp" if observer == "ptrace" else TIERS.get(actual_tier)
                        if expected is None or tracer != expected:
                            _failed(results, f"{workload} {label} repeat {repeat}: tracer {tracer!r}, selected tier {actual_tier!r}, expected {expected!r}")
                        if observer == "overlay" and tier != "auto" and actual_tier != tier:
                            _failed(results, f"{workload} {label} repeat {repeat}: requested tier {tier}, selected {actual_tier!r}")
                        roots = roots_for(root)
                        record = {"tracer": tracer, "tier": actual_tier, "contract": provenance.get("contract"),
                                  "input_count": root_count(proof, root, roots),
                                  "unplannable": proof.get("unplannable", []),
                                  "proof": str(path.relative_to(evidence)), "duration_ms": proof.get("duration_ms")}
                        mode_data["records"].append(record)
                        if not run["skipped"]:
                            _failed(results, f"{workload} {label} repeat {repeat}: second run did not skip; see {log.name}-skip.log")
                        if observer == "overlay" and workload in {"nested", "nested_overlay"}:
                            control = nested_outer_control(binary, root, run_env, store, log, tier, proof, workload)
                            run["outer_control"] = control
                            if not all(control[key] for key in ("read_recorded", "write_recorded",
                                                                "input_change_reran", "output_reflects_change")):
                                _failed(results, f"{workload} {label} repeat {repeat}: nested outer proof/control failed: {control}")
                        if observer == "ptrace":
                            trace_proof = (proof, path, roots, run.get("tracked_snapshot"), run.get("cache_state"))
                        else:
                            pending.append((label, proof, path, roots, run.get("tracked_snapshot"), run.get("cache_state")))
                except (OSError, RuntimeError, ValueError, subprocess.SubprocessError) as error:
                    _failed(results, f"{workload} {label} repeat {repeat}: {error}")
                finally:
                    if workload_cache is not None:
                        workload_cache.close()
            for label, proof, path, roots, overlay_tracked, overlay_cache in pending:
                if trace_proof is None:
                    if tracer_refused:
                        results["observations"].setdefault("not-compared", []).append(
                            {"workload": workload, "mode": label, "reason": "tracer refused, not compared"})
                    else:
                        _failed(results, f"{workload} {label} repeat {repeat}: ptrace proof missing, dominance not measured")
                    continue
                original, original_path, _, trace_tracked, trace_cache = trace_proof
                try:
                    comparison = dominance.assess(original, proof, roots, root, case=workload,
                                                  trace_tracked=trace_tracked, overlay_tracked=overlay_tracked)
                    results["checks"]["dominance"].append({
                        "name": f"{workload} / {label} / {repeat}", **comparison,
                        "cache_state": cache.comparison(trace_cache, overlay_cache),
                        "tracer_allow_network": workload in {"npm", "npm-cache-in-checkout"},
                        "trace_proof": str(original_path.relative_to(evidence)),
                        "overlay_proof": str(path.relative_to(evidence)),
                    })
                except (TypeError, ValueError) as error:
                    _failed(results, f"{workload} {label} repeat {repeat}: cannot compare: {error}")
        for data in results["measurements"][workload].values():
            data["record"] = summary(data.pop("record_samples"))
            data["skip"] = summary(data.pop("skip_samples"))


def startup(binary, evidence, results, env, tiers):
    root = evidence.parent / "matrix-startup-root"
    root.mkdir(parents=True, exist_ok=True)
    for observer, tier in [("native", None), ("ptrace", None)] + [("overlay", tier) for tier in tiers]:
        label = observer if observer != "overlay" else tier
        item = {"instrument": "driver time.perf_counter", "samples_ms": []}
        results["startup"][label] = item
        for repeat in range(1, 21):
            log = evidence / "logs" / f"startup-{label}-{repeat}"
            if observer == "native":
                status, output, seconds = execute(["/usr/bin/true"], root, env, log)
            else:
                store = evidence / "startup-stores" / f"{label}-{repeat}"
                try:
                    store.mkdir(parents=True, exist_ok=False)
                except FileExistsError:
                    item["reason"] = f"startup store already exists: {store}"
                    break
                run_env = env.copy()
                if observer == "overlay" and tier != "auto":
                    run_env["STOOP_OVERLAY_TIERS"] = tier
                command = [str(binary), "run", "--root", str(root), "--store", str(store),
                           "--key", "startup", "--observer", observer, "--", "/usr/bin/true"]
                status, output, seconds = execute(command, root, run_env, log)
                proof, _ = proof_at(store, "startup")
                provenance = (proof or {}).get("provenance") or {}
                tracer = provenance.get("tracer")
                actual_tier = selected_tier(output) if observer == "overlay" else None
                expected = "ptrace-seccomp" if observer == "ptrace" else TIERS.get(actual_tier)
                if (proof is None or expected is None or tracer != expected
                        or (observer == "overlay" and (provenance.get("contract") != 2
                                                       or (tier != "auto" and tier != actual_tier)))):
                    item["reason"] = (f"missing or wrong proof; tracer {tracer!r}; tier {actual_tier!r}; "
                                      f"expected {expected!r}; contract {provenance.get('contract')!r}; "
                                      f"exit {status}: {output.strip()}")
                    break
            if status != 0:
                item["reason"] = f"exit {status}: {output.strip()}"
                break
            item["samples_ms"].append(seconds * 1000)
        if len(item["samples_ms"]) == 20:
            ordered = sorted(item["samples_ms"])
            item["p50_ms"] = statistics.median(ordered)
            item["p95_ms"] = ordered[math.ceil(0.95 * len(ordered)) - 1]
    (evidence / "startup.json").write_text(json.dumps({
        "runner": results["runner"], "instrument": "driver time.perf_counter", "modes": results["startup"],
    }, indent=2) + "\n", encoding="utf-8")


def network_observation(binary, evidence, results, env):
    root = evidence.parent / "matrix-network-root"
    source = evidence.parent / "matrix-network-source"
    root.mkdir(parents=True, exist_ok=True)
    source.mkdir(parents=True, exist_ok=True)
    (source / "payload.txt").write_text("loopback payload\n", encoding="utf-8")
    handler = functools.partial(http.server.SimpleHTTPRequestHandler, directory=str(source))
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    observations = []
    try:
        for observer, allowed in (("ptrace", False), ("ptrace", True), ("overlay", False), ("overlay", True)):
            name = observer + ("-allow-network" if allowed else "-default")
            output = root / "received.txt"
            output.unlink(missing_ok=True)
            store = evidence / "network-stores" / name
            store.mkdir(parents=True, exist_ok=False)
            run_env = env.copy()
            argv = [str(binary), "run", "--root", str(root), "--store", str(store), "--key", "network",
                    "--observer", observer]
            if allowed:
                argv.append("--allow-network")
            argv += ["--", "curl", "--fail", "--silent", "--show-error",
                     f"http://127.0.0.1:{server.server_port}/payload.txt", "-o", "received.txt"]
            first = execute(argv, root, run_env, evidence / "logs" / f"network-{name}-record.log")
            proof, _ = proof_at(store, "network")
            second = execute(argv, root, run_env, evidence / "logs" / f"network-{name}-skip.log")
            observations.append({"mode": name, "recorded": proof is not None,
                                 "second_skipped": "stoop: skip " in second[1],
                                 "record_exit": first[0], "second_exit": second[0],
                                 "record_messages": [line for line in first[1].splitlines() if line.startswith("stoop:")],
                                 "second_messages": [line for line in second[1].splitlines() if line.startswith("stoop:")]})
    finally:
        server.shutdown()
        server.server_close()
        thread.join()
    results["observations"]["net-loopback"] = observations


def fallback_control(binary, evidence, results, env, tiers):
    root = evidence.parent / "matrix-exit-root"
    root.mkdir(parents=True, exist_ok=True)
    for observer, tier in [("ptrace", None)] + [("overlay", tier) for tier in tiers]:
        label = observer if observer == "ptrace" else tier
        run_env = env.copy()
        if observer == "overlay" and tier != "auto":
            run_env["STOOP_OVERLAY_TIERS"] = tier
        store = evidence / "exit-stores" / label
        store.mkdir(parents=True, exist_ok=False)
        argv = [str(binary), "run", "--root", str(root), "--store", str(store), "--key", "exit-seven",
                "--observer", observer, "--", "sh", "-c", "echo MATRIX_EXIT_RAN; exit 7"]
        code, text, _ = execute(argv, root, run_env, evidence / "logs" / f"exit-seven-{label}.log")
        proof, _ = proof_at(store, "exit-seven")
        ran = "MATRIX_EXIT_RAN" in text
        results["observations"].setdefault("exit-seven", []).append({
            "mode": label, "exit": code, "command_ran": ran, "proof_recorded": proof is not None,
            "tier": selected_tier(text) if observer == "overlay" else None,
            "reason": [line for line in text.splitlines() if "not traced" in line]})
        if code != 7 or not ran:
            _failed(results, f"exit-seven {label}: expected command to run with exit 7, got {code}")


def file_command(binary, evidence, results, env, tiers):
    root = evidence.parent / "matrix-file-command-root"
    root.mkdir(parents=True, exist_ok=True)
    for tier in tiers:
        output = evidence / f"gha-output-{tier}"
        output.write_bytes(b"")
        store = evidence / "file-command-stores" / tier
        store.mkdir(parents=True, exist_ok=False)
        run_env = env.copy()
        run_env["GITHUB_OUTPUT"] = str(output)
        if tier != "auto":
            run_env["STOOP_OVERLAY_TIERS"] = tier
        command = [str(binary), "run", "--root", str(root), "--store", str(store), "--key", "gha",
                   "--observer", "overlay", "--", sys.executable, "-c",
                   "import os; open(os.environ['GITHUB'+'_OUTPUT'],'a').write('matrix=seen\\n'); print('FILE_COMMAND_EXECUTED')"]
        first = execute(command, root, run_env, evidence / "logs" / f"file-command-{tier}-first.log")
        second = execute(command, root, run_env, evidence / "logs" / f"file-command-{tier}-second.log")
        proof, _ = proof_at(store, "gha")
        passed = (first[0] == second[0] == 0 and "FILE_COMMAND_EXECUTED" in first[1]
                  and "FILE_COMMAND_EXECUTED" in second[1] and proof is None
                  and output.read_text(encoding="utf-8") == "matrix=seen\nmatrix=seen\n")
        results["checks"]["file_command"].append({"name": tier, "passed": passed,
                                                   "detail": f"proof={proof is not None}; see logs/file-command-{tier}-*.log"})


def tool_boundary(binary, evidence, results, env):
    """Observe a checkout while files in both tool directories change."""
    root = evidence.parent / "matrix-tool-boundary-root"
    root.mkdir(parents=True, exist_ok=True)
    tool_roots = [Path(env["HOME"]) / ".cargo", Path(env["RUNNER_TOOL_CACHE"])]
    for path in tool_roots:
        if not path.is_dir() or path.resolve() == root.resolve() or root.resolve() in path.resolve().parents:
            raise RuntimeError(f"tool directory missing or inside checkout: {path}")
    rows = results["observations"].setdefault("tool-boundary", [])
    with ExitStack() as stack:
        paths = [Path(stack.enter_context(tempfile.TemporaryDirectory(prefix="stoop-matrix-", dir=parent))) / "input"
                 for parent in tool_roots]
        script = "import pathlib,sys; [pathlib.Path(p).read_bytes() for p in sys.argv[1:]]; print('MATRIX_TOOL_READ_OK')"
        for observer in ("ptrace", "overlay"):
            for path in paths:
                path.write_text("before\n", encoding="utf-8")
            store = evidence / "tool-boundary-stores" / observer
            store.mkdir(parents=True, exist_ok=False)
            argv = [str(binary), "run", "--root", str(root), "--store", str(store),
                    "--key", "tool-boundary", "--observer", observer, "--",
                    sys.executable, "-c", script, *map(str, paths)]
            first = execute(argv, root, env, evidence / "logs" / f"tool-boundary-{observer}-record.log")
            proof, _ = proof_at(store, "tool-boundary")
            original_view = (proof or {}).get("view")
            for path in paths:
                path.write_text("after\n", encoding="utf-8")
            second = execute(argv, root, env, evidence / "logs" / f"tool-boundary-{observer}-replay.log")
            replay_proof, _ = proof_at(store, "tool-boundary", latest=True)
            skipped = "stoop: skip " in second[1]
            ran_again = "MATRIX_TOOL_READ_OK" in second[1]
            view_unchanged = (bool(original_view) and (replay_proof or {}).get("view") == original_view and skipped
                              if observer == "overlay" else None)
            provenance = ((replay_proof or proof or {}).get("provenance") or {})
            tier = selected_tier(first[1]) if observer == "overlay" else None
            row = {"observer": observer, "tool_directories": ["HOME/.cargo", "RUNNER_TOOL_CACHE"],
                   "record_exit": first[0], "replay_exit": second[0],
                   "command_ran": "MATRIX_TOOL_READ_OK" in first[1], "proof_recorded": proof is not None,
                   "skipped": skipped, "view_unchanged": view_unchanged,
                   "replay_outcome": "skipped" if skipped else "ran again" if ran_again else "not observed",
                   "expected": "skip with unchanged view" if observer == "overlay" else "observation only",
                   "tier": tier, "tracer": provenance.get("tracer"),
                   "reason": [line for line in (first[1] + "\n" + second[1]).splitlines()
                              if "not traced" in line or "view" in line.lower() and "changed" in line.lower()]}
            rows.append(row)
            if observer == "overlay" and (first[0] != 0 or second[0] != 0 or not row["command_ran"]
                    or provenance.get("tracer") != TIERS.get(tier) or tier not in TIERS
                    or provenance.get("contract") != 2 or not view_unchanged):
                _failed(results, "tool-boundary overlay: expected a recorded proof and unchanged-view skip")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--binary", required=True, type=Path)
    parser.add_argument("--repeats", type=int, required=True)
    parser.add_argument("--tiers", default="auto")
    parser.add_argument("--runner", required=True)
    parser.add_argument("--workloads", default=",".join(fixtures.LINUX_WORKLOADS))
    parser.add_argument("--no-supplemental", action="store_true")
    args = parser.parse_args()
    tiers = [tier.strip() for tier in args.tiers.split(",") if tier.strip()]
    workloads = [name.strip() for name in args.workloads.split(",") if name.strip()]
    if (args.repeats < 1 or not tiers or any(tier not in {*TIERS, "auto"} for tier in tiers)
            or len(set(tiers)) != len(tiers) or not workloads
            or any(name not in fixtures.LINUX_WORKLOADS for name in workloads)):
        raise SystemExit("repeats must be positive and tiers and workloads must be valid")
    binary = args.binary.resolve()
    evidence = Path(os.environ["RUNNER_TEMP"]) / "matrix-evidence"
    evidence.mkdir(parents=True, exist_ok=True)
    results = {"runner": args.runner, "sha": os.environ.get("GITHUB_SHA"), "measurements": {},
               "startup": {}, "checks": {name: [] for name in ("dominance", "reuse", "file_command", "teardown")},
               "failures": [], "observations": {}}
    if "MATRIX_SHELL_SOFT" in os.environ and "MATRIX_SHELL_HARD" in os.environ:
        results["observations"]["step-shell-limits"] = {
            "soft": os.environ["MATRIX_SHELL_SOFT"], "hard": os.environ["MATRIX_SHELL_HARD"]}
    env = environment(binary)
    failed_setup = False
    try:
        seed = evidence.parent / "matrix-seed"
        fixtures.prepare(Path(os.environ["GITHUB_WORKSPACE"]), seed, workloads)
        run_corpus(binary, seed, evidence, results, env, args.repeats, tiers, workloads)
        if args.runner in {"ubuntu-24.04", "ubuntu-24.04-arm"} and not args.no_supplemental:
            tool_boundary(binary, evidence, results, env)
            results["observations"]["rename-cases"] = rename_cases.observe(binary, evidence, env, execute, proof_at)
        if not args.no_supplemental:
            startup(binary, evidence, results, env, tiers)
            network_observation(binary, evidence, results, env)
            fallback_control(binary, evidence, results, env, tiers)
            file_command(binary, evidence, results, env, tiers)
        mounts = Path("/proc/self/mountinfo").read_text(encoding="utf-8")
        remaining = [line for line in mounts.splitlines() if str(evidence.parent / "matrix-work") in line]
        results["checks"]["teardown"].append({"name": "normal exit mount cleanup", "passed": not remaining,
                                               "detail": "\n".join(remaining)})
    except (OSError, RuntimeError, ValueError, subprocess.SubprocessError) as error:
        results["infrastructure_error"] = str(error)
        _failed(results, f"matrix driver could not complete: {error}")
        failed_setup = True
    finally:
        (evidence / "results.json").write_text(json.dumps(results, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return int(failed_setup)


if __name__ == "__main__":
    sys.exit(main())
