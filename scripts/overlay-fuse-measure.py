#!/usr/bin/env python3
"""Collect non-gating overlay timings in a private runner-temp fixture."""

import argparse
import hashlib
import json
import math
import os
from pathlib import Path
import platform
import re
import select
import shutil
import signal
import subprocess
import sys
import tempfile
import time


FUSE_TIERS = ("fuse-userns", "fuse-sudo", "fuse-host")
CASES = [("native", "native", "native-direct", None)] + [
    (f"{tier}-{profile}", tier, profile, "cached" if tier in FUSE_TIERS else None)
    for tier in ("nfs-sudo", *FUSE_TIERS)
    for profile in ("before-release", "standard-release")
] + [
    (f"{tier}-instrumented-release-{mode}", tier, "instrumented-release", mode)
    for tier in FUSE_TIERS for mode in ("cached", "zero")
] + [
    (f"{tier}-{profile}-make-sample-{sample}", tier, profile,
     "cached" if tier in FUSE_TIERS else None)
    for tier in ("nfs-sudo", *FUSE_TIERS)
    for sample in range(1, 6)
    for profile in ("before-release", "standard-release")
]
WORKLOADS = ("walk", "jest", "phases", "make")
PHASES = ("walk-cold", "stat-after-walk", "read-cold", "stat-warm-1",
          "stat-warm-2", "read-warm", "negative-cold", "negative-warm",
          "stat-one-file", "read-one-file", "missing-one-name")


def workloads(case_id, profile):
    if "-make-sample-" in case_id:
        return ("make",)
    if profile == "native-direct":
        return WORKLOADS
    if profile == "instrumented-release":
        return ("walk", "jest")
    return ("walk", "jest", "phases")
# The release before the Linux helper retried a busy unmount answered a runner daemon's brief hold on
# a mounted root with this message. Such a "before-release" row is run once more from a fresh fixture.
BASELINE_TEARDOWN_RACE = "overlay teardown or observation failed: NFS teardown failed"
PAYLOAD = b"abcdefgh"

# Outside each observed root, so the workload implementation is not one of the
# 20,000 inputs. Both invocations use exactly the same command and environment.
WORKER = r'''import json
import os
from pathlib import Path
import stat
import time
import subprocess
import sys

mode = sys.argv[1]
if mode == "walk":
    files = directories = size = 0
    for directory, children, names in os.walk("."):
        directories += len(children)
        for name in names:
            path = os.path.join(directory, name)
            info = os.stat(path, follow_symlinks=False)
            if not stat.S_ISREG(info.st_mode) or info.st_size != 8:
                raise RuntimeError("unexpected file: " + path)
            with open(path, "rb") as stream:
                data = stream.read()
            if data != b"abcdefgh":
                raise RuntimeError("unexpected content: " + path)
            files += 1
            size += len(data)
    if (directories, files, size) != (200, 20000, 160000):
        raise RuntimeError("unexpected walk counts: " + repr((directories, files, size)))
    print("WALK_OK directories=200 files=20000 bytes=160000", flush=True)
elif mode == "phases":
    paths = []

    def phase(name, action):
        start = time.perf_counter()
        count = action()
        print(f"BENCH {name} {int((time.perf_counter() - start) * 1000)} ms {count} ops", flush=True)

    def walk():
        for directory, _, names in os.walk("."):
            paths.extend(os.path.join(directory, name) for name in names)
        return len(paths)

    def stats(items):
        for path in items:
            os.stat(path)
        return len(items)

    def reads(items):
        for path in items:
            with open(path, "rb") as stream:
                stream.read()
        return len(items)

    def missing(items):
        for path in items:
            os.path.exists(path + ".missing")
        return len(items)

    phase("walk-cold", walk)
    phase("stat-after-walk", lambda: stats(paths))
    phase("read-cold", lambda: reads(paths))
    phase("stat-warm-1", lambda: stats(paths))
    phase("stat-warm-2", lambda: stats(paths))
    phase("read-warm", lambda: reads(paths))
    phase("negative-cold", lambda: missing(paths))
    phase("negative-warm", lambda: missing(paths))
    repeated = [paths[0]] * 20000
    phase("stat-one-file", lambda: stats(repeated))
    phase("read-one-file", lambda: reads(repeated))
    phase("missing-one-name", lambda: missing(repeated))
    if len(paths) != 20000:
        raise RuntimeError(f"expected 20000 files, got {len(paths)}")
    print("PHASES_OK files=20000", flush=True)
elif mode == "make":
    subprocess.run(["make", "-j4"], check=True)
    result = subprocess.run(["./app"], check=True, text=True, capture_output=True)
    if result.stdout.strip() != "sum=120":
        raise RuntimeError(f"unexpected parallel build result: {result.stdout!r}")
    print("MAKE_OK jobs=4 sources=16 sum=120", flush=True)
elif mode == "jest":
    install = subprocess.run([sys.argv[2], "ci", "--offline", "--ignore-scripts",
                              "--no-audit", "--no-fund", "--progress=false"])
    if install.returncode:
        raise SystemExit(install.returncode)
    jest = subprocess.run([str(Path.cwd() / "node_modules/.bin/jest"),
                           "--runInBand", "--ci", "--no-cache", "--json"],
                          stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    print(jest.stderr, end="", flush=True)
    if jest.returncode:
        print(jest.stdout, end="", flush=True)
        raise SystemExit(jest.returncode)
    try:
        result = json.loads(jest.stdout)
    except (TypeError, ValueError) as error:
        print(jest.stdout, end="", flush=True)
        raise SystemExit("Jest did not return JSON: " + str(error))
    if (result.get("success") is not True or result.get("numTotalTests") != 1
            or result.get("numPassedTests") != 1 or result.get("numFailedTests") != 0
            or result.get("numPendingTests") != 0):
        print(jest.stdout, end="", flush=True)
        raise SystemExit("Jest result did not prove the expected passing test")
    print("JEST_OK total=1 passed=1 failed=0", flush=True)
else:
    raise SystemExit("unknown workload")
'''


def wait_pidfd(pidfd, timeout):
    poller = select.poll()
    poller.register(pidfd, select.POLLIN)
    deadline = time.monotonic() + timeout
    while True:
        try:
            events = poller.poll(max(0, math.ceil((deadline - time.monotonic()) * 1000)))
        except InterruptedError:
            continue
        if events:
            if any(event & select.POLLIN for _, event in events):
                return True
            raise OSError(f"unexpected pidfd poll events: {events}")
        if time.monotonic() >= deadline:
            return False


def run_to_log(command, *, cwd, env, log, timeout):
    result = {"exit_code": None, "timed_out": False, "error": None, "elapsed_seconds": None}
    with log.open("w", encoding="utf-8") as output:
        try:
            if sys.platform != "linux":
                raise OSError("pidfd timing requires Linux")
            probe_fd = os.pidfd_open(os.getpid(), 0)
            os.close(probe_fd)
        except (AttributeError, OSError) as error:
            result["error"] = f"pidfd timing unavailable: {error}"
            print(result["error"], file=output)
            return result

        started = time.monotonic()
        try:
            process = subprocess.Popen(
                command, cwd=cwd, env=env, stdin=subprocess.DEVNULL,
                stdout=output, stderr=subprocess.STDOUT, start_new_session=True,
            )
        except OSError as error:
            result["error"] = str(error)
            print(f"Could not start command: {error}", file=output)
            return result

        def kill_group(sig):
            try:
                os.killpg(process.pid, sig)
            except ProcessLookupError:
                pass

        def reap_without_pidfd():
            # This fallback is cleanup only; its result is never a timing.
            try:
                kill_group(signal.SIGKILL)
                process.wait(timeout=5)
            except (OSError, subprocess.TimeoutExpired) as error:
                result["error"] += f"; child cleanup failed: {error}"

        try:
            pidfd = os.pidfd_open(process.pid, 0)
        except OSError as error:
            result["error"] = f"pidfd timing unavailable for child: {error}"
            print(result["error"], file=output, flush=True)
            reap_without_pidfd()
        else:
            try:
                ready = wait_pidfd(pidfd, timeout)
                if ready:
                    result["elapsed_seconds"] = time.monotonic() - started
                else:
                    result["timed_out"] = True
                    print(f"Command timed out after {timeout} seconds", file=output, flush=True)
                    kill_group(signal.SIGTERM)
                    ready = wait_pidfd(pidfd, 5)
                    # The parent can exit before other members of its group.
                    kill_group(signal.SIGKILL)
                    if not ready:
                        ready = wait_pidfd(pidfd, 5)
                    if not ready:
                        result["error"] = "child did not exit after SIGKILL"
                if ready:
                    process.wait()
            except OSError as error:
                result["error"] = f"pidfd wait failed: {error}"
                print(result["error"], file=output, flush=True)
                reap_without_pidfd()
            finally:
                os.close(pidfd)
        result["exit_code"] = process.returncode
    return result


def show_log(label, path, result):
    print(f"--- {label} exit={result['exit_code']} log={path} ---", flush=True)
    text = path.read_text(encoding="utf-8", errors="replace")
    # The complete log remains at the printed path for CI artifact collection.
    if len(text) > 24000:
        print(f"[log truncated in console; {len(text)} characters on disk]", flush=True)
        text = text[-24000:]
    print(text, end="" if text.endswith("\n") else "\n", flush=True)


def clean_environment(scratch):
    excluded = ("STOOP_", "GIT_", "NPM_CONFIG_", "npm_config_")
    env = {key: value for key, value in os.environ.items()
           if not key.startswith(excluded)
           and key not in ("GITHUB_ACTIONS", "RUNNER_TEMP", "NODE_OPTIONS", "NODE_ENV")}
    home = scratch / "home"
    config = scratch / "xdg"
    home.mkdir()
    config.mkdir()
    env.update({
        "HOME": str(home), "XDG_CONFIG_HOME": str(config), "CI": "true",
        "STOOP_DEBUG": "1", "STOOP_REPORT": "off",
        "DO_NOT_TRACK": "1", "PYTHONDONTWRITEBYTECODE": "1",
    })
    return env


def note_unavailable(row, reason, log):
    row.update(status="unavailable", error=reason)
    log.write_text(reason + "\n", encoding="utf-8")
    print(f"{row['case_id']}/{row['workload']}/{row['invocation']}: {reason}", flush=True)


def make_walk(root):
    root.mkdir(parents=True)
    for number in range(200):
        directory = root / f"dir-{number:03d}"
        directory.mkdir()
        for item in range(100):
            (directory / f"file-{item:03d}").write_bytes(PAYLOAD)


def prepare_jest(seed, cache, npm, env, log, timeout):
    if not npm:
        log.write_text("npm was not found in PATH\n", encoding="utf-8")
        return "npm was not found in PATH"
    seed.mkdir()
    cache.mkdir()
    (seed / "package.json").write_text(json.dumps({
        "name": "stoop-overlay-measure-fixture", "version": "1.0.0", "private": True,
        "devDependencies": {"jest": "29.7.0"},
    }, indent=2) + "\n", encoding="utf-8")
    (seed / "sum.js").write_text("module.exports = (a, b) => a + b;\n", encoding="utf-8")
    (seed / "sum.test.js").write_text(
        "const sum = require('./sum');\ntest('adds two numbers', () => expect(sum(19, 23)).toBe(42));\n",
        encoding="utf-8",
    )
    warm_env = dict(env, npm_config_cache=str(cache))
    result = run_to_log([npm, "install", "--ignore-scripts", "--no-audit", "--no-fund",
                         "--progress=false"], cwd=seed, env=warm_env, log=log, timeout=timeout)
    show_log("npm warm cache", log, result)
    if result["error"] or result["timed_out"] or result["exit_code"] != 0:
        return (f"npm cache setup failed: exit={result['exit_code']}, "
                f"timed_out={result['timed_out']}, error={result['error']}")
    try:
        lock = json.loads((seed / "package-lock.json").read_text(encoding="utf-8"))
        installed = lock["packages"]["node_modules/jest"]["version"]
        if installed != "29.7.0":
            return f"package lock resolved Jest {installed!r}, expected 29.7.0"
    except (OSError, ValueError, KeyError, TypeError) as error:
        return f"cannot verify Jest package lock: {error}"
    offline_log = log.with_name("npm-offline-preflight.log")
    offline = run_to_log([npm, "ci", "--offline", "--ignore-scripts", "--no-audit",
                          "--no-fund", "--progress=false"], cwd=seed, env=warm_env,
                         log=offline_log, timeout=timeout)
    show_log("npm offline cache preflight", offline_log, offline)
    if offline["error"] or offline["timed_out"] or offline["exit_code"] != 0:
        return (f"npm offline cache preflight failed: exit={offline['exit_code']}, "
                f"timed_out={offline['timed_out']}, error={offline['error']}; log={offline_log}")
    return None


def make_jest(root, seed, cache, warmed_cache):
    root.mkdir(parents=True)
    for name in ("package.json", "package-lock.json", "sum.js", "sum.test.js"):
        shutil.copy2(seed / name, root / name)
    shutil.copytree(warmed_cache, cache)

def make_c_build(root):
    root.mkdir(parents=True)
    (root / "Makefile").write_text(
        "OBJ = main.o " + " ".join(f"part{i}.o" for i in range(16)) + "\n"
        "app: $(OBJ)\n\t$(CC) $(OBJ) -o $@\n",
        encoding="utf-8",
    )
    for i in range(16):
        (root / f"part{i}.c").write_text(f"int part{i}(void) {{ return {i}; }}\n", encoding="utf-8")
    declarations = "".join(f"int part{i}(void);\n" for i in range(16))
    expression = " + ".join(f"part{i}()" for i in range(16))
    (root / "main.c").write_text(
        f'#include <stdio.h>\n{declarations}int main(void) {{ printf("sum=%d\\n", {expression}); return 0; }}\n',
        encoding="utf-8",
    )



def classify(row, text, process, first):
    tier, workload, invocation = row["tier_requested"], row["workload"], row["invocation"]
    row["exit_code"] = process["exit_code"]
    markers = re.findall(r"^stoop: overlay frontend=(fuse|nfs) tier=(fuse-userns|fuse-sudo|nfs-sudo|fuse-host)$",
                         text, re.MULTILINE)
    selected = {name for frontend, name in markers
                if frontend == ("nfs" if name == "nfs-sudo" else "fuse")}
    if len(selected) == 1:
        row.update(actual_tier=next(iter(selected)), actual_tier_source="log")
    key = workload
    recorded = bool(re.search(rf"^stoop: recorded [0-9]+ inputs for {key}$", text, re.MULTILINE))
    skipped = bool(re.search(rf"^stoop: skip {key}:", text, re.MULTILINE))
    if tier == "native":
        row.update(state="native", actual_tier="native", actual_tier_source="direct")
    elif recorded != skipped:
        row["state"] = "record" if recorded else "skip"
    expected_marker = {
        "walk": "WALK_OK directories=200 files=20000 bytes=160000",
        "jest": "JEST_OK total=1 passed=1 failed=0",
        "phases": "PHASES_OK files=20000",
        "make": "MAKE_OK jobs=4 sources=16 sum=120",
    }[workload]
    marker_ok = expected_marker in text.splitlines()
    phase_rows = re.findall(r"^BENCH ([a-z0-9-]+) ([0-9]+) ms ([0-9]+) ops$", text, re.MULTILINE)
    if workload == "phases" and phase_rows:
        row["phases_ms"] = {name: int(ms) for name, ms, _ in phase_rows}
    reasons = []
    if workload == "phases" and marker_ok:
        if [name for name, _, _ in phase_rows] != list(PHASES) or any(
                int(count) != 20000 for _, _, count in phase_rows):
            reasons.append("benchmark phases or operation counts are incomplete")
    if process["error"]:
        reasons.append("command could not start: " + process["error"])
    if process["timed_out"]:
        reasons.append("command timed out")
    if process["exit_code"] not in (None, 0):
        reasons.append(f"command exited {process['exit_code']}")
    if tier != "native":
        if len(selected) > 1:
            reasons.append("multiple overlay tiers reported")
        if row["state"] == "skip":
            # A skip replays the recorded log, which holds the workload's result; the result
            # shows a run only when the replay notice is missing.
            if marker_ok and "stoop: replaying the log" not in text:
                reasons.append("a skipped command unexpectedly emitted a workload result")
            if (not first or first["status"] != "ok" or first["state"] != "record"
                    or first["actual_tier"] != tier):
                reasons.append("skip has no verified preceding record from this tier")
            elif not selected:
                # A skip does not launch the overlay, so its tier is tied to the
                # verified record in this fresh, private store rather than invented.
                row.update(actual_tier=tier, actual_tier_source="preceding_record")
        elif row["state"] == "record":
            if not marker_ok:
                reasons.append("workload result is missing")
            if not selected:
                reasons.append("selected-tier marker is missing")
        else:
            reasons.append("record/skip marker is missing or ambiguous")
        if row["actual_tier"] is not None and row["actual_tier"] != tier:
            reasons.append(f"reported tier {row['actual_tier']} differs from requested {tier}")
        if invocation == 1 and row["state"] != "record":
            reasons.append("first invocation did not record a proof")
    elif not marker_ok:
        reasons.append("workload result is missing")
    if row["requested_validity"] is not None:
        modes = set(re.findall(r"^stoop: fuse validity=(cached|zero)$", text, re.MULTILINE))
        if len(modes) > 1:
            reasons.append("multiple FUSE validity modes reported")
        elif modes:
            row.update(actual_validity=next(iter(modes)), actual_validity_source="log")
        elif (row["state"] == "skip" and first and first["status"] == "ok"
              and first["actual_validity"] == row["requested_validity"]):
            # A skip uses the separately keyed proof from the verified first run.
            row.update(actual_validity=first["actual_validity"],
                       actual_validity_source="preceding_record")
        if row["actual_validity"] != row["requested_validity"]:
            reasons.append(f"requested validity {row['requested_validity']}; "
                           f"observed {row['actual_validity'] or 'no validity marker'}")
    row["expected_state"] = "native" if tier == "native" else ("record" if invocation == 1 else "skip")
    row["expected_state_matched"] = row["state"] == row["expected_state"]
    if not row["expected_state_matched"]:
        reasons.append(f"expected {row['expected_state']}, observed {row['state']}")
    if reasons:
        row["status"] = ("unavailable" if process["error"] or process["timed_out"]
                         or "overlay could not start:" in text else "failed")
        row["error"] = "; ".join(reasons)
    else:
        row["status"] = "ok"
        row["elapsed_seconds"] = round(process["elapsed_seconds"], 6)
    return row


def mountpoints_below(root):
    mounts = []
    try:
        lines = Path("/proc/self/mountinfo").read_text(encoding="utf-8").splitlines()
    except OSError:
        return None
    for line in lines:
        fields = line.split(" - ", 1)[0].split()
        if len(fields) < 5:
            continue
        name = re.sub(r"\\([0-7]{3})", lambda match: chr(int(match.group(1), 8)), fields[4])
        path = Path(name)
        if path == root or root in path.parents:
            mounts.append(path)
    return sorted(mounts, key=lambda path: len(path.parts), reverse=True)


def cleanup(scratch, env, log):
    # Only paths beneath the mkdtemp directory can be unmounted or removed.
    mounts = mountpoints_below(scratch)
    if mounts is None:
        log.write_text("Cannot inspect mountinfo; scratch retained: " + str(scratch) + "\n", encoding="utf-8")
        return "mountinfo unavailable; retained scratch " + str(scratch)
    with log.open("w", encoding="utf-8") as output:
        for mount in mounts:
            helpers = []
            if shutil.which("fusermount3"):
                helpers.append([shutil.which("fusermount3"), "-uz", str(mount)])
            if shutil.which("sudo"):
                helpers.append([shutil.which("sudo"), "-n", "umount", "-l", str(mount)])
            for command in helpers:
                try:
                    result = subprocess.run(command, stdin=subprocess.DEVNULL, stdout=output,
                                            stderr=subprocess.STDOUT, env=env, timeout=10)
                    print(f"unmount {mount}: exit {result.returncode}", file=output, flush=True)
                except (OSError, subprocess.TimeoutExpired) as error:
                    print(f"unmount {mount}: {error}", file=output, flush=True)
                if mount not in (mountpoints_below(scratch) or []):
                    break
        remaining = mountpoints_below(scratch)
        if remaining is None or remaining:
            print(f"scratch retained, remaining mounts: {remaining}", file=output)
            return "scratch retained because mounts remain or mountinfo became unavailable"
        try:
            shutil.rmtree(scratch)
        except OSError as error:
            print(f"scratch cleanup failed: {error}", file=output)
            # Elevated cleanup is limited to the newly created scratch root.
            sudo = shutil.which("sudo")
            if not sudo:
                return f"scratch cleanup failed: {error}; retained {scratch}"
            try:
                result = subprocess.run([sudo, "-n", "rm", "-rf", "--", str(scratch)],
                                        stdin=subprocess.DEVNULL, stdout=output,
                                        stderr=subprocess.STDOUT, env=env, timeout=30)
            except (OSError, subprocess.TimeoutExpired) as cleanup_error:
                return f"scratch cleanup failed: {cleanup_error}; retained {scratch}"
            if result.returncode or scratch.exists():
                return f"scratch cleanup failed: sudo exit {result.returncode}; retained {scratch}"
        print("scratch removed", file=output)
    return None


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("stoop", help="path to the release musl stoop binary")
    parser.add_argument("--before-stoop", required=True,
                        help="release binary built from baseline commit 45032cc8")
    parser.add_argument("--instrumented-stoop", required=True,
                        help="optimized musl release binary built with fault-injection and debug assertions")
    parser.add_argument("--output-dir", required=True, help="new directory under RUNNER_TEMP or the system temp directory")
    parser.add_argument("--timeout", type=int, default=1800, help="per-command safety timeout in seconds")
    args = parser.parse_args()
    if args.timeout <= 0:
        parser.error("--timeout must be positive")
    temp_root = Path(os.environ.get("RUNNER_TEMP") or tempfile.gettempdir()).resolve(strict=True)
    output = Path(args.output_dir).resolve()
    if output == temp_root or temp_root not in output.parents:
        parser.error(f"--output-dir must be a new directory below {temp_root}")
    output.mkdir(parents=False, exist_ok=False)
    logs = output / "logs"
    logs.mkdir()
    scratch = Path(tempfile.mkdtemp(prefix="stoop-overlay-measure-", dir=temp_root)).resolve()
    results_file = output / "results.json"
    rows = [{"case_id": case_id, "tier_requested": tier, "build_profile": profile,
             "requested_validity": mode, "actual_validity": None, "actual_validity_source": None,
             "sample": int(case_id.rsplit("-", 1)[-1]) if "-make-sample-" in case_id else 1,
             "workload": workload, "invocation": invocation, "status": "pending",
             "state": "unknown", "actual_tier": None, "actual_tier_source": None,
             "exit_code": None, "elapsed_seconds": None,
             "log": f"logs/{case_id}-{workload}-{invocation}.log", "error": None}
            for case_id, tier, profile, mode in CASES
            for workload in workloads(case_id, profile) for invocation in (1, 2)]
    results = {"architecture": platform.machine(), "system": platform.system(),
               "timeout_seconds": args.timeout,
               "build_labels_source": "caller-supplied paths; optimization, libc and assertion settings are not inspected",
               "fuse_conf": {}, "setup": {}, "runs": rows, "cleanup_error": None}

    def save():
        results_file.write_text(json.dumps(results, indent=2, sort_keys=True) + "\n", encoding="utf-8")

    try:
        try:
            results["fuse_conf"] = {"status": "ok", "path": "/etc/fuse.conf",
                                    "contents": Path("/etc/fuse.conf").read_text(encoding="utf-8", errors="replace")}
        except OSError as error:
            results["fuse_conf"] = {"status": "unavailable", "path": "/etc/fuse.conf", "error": str(error)}
        print("FUSE_CONF " + json.dumps(results["fuse_conf"], sort_keys=True), flush=True)
        env = clean_environment(scratch)
        worker = scratch / "workload.py"
        worker.write_text(WORKER, encoding="utf-8")
        seed, warmed_cache = scratch / "seed", scratch / "npm-cache"
        npm = shutil.which("npm")
        node = shutil.which("node")
        for name, program in (("node", node), ("npm", npm)):
            path = logs / f"{name}-version.log"
            if program:
                version = run_to_log([program, "--version"], cwd=scratch, env=env, log=path, timeout=args.timeout)
                results["setup"][name] = {"path": program, "exit_code": version["exit_code"],
                                          "output": path.read_text(encoding="utf-8", errors="replace").strip(),
                                          "error": version["error"] or ("timed out" if version["timed_out"] else None)}
            else:
                path.write_text(f"{name} was not found in PATH\n", encoding="utf-8")
                results["setup"][name] = {"path": None, "exit_code": None, "error": "not found in PATH"}
        warm_log = logs / "npm-warm.log"
        try:
            jest_error = prepare_jest(seed, warmed_cache, npm, env, warm_log, args.timeout)
        except OSError as error:
            jest_error = f"npm fixture setup failed: {error}"
            warm_log.write_text(jest_error + "\n", encoding="utf-8")
        results["setup"]["jest_cache"] = {"status": "ok" if jest_error is None else "unavailable",
                                          "error": jest_error, "log": "logs/npm-warm.log"}
        binaries = {}
        for profile, supplied in (("standard-release", args.stoop),
                                  ("instrumented-release", args.instrumented_stoop),
                                  ("before-release", args.before_stoop)):
            path = Path(supplied).resolve()
            entry = {"path": str(path), "sha256": None, "error": None,
                     "supplied_profile": ("optimized release musl, fault-injection, debug assertions"
                                          if profile == "instrumented-release" else "release musl")}
            if not path.is_file() or not os.access(path, os.X_OK):
                entry["error"] = f"stoop binary is not executable: {path}"
            else:
                try:
                    digest = hashlib.sha256()
                    with path.open("rb") as stream:
                        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
                            digest.update(chunk)
                    entry["sha256"] = digest.hexdigest()
                except OSError as error:
                    entry["error"] = f"cannot read stoop binary {path}: {error}"
            binaries[profile] = entry
        if (binaries["standard-release"]["sha256"] is not None
                and binaries["standard-release"]["sha256"] == binaries["instrumented-release"]["sha256"]):
            for entry in binaries.values():
                entry["error"] = "standard and instrumented binaries have identical content"
        results["setup"]["stoop_binaries"] = binaries
        save()
        for case_id, tier, profile, mode in CASES:
            binary = None if tier == "native" else Path(binaries[profile]["path"])
            binary_error = None if tier == "native" else binaries[profile]["error"]
            for workload in workloads(case_id, profile):
                pair = [row for row in rows if row["case_id"] == case_id and row["workload"] == workload]
                fixture = scratch / case_id / workload
                store = scratch / "stores" / case_id / workload
                cache = scratch / "tier-caches" / case_id
                attempts = 2 if tier != "native" and profile == "before-release" else 1
                initial = [dict(row) for row in pair]
                for attempt in range(attempts):
                    if attempt:
                        for row, saved in zip(pair, initial):
                            row.clear()
                            row.update(saved)
                        for stale in (fixture, store, cache):
                            shutil.rmtree(stale, ignore_errors=True)
                    error = jest_error if workload == "jest" else None
                    if binary_error:
                        error = binary_error
                    if tier != "native" and sys.platform != "linux":
                        error = "overlay tiers require Linux"
                    if not error:
                        try:
                            if workload in ("walk", "phases"):
                                make_walk(fixture)
                            elif workload == "make":
                                make_c_build(fixture)
                            else:
                                make_jest(fixture, seed, cache, warmed_cache)
                        except OSError as exception:
                            error = f"{workload} fixture setup failed: {exception}"
                    run_env = dict(env)
                    if workload == "jest":
                        run_env["npm_config_cache"] = str(cache)
                    if tier != "native":
                        run_env["STOOP_OVERLAY_TIERS"] = tier
                    if mode == "zero":
                        run_env["STOOP_FUSE_ZERO_CACHE"] = "1"
                    workload_command = [sys.executable, "-u", str(worker), workload]
                    if workload == "jest":
                        workload_command.append(npm or "npm")
                    command = workload_command if tier == "native" else [
                        str(binary), "run", "--root", str(fixture), "--store", str(store),
                        "--observer", "overlay", "--key", workload, "--", *workload_command,
                    ]
                    for row in pair:
                        log = output / row["log"]
                        if error:
                            note_unavailable(row, error, log)
                        else:
                            process = run_to_log(command, cwd=fixture, env=run_env, log=log, timeout=args.timeout)
                            show_log(f"{case_id}/{workload}/{row['invocation']}", log, process)
                            classify(row, log.read_text(encoding="utf-8", errors="replace"), process,
                                     pair[0] if row["invocation"] == 2 else None)
                        print("RESULT " + json.dumps(row, sort_keys=True), flush=True)
                        save()
                    if attempt + 1 < attempts and any(
                            row.get("status") == "failed"
                            and BASELINE_TEARDOWN_RACE in (output / row["log"]).read_text(
                                encoding="utf-8", errors="replace")
                            for row in pair):
                        results.setdefault("retries", []).append(
                            {"case_id": case_id, "workload": workload, "reason": BASELINE_TEARDOWN_RACE})
                        print(f"RETRY {case_id}/{workload}: {BASELINE_TEARDOWN_RACE}", flush=True)
                        for row in pair:
                            log = output / row["log"]
                            if log.exists():
                                log.rename(log.with_name(f"{log.name}.attempt{attempt + 1}"))
                        continue
                    break
    finally:
        try:
            results["cleanup_error"] = cleanup(scratch, os.environ.copy(), logs / "cleanup.log")
        except OSError as error:
            results["cleanup_error"] = f"cleanup failed: {error}; retained {scratch}"
        save()
        print(f"RESULTS_JSON={results_file}", flush=True)
        print(f"LOG_DIRECTORY={logs}", flush=True)
        if results["cleanup_error"]:
            print(f"CLEANUP_ERROR={results['cleanup_error']}", flush=True)
    required = [row for row in rows if row["build_profile"] != "instrumented-release"]
    missing = [row for row in required if row["status"] != "ok"]
    if missing or results["cleanup_error"]:
        raise SystemExit(f"measurement incomplete: {len(missing)} required rows failed")


if __name__ == "__main__":
    main()
