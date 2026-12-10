#!/usr/bin/env python3
"""Measure command and mount fate after the observer process exits."""
import collections
import json
import os
import pathlib
import re
import shutil
import signal
import subprocess
import sys
import tempfile
import time

BINARY = pathlib.Path(sys.argv[1]).resolve()
TIER = sys.argv[2]
ROOT = pathlib.Path(tempfile.mkdtemp(prefix="stoop-fate-"))
RESULTS = pathlib.Path(os.environ["RUNNER_TEMP"]) / ("fate-" + TIER)
RESULTS.mkdir(parents=True, exist_ok=True)
TIMEOUT = shutil.which("timeout") or shutil.which("gtimeout")
if not TIMEOUT:
    raise RuntimeError("GNU timeout is required")


def command(args, **kwargs):
    return subprocess.run(args, text=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                          timeout=kwargs.pop("timeout", 10), **kwargs)


def git(*args, cwd):
    result = command(["git", *args], cwd=cwd)
    if result.returncode:
        raise RuntimeError(f"git {args!r}: {result.stderr}")


seed = ROOT / "seed"
seed.mkdir()
git("init", "-q", cwd=seed)
(seed / "tracked.txt").write_text("tracked input\n")
git("add", "tracked.txt", cwd=seed)
git("-c", "user.name=Probe", "-c", "user.email=probe@example.invalid",
    "commit", "-qm", "seed", cwd=seed)


def mount_snapshot(checkout):
    try:
        args = ["findmnt", "-rn", "-o", "TARGET,SOURCE,FSTYPE"] if sys.platform == "linux" else ["mount"]
        output = command(args, timeout=5)
        if output.returncode:
            return {"error": output.stderr, "lines": []}
        lines = [line for line in output.stdout.splitlines()
                 if str(checkout) in line or re.search(r"(?:/|^)stoop-[^/ ]+", line)]
        return {"error": None, "lines": sorted(lines)}
    except (OSError, subprocess.TimeoutExpired) as exc:
        return {"error": str(exc), "lines": []}


def ps_info(pid):
    try:
        result = command(["ps", "-o", "pid=,ppid=,stat=,comm=", "-p", str(pid)], timeout=3)
        if result.returncode or not result.stdout.strip():
            return None
        return result.stdout.strip()
    except (OSError, subprocess.TimeoutExpired):
        return None


def pgrep(args):
    try:
        result = command(["pgrep", *args], timeout=3)
        if result.returncode not in (0, 1):
            return {"error": result.stderr, "pids": []}
        return {"error": None, "pids": [int(p) for p in result.stdout.split()]}
    except (OSError, subprocess.TimeoutExpired, ValueError) as exc:
        return {"error": str(exc), "pids": []}


def matching_shells(token):
    found = pgrep(["-f", token])
    shells = []
    for pid in found["pids"]:
        info = ps_info(pid)
        if info and pathlib.Path(info.split()[-1]).name in ("sh", "bash", "dash"):
            shells.append(pid)
    return found, shells


def sleep_children(shells):
    found = []
    for parent in shells:
        children = pgrep(["-P", str(parent)])
        for pid in children["pids"]:
            info = ps_info(pid)
            if info and pathlib.Path(info.split()[-1]).name == "sleep":
                found.append(pid)
    return found


def namespace_mounts(pids, checkout):
    if sys.platform != "linux":
        return []
    result = []
    for pid in pids:
        try:
            lines = pathlib.Path(f"/proc/{pid}/mountinfo").read_text().splitlines()
            result.extend({"pid": pid, "line": line} for line in lines if str(checkout) in line)
        except (OSError, UnicodeError):
            pass
    return result


def bounded(argv, seconds, stdout, stderr, env=None):
    with stdout.open("wb") as out, stderr.open("wb") as err:
        proc = subprocess.Popen([TIMEOUT, "-k", "2", str(seconds), *argv],
                                stdout=out, stderr=err, env=env, start_new_session=True)
        try:
            return {"returncode": proc.wait(timeout=seconds + 5), "wrapper_timeout": False}
        except subprocess.TimeoutExpired:
            proc.kill()
            return {"returncode": None, "wrapper_timeout": True, "pid": proc.pid}


def read_file(path):
    try:
        return path.read_text(errors="replace")
    except OSError as exc:
        return f"READ ERROR: {exc}"


def measure(mode, i):
    trial = ROOT / f"{mode}-{i}"
    trial.mkdir()
    checkout = trial / "checkout"
    git("clone", "-q", "--no-hardlinks", str(seed), str(checkout), cwd=ROOT)
    checkout = checkout.resolve()
    out = trial / "out"
    out.mkdir()
    marker = f"stoop_fate_{TIER.replace('-', '_')}_{mode}_{i}_{os.getpid()}"
    env = {k: v for k, v in os.environ.items() if not k.startswith("STOOP_")}
    env.pop("GITHUB_ACTIONS", None)
    env.pop("CI", None)
    env.update({"STOOP_DEBUG": "1", "STOOP_REPORT": "off", "STOOP_STORE": str(trial / "store"),
                "OUT": str(out), "i": str(i)})
    if TIER != "macos-nfs":
        env["STOOP_OVERLAY_TIERS"] = TIER
    if mode in ("panic", "control-panic"):
        env["STOOP_TEST_PANIC"] = "during-untraced"
    if mode.startswith("control-"):
        env["STOOP_NO_RECORD"] = "1"
    script = (f": '{marker}'; touch \"$OUT/started-$i\"; cat tracked.txt; sleep 3; "
              "touch \"$OUT/finished-$i\"; echo done > inside-$i.txt")
    argv = [str(BINARY), "run", "--observer", "overlay", "--key", f"fate-{i}", "--", "sh", "-c", script]
    stderr_file = RESULTS / f"{mode}-{i}.stderr"
    stdout_file = RESULTS / f"{mode}-{i}.stdout"
    before = mount_snapshot(checkout)
    observed_shells = []
    observed_sleeps = []
    during_mounts = []
    ns_mounts = []
    killed = False
    setup_failure = None
    with stdout_file.open("wb") as stdout, stderr_file.open("wb") as stderr:
        proc = subprocess.Popen(argv, cwd=checkout, env=env, stdout=stdout, stderr=stderr,
                                start_new_session=True)
        if mode in ("kill", "control-kill"):
            until = time.monotonic() + 25
            while time.monotonic() < until and not (out / f"started-{i}").exists() and proc.poll() is None:
                time.sleep(0.02)
            if (out / f"started-{i}").exists():
                found, observed_shells = matching_shells(marker)
                observed_sleeps = sleep_children(observed_shells)
                ns_mounts = namespace_mounts(observed_shells, checkout)
                during_mounts = mount_snapshot(checkout)
                time.sleep(1)
                if proc.poll() is None:
                    proc.kill()
                    killed = True
                else:
                    setup_failure = "stoop exited before the requested SIGKILL"
            else:
                setup_failure = "command never wrote the start marker"
                if proc.poll() is None:
                    proc.kill()
        try:
            rc = proc.wait(timeout=25)
        except subprocess.TimeoutExpired:
            proc.kill()
            setup_failure = "stoop did not exit; probe sent SIGKILL"
            try:
                rc = proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                rc = None
    time.sleep(6)
    found_after, shells_after = matching_shells(marker)
    sleeps_after = sleep_children(shells_after)
    tracked = set(observed_shells + observed_sleeps + shells_after + sleeps_after)
    process_states = {str(pid): info for pid in tracked if (info := ps_info(pid))}
    after = mount_snapshot(checkout)
    new_mounts = sorted(set(after["lines"]) - set(before["lines"])) if not before["error"] and not after["error"] else None
    ls_result = bounded(["ls", "-la", str(checkout)], 5, RESULTS / f"{mode}-{i}.ls.stdout",
                        RESULTS / f"{mode}-{i}.ls.stderr")
    inside = None
    if ls_result["returncode"] == 0 and new_mounts == []:
        inside = (checkout / f"inside-{i}.txt").exists()
    recovery_env = {k: v for k, v in env.items() if k not in ("STOOP_TEST_PANIC", "STOOP_NO_RECORD")}
    after_stdout = RESULTS / f"{mode}-{i}.after.stdout"
    after_stderr = RESULTS / f"{mode}-{i}.after.stderr"
    # Start outside the checkout; even a dead NFS mount cannot block Python's Popen cwd setup.
    recover_script = 'cd "$1" && exec "$2" run --observer overlay --key "$3" -- cat tracked.txt'
    recovery = bounded(["sh", "-c", recover_script, "sh", str(checkout), str(BINARY), f"after-{i}"],
                       25, after_stdout, after_stderr, recovery_env)
    recovery_text = read_file(after_stderr)
    mount_recovered = mount_snapshot(checkout)
    recorded = "stoop: recorded " in recovery_text
    tier_evidence = ("overlay frontend=" in recovery_text if sys.platform == "linux"
                     else "overlay mounting " in recovery_text and "overlay starting command" in recovery_text)
    result = {"tier": TIER, "mode": mode, "iteration": i, "checkout": str(checkout),
              "owner_pid": proc.pid, "owner_returncode": rc, "owner_shell_exit": 128 - rc if rc is not None and rc < 0 else rc,
              "owner_stderr": read_file(stderr_file), "owner_stdout": read_file(stdout_file),
              "requested_kill_sent": killed, "setup_failure": setup_failure,
              "started": (out / f"started-{i}").exists(), "finished_after_6s": (out / f"finished-{i}").exists(),
              "pgrep_after": found_after, "shells_before": observed_shells, "sleeps_before": observed_sleeps,
              "shells_after": shells_after, "sleeps_after": sleeps_after, "process_states_after": process_states,
              "mounts_before": before, "mounts_during": during_mounts, "child_namespace_mounts_during": ns_mounts,
              "mounts_after_6s": after, "new_host_mounts_after_6s": new_mounts, "mounts_after_recovery": mount_recovered,
              "ls": ls_result, "ls_stdout": read_file(RESULTS / f"{mode}-{i}.ls.stdout"),
              "ls_stderr": read_file(RESULTS / f"{mode}-{i}.ls.stderr"), "inside_real_checkout": inside,
              "recovery": recovery, "recovery_stderr": recovery_text, "recovery_stdout": read_file(after_stdout),
              "recovery_recorded": recorded, "recovery_overlay_evidence": tier_evidence}
    print(json.dumps(result, sort_keys=True), flush=True)
    with (RESULTS / "results.jsonl").open("a") as target:
        target.write(json.dumps(result, sort_keys=True) + "\n")
    return result


results = []
for mode, count in (("panic", 10), ("kill", 10), ("control-panic", 1), ("control-kill", 1)):
    for i in range(1, count + 1):
        results.append(measure(mode, i))

for mode in ("panic", "kill", "control-panic", "control-kill"):
    rows = [row for row in results if row["mode"] == mode]
    def count(key):
        return sum(row[key] is True for row in rows)
    print("SUMMARY", json.dumps({"tier": TIER, "mode": mode, "n": len(rows),
          "exits": dict(collections.Counter(str(row["owner_shell_exit"]) for row in rows)),
          "started": count("started"), "finished": count("finished_after_6s"),
          "shell_alive": sum(bool(row["shells_after"]) for row in rows),
          "sleep_alive": sum(any("sleep" in state for state in row["process_states_after"].values()) for row in rows),
          "new_host_mounts": sum(bool(row["new_host_mounts_after_6s"]) for row in rows),
          "mount_scan_unknown": sum(row["new_host_mounts_after_6s"] is None for row in rows),
          "ls_ok": sum(row["ls"]["returncode"] == 0 for row in rows),
          "inside": count("inside_real_checkout"), "inside_unknown": sum(row["inside_real_checkout"] is None for row in rows),
          "after_exit_0": sum(row["recovery"]["returncode"] == 0 for row in rows),
          "after_recorded": count("recovery_recorded"), "after_overlay_evidence": count("recovery_overlay_evidence"),
          "kill_sent": count("requested_kill_sent"), "setup_failure": sum(bool(row["setup_failure"]) for row in rows)}, sort_keys=True), flush=True)

# A tier that never confirms its overlay cannot supply a valid comparison.
if not any(row["recovery_overlay_evidence"] and row["recovery_recorded"] for row in results):
    raise SystemExit("probe invalid: overlay recovery was never observed and recorded")
