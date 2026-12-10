#!/usr/bin/env python3
"""Measure cross-user and Docker access from each forced Linux FUSE tier."""

import argparse
import json
import os
import platform
import re
import shutil
import signal
import subprocess
import sys
import tempfile
import time
from pathlib import Path


TIERS = ("fuse-sudo", "fuse-host")
FILENAME = "stoop-access.txt"
CONTENTS = "stoop fuse access probe\n"
PAYLOAD = "STOOP_FUSE_ACCESS="
DOCKER_NOTE = (
    "Docker resolves the bind source in the daemon's mount namespace. "
    "A successful read can use the underlying checkout instead of the FUSE mount; "
    "the client-side mount check does not establish what the daemon mounted."
)


def mount_entries():
    entries = []
    with open("/proc/self/mountinfo", encoding="utf-8") as stream:
        for line in stream:
            fields = line.split()
            separator = fields.index("-")
            unescape = lambda value: re.sub(
                r"\\([0-7]{3})", lambda match: chr(int(match.group(1), 8)), value
            )
            entries.append({
                "id": fields[0],
                "mountpoint": unescape(fields[4]),
                "filesystem": fields[separator + 1],
                "source": unescape(fields[separator + 2]),
            })
    return entries


def check_mount(root):
    try:
        entries = [entry for entry in mount_entries() if entry["mountpoint"] == str(root)]
        if len(entries) != 1:
            return {"verified": False, "entries": entries, "error": "expected one mount at the checkout"}
        entry = entries[0]
        if (entry["filesystem"], entry["source"]) != ("fuse.stoop", "stoop"):
            return {"verified": False, "entries": entries, "error": "checkout is not a stoop FUSE mount"}
        if not os.path.samefile(".", root):
            return {"verified": False, "entries": entries, "error": "cwd is outside the mounted checkout"}
        return {"verified": True, "entries": entries, "error": None}
    except (OSError, ValueError, IndexError) as error:
        return {"verified": False, "entries": [], "error": f"{type(error).__name__}: {error}"}


def text(value):
    if value is None:
        return ""
    return value.decode("utf-8", errors="replace") if isinstance(value, bytes) else value


def unknown(error):
    return {"status": "unknown", "exit_code": None, "elapsed_ms": None,
            "stdout": "", "stderr": "", "matches_expected": None, "error": error}


def run_probe(argv, timeout):
    started = time.monotonic()
    try:
        result = subprocess.run(
            argv, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            encoding="utf-8", errors="replace", timeout=timeout, check=False,
        )
    except subprocess.TimeoutExpired as error:
        return {"status": "failed", "exit_code": None,
                "elapsed_ms": round((time.monotonic() - started) * 1000, 3),
                "stdout": text(error.stdout), "stderr": text(error.stderr),
                "matches_expected": None, "error": f"timed out after {timeout} seconds"}
    except OSError as error:
        return {"status": "unavailable", "exit_code": None, "elapsed_ms": None,
                "stdout": "", "stderr": "", "matches_expected": None,
                "error": f"{type(error).__name__}: {error}"}

    matches = result.stdout == CONTENTS
    if result.returncode != 0:
        error = f"exit status {result.returncode}"
    elif not matches:
        error = "output did not match the checkout file"
    else:
        error = None
    return {"status": "ok" if error is None else "failed", "exit_code": result.returncode,
            "elapsed_ms": round((time.monotonic() - started) * 1000, 3),
            "stdout": result.stdout, "stderr": result.stderr,
            "matches_expected": matches, "error": error}


def workload(root, timeout):
    mount = check_mount(root)
    result = {"mount": mount}
    if mount["verified"]:
        result["sudo_cat"] = run_probe(["sudo", "-n", "cat", FILENAME], timeout)
        result["docker_cat"] = run_probe(
            ["docker", "run", "--rm", "-v", f"{os.getcwd()}:/w", "alpine", "cat", f"/w/{FILENAME}"],
            timeout,
        )
    else:
        result["sudo_cat"] = unknown("mounted checkout was not verified")
        result["docker_cat"] = unknown("mounted checkout was not verified")
    print(PAYLOAD + json.dumps(result, separators=(",", ":")), flush=True)


def run_traced(argv, env, root, timeout):
    started = time.monotonic()
    try:
        process = subprocess.Popen(
            argv, cwd=root, env=env, stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, encoding="utf-8", errors="replace",
            start_new_session=True,
        )
    except OSError as error:
        return {"exit_code": None, "elapsed_ms": None, "stdout": "", "stderr": "",
                "error": f"{type(error).__name__}: {error}"}
    try:
        stdout, stderr = process.communicate(timeout=2 * timeout + 30)
    except subprocess.TimeoutExpired as error:
        stdout, stderr = text(error.stdout), text(error.stderr)
        try:
            os.killpg(process.pid, signal.SIGTERM)
        except ProcessLookupError:
            pass
        try:
            stdout, stderr = process.communicate(timeout=5)
        except subprocess.TimeoutExpired as error:
            stdout, stderr = text(error.stdout), text(error.stderr)
            try:
                os.killpg(process.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            try:
                stdout, stderr = process.communicate(timeout=5)
            except subprocess.TimeoutExpired:
                pass
        return {"exit_code": None, "elapsed_ms": None, "stdout": stdout, "stderr": stderr,
                "error": "stoop command timed out"}
    return {"exit_code": process.returncode, "elapsed_ms": round((time.monotonic() - started) * 1000, 3),
            "stdout": stdout, "stderr": stderr, "error": None}


def decision(stderr, key, exit_code):
    lines = stderr.splitlines()
    if exit_code != 0:
        return "failed"
    if any(line.startswith(f"stoop: skip {key}:") for line in lines):
        return "skip"
    if any(line.startswith("stoop: recorded ") and line.endswith(f" for {key}") for line in lines):
        return "record"
    if any(line.startswith("stoop: not recorded:") for line in lines):
        return "failed"
    return "unknown"


def tier_result(binary, script, scratch, tier, timeout, base_env):
    root = scratch / tier / "checkout"
    store = scratch / tier / "store"
    try:
        root.mkdir(parents=True)
        (root / FILENAME).write_text(CONTENTS, encoding="utf-8")
        modes = {"scratch": oct(scratch.stat().st_mode & 0o777),
                 "checkout": oct(root.stat().st_mode & 0o777),
                 "file": oct((root / FILENAME).stat().st_mode & 0o777)}
    except OSError as error:
        message = f"fixture setup failed: {type(error).__name__}: {error}"
        return {"tier": tier, "trace": {"decision": "unknown", "error": message},
                "mount": None, "sudo_cat": unknown(message), "docker_cat": unknown(message)}

    key = f"fuse-access-{tier}"
    env = base_env.copy()
    env["STOOP_OVERLAY_TIERS"] = tier
    argv = [str(binary), "run", "--root", str(root), "--store", str(store),
            "--observer", "overlay", "--key", key, "--", sys.executable,
            str(script), "--workload", str(root), str(timeout)]
    trace = run_traced(argv, env, root, timeout)
    trace["decision"] = decision(trace["stderr"], key, trace["exit_code"])
    markers = [line for line in trace["stderr"].splitlines()
               if line.startswith("stoop: overlay frontend=fuse tier=")]
    expected = f"stoop: overlay frontend=fuse tier={tier}"
    trace["tier_markers"] = markers
    payloads = [line[len(PAYLOAD):] for line in trace["stdout"].splitlines()
                if line.startswith(PAYLOAD)]
    child = None
    if len(payloads) == 1:
        try:
            child = json.loads(payloads[0])
        except json.JSONDecodeError:
            pass
    mount = child.get("mount") if isinstance(child, dict) else None
    verified = (
        trace["error"] is None and trace["exit_code"] == 0
        and trace["decision"] == "record" and markers == [expected]
        and isinstance(mount, dict) and mount.get("verified") is True
        and isinstance(child.get("sudo_cat"), dict) and isinstance(child.get("docker_cat"), dict)
    )
    if not verified:
        trace["elapsed_ms"] = None
        reason = "tier, mounted checkout, completed trace, or recording could not be verified"
        return {"tier": tier, "fixture_modes": modes, "trace": trace, "mount": mount,
                "sudo_cat": unknown(reason), "docker_cat": unknown(reason)}
    return {"tier": tier, "fixture_modes": modes, "trace": trace, "mount": mount,
            "sudo_cat": child["sudo_cat"], "docker_cat": child["docker_cat"]}


def fuse_conf():
    try:
        return {"path": "/etc/fuse.conf", "contents": Path("/etc/fuse.conf").read_text(
            encoding="utf-8", errors="replace"), "error": None}
    except OSError as error:
        return {"path": "/etc/fuse.conf", "contents": None,
                "error": f"{type(error).__name__}: {error}"}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("stoop_binary", help="path to the release musl stoop executable")
    parser.add_argument("--timeout", type=float, default=60,
                        help="timeout in seconds for each access command (default: 60)")
    args = parser.parse_args()
    if args.timeout <= 0:
        parser.error("--timeout must be positive")

    report = {"architecture": platform.machine(), "platform": sys.platform,
              "fuse_conf": fuse_conf(), "docker_bind_note": DOCKER_NOTE, "results": [],
              "cleanup_error": None}
    scratch = None
    try:
        if sys.platform != "linux":
            raise RuntimeError("Linux is required")
        binary = Path(args.stoop_binary).expanduser().resolve(strict=True)
        script = Path(__file__).resolve(strict=True)
        scratch = Path(tempfile.mkdtemp(prefix="stoop-fuse-access-",
                                        dir=os.environ.get("RUNNER_TEMP") or None)).resolve()
        home = scratch / "home"
        xdg = scratch / "xdg"
        home.mkdir()
        xdg.mkdir()
        env = {key: value for key, value in os.environ.items()
               if not key.startswith(("STOOP_", "GIT_"))
               and key not in ("GITHUB_ACTIONS", "RUNNER_TEMP", "DOCKER_CONTEXT", "DOCKER_CONFIG")}
        env.update({"HOME": str(home), "XDG_CONFIG_HOME": str(xdg), "STOOP_DEBUG": "1",
                    "STOOP_REPORT": "off", "DOCKER_HOST": "unix:///var/run/docker.sock"})
        for tier in TIERS:
            report["results"].append(tier_result(binary, script, scratch, tier, args.timeout, env))
    except (OSError, RuntimeError) as error:
        message = f"setup failed: {type(error).__name__}: {error}"
        done = {result["tier"] for result in report["results"]}
        for tier in TIERS:
            if tier not in done:
                report["results"].append({"tier": tier, "trace": {"decision": "unknown", "error": message},
                                          "mount": None, "sudo_cat": unknown(message),
                                          "docker_cat": unknown(message)})
    finally:
        if scratch is not None:
            try:
                mounted = [entry["mountpoint"] for entry in mount_entries()
                           if Path(entry["mountpoint"]).is_relative_to(scratch)]
                if mounted:
                    report["cleanup_error"] = f"scratch still contains mounts: {mounted}; left at {scratch}"
                else:
                    shutil.rmtree(scratch)
            except (OSError, ValueError, IndexError) as error:
                report["cleanup_error"] = f"scratch left at {scratch}: {type(error).__name__}: {error}"
    print(json.dumps(report, separators=(",", ":"), ensure_ascii=False), flush=True)


if __name__ == "__main__":
    if len(sys.argv) == 4 and sys.argv[1] == "--workload":
        workload(Path(sys.argv[2]), float(sys.argv[3]))
    else:
        main()
