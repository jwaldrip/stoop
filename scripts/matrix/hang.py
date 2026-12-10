#!/usr/bin/env python3
"""Bound sandbox cases and capture host-side evidence before terminating them."""

import ctypes
import json
import os
from pathlib import Path
import re
import shutil
import signal
import subprocess
import threading
import time


CASE_LIMIT = 600
ACK_LIMIT = 120
CAPTURE_COMMAND_LIMIT = 10
_ID = re.compile(r"^[0-9]+-[A-Za-z0-9._-]+$")


def _atomic(path, value):
    temp = path.with_name(path.name + f".{os.getpid()}.tmp")
    temp.write_text(json.dumps(value, indent=2) + "\n", encoding="utf-8")
    os.replace(temp, path)


def _starttime(pid):
    try:
        text = Path(f"/proc/{pid}/stat").read_text(encoding="utf-8")
        return text.rsplit(")", 1)[1].split()[19]
    except (OSError, IndexError):
        return None


def _children(pid):
    try:
        path = Path(f"/proc/{pid}/task/{pid}/children")
        return [int(value) for value in path.read_text(encoding="utf-8").split()]
    except OSError:
        return []


def _run(argv, timeout=CAPTURE_COMMAND_LIMIT):
    try:
        result = subprocess.run(argv, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                                text=True, errors="replace", timeout=timeout)
        return {"argv": argv, "exit": result.returncode, "output": result.stdout}
    except (OSError, subprocess.TimeoutExpired) as error:
        return {"argv": argv, "exit": None, "output": str(error)}


def descriptor_sample(pid):
    command = ("awk '/Max open files/ {print \"soft=\" $4, \"hard=\" $5}' /proc/\"$1\"/limits "
               "|| printf 'limits=not measured\\n'; "
               "files=$(ls -U /proc/\"$1\"/fd 2>&1); status=$?; "
               "if [ \"$status\" -eq 0 ]; then count=$(printf '%s\\n' \"$files\" | awk 'NF {n++} END {print n+0}'); "
               "else count='not measured'; fi; printf 'ls_exit=%s open_fds=%s\\n' \"$status\" \"$count\"")
    return _run(["sudo", "-n", "bash", "-c", command, "fd-limits", str(pid)])


def _write_capture(path, value):
    # The watcher is root; never follow a path placed by the sandbox process.
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW
    with os.fdopen(os.open(path, flags, 0o644), "w", encoding="utf-8") as output:
        output.write(value)


def capture(work, request):
    """Run as root outside the sandbox; acknowledge only after collection."""
    watch = work / "watch"
    evidence = work / "evidence"
    case = request.get("id", "")
    if not _ID.fullmatch(case):
        raise ValueError("invalid case identifier")
    destination = evidence / "hangs" / case
    destination.mkdir(parents=True, exist_ok=True)
    if destination.resolve().parent != (evidence / "hangs").resolve():
        raise ValueError("hang directory escaped evidence")
    log = Path(request["log"])
    if log.resolve().parent != (evidence / "logs").resolve():
        raise ValueError("case log escaped evidence")
    missing = []
    pid, driver = int(request["pid"]), int(request["driver_pid"])
    if (not request.get("starttime") or not request.get("driver_starttime")
            or _starttime(pid) != request["starttime"]
            or _starttime(driver) != request["driver_starttime"]):
        result = {"id": case, "status": "identity-mismatch", "missing": ["case or driver changed"]}
        _write_capture(destination / "capture.json", json.dumps(result, indent=2) + "\n")
        _atomic(watch / f"{case}.captured.json", result)
        return

    ps = _run(["ps", "-eLo", "pid,tid,ppid,stat,wchan:32,etime,comm,args"])
    _write_capture(destination / "ps.txt", json.dumps(ps, indent=2) + "\n")
    processes, lines = {}, []
    for line in ps["output"].splitlines()[1:]:
        fields = line.split(None, 7)
        if len(fields) >= 7 and all(field.isdigit() for field in fields[:3]):
            child, parent = int(fields[0]), int(fields[2])
            processes.setdefault(child, {"pid": child, "ppid": parent, "comm": fields[6]})
            lines.append((child, line))
    if ps["exit"] != 0:
        missing.append("ps")
    tree = {driver, pid}
    while True:
        expanded = tree | {p for p, item in processes.items() if item["ppid"] in tree}
        if expanded == tree:
            break
        tree = expanded
    _write_capture(destination / "ps-tree.txt", "\n".join(line for p, line in lines if p in tree) + "\n")
    selected = [processes[p] for p in sorted(tree) if p in processes and
                processes[p]["comm"].lower().startswith(("stoop", "node", "npm"))]
    _write_capture(destination / "tree.json", json.dumps([processes[p] for p in sorted(tree) if p in processes], indent=2) + "\n")
    descriptors = [{"pid": process["pid"], "comm": process["comm"],
                    "role": ("overlay-host" if request.get("observer") == "overlay" and process["pid"] == pid
                             else "stoop-helper" if process["comm"].lower().startswith("stoop") else "workload"),
                    "samples": []} for process in selected]
    first_sample = time.monotonic()
    for sample in range(2):
        if sample:
            time.sleep(max(0, 10 - (time.monotonic() - first_sample)))
        for entry in descriptors:
            result = descriptor_sample(entry["pid"])
            entry["samples"].append({"at": time.monotonic(), **result})
            if result["exit"] != 0 or "ls_exit=0 " not in result["output"] or "limits=not measured" in result["output"]:
                missing.append(f"{entry['pid']}/fd-limits/sample-{sample + 1}")
    if request.get("observer") == "overlay" and not any(entry["role"] == "overlay-host" for entry in descriptors):
        missing.append("overlay-host fd-limits")
    _write_capture(destination / "fd-limits.json", json.dumps(descriptors, indent=2) + "\n")
    tasks = []
    for process in selected:
        for task in sorted(Path(f"/proc/{process['pid']}/task").glob("[0-9]*")):
            for name in ("stack", "syscall"):
                result = _run(["cat", str(task / name)], timeout=3)
                tasks.append({"pid": process["pid"], "tid": task.name, "kind": name, **result})
                if result["exit"] != 0:
                    missing.append(f"{process['pid']}/{task.name}/{name}")
    if not selected:
        missing.append("stoop/node/npm tasks")
    _write_capture(destination / "tasks.json", json.dumps(tasks, indent=2) + "\n")
    waiting = []
    for path in sorted(Path("/sys/fs/fuse/connections").glob("*/waiting")):
        result = _run(["cat", str(path)], timeout=3)
        waiting.append({"path": str(path), **result})
        if result["exit"] != 0:
            missing.append(str(path))
    _write_capture(destination / "fuse-waiting.json", json.dumps(waiting, indent=2) + "\n")
    mounts, namespaces = [], set()
    for process in reversed(selected):
        target = process["pid"]
        try:
            namespace = os.readlink(f"/proc/{target}/ns/mnt")
        except OSError:
            continue
        if namespace in namespaces:
            continue
        namespaces.add(namespace)
        for argv in (["nsenter", "-t", str(target), "-m", "findmnt", "-t", "fuse"],
                     ["findmnt", "--task", str(target), "-t", "fuse,fuse.stoop"]):
            mounts.append({"pid": target, "namespace": namespace, **_run(argv)})
    if not mounts:
        missing.append("findmnt target")
    _write_capture(destination / "findmnt.json", json.dumps(mounts, indent=2) + "\n")
    try:
        _write_capture(destination / "debug.log", log.read_text(encoding="utf-8", errors="replace"))
    except OSError as error:
        missing.append(f"debug log: {error}")
    result = {"id": case, "status": "partial" if missing else "complete", "missing": missing}
    _write_capture(destination / "capture.json", json.dumps(result, indent=2) + "\n")
    _atomic(watch / f"{case}.captured.json", result)


def sample_live(work, request):
    case = request["id"]
    if not _ID.fullmatch(case):
        raise ValueError("invalid sample identifier")
    pid = int(request["pid"])
    if not request.get("starttime") or _starttime(pid) != request["starttime"]:
        return
    samples = []
    log = Path(request["log"])
    for number in (1, 2):
        if number == 2:
            time.sleep(10)
        if _starttime(pid) != request["starttime"]:
            samples.append({"elapsed_s": time.monotonic() - request["started"],
                            "exit": None, "output": "not measured: process exited"})
            break
        result = descriptor_sample(pid)
        text = log.read_text(encoding="utf-8", errors="replace") if log.is_file() else ""
        samples.append({"elapsed_s": time.monotonic() - request["started"],
                        "npm_finished": "MATRIX_NPM_FINISHED" in text, **result})
    result = {"id": case, "pid": pid, "role": "overlay-host", "samples": samples}
    destination = work / "evidence" / "samples"
    destination.mkdir(parents=True, exist_ok=True)
    _write_capture(destination / f"{case}.json", json.dumps(result, indent=2) + "\n")
    print(f"probe sample {case}: {json.dumps(result)}", flush=True)


def serve(work, parent):
    work = Path(work)
    watch = work / "watch"
    _atomic(watch / "ready.json", {"pid": os.getpid()})
    while not (watch / "stop").exists():
        try:
            os.kill(parent, 0)
        except OSError:
            break
        for path in sorted(watch.glob("*.request.json")):
            try:
                request = json.loads(path.read_text(encoding="utf-8"))
                capture(work, request)
            except (OSError, ValueError, KeyError, TypeError) as error:
                case = path.name.removesuffix(".request.json")
                if _ID.fullmatch(case):
                    _atomic(watch / f"{case}.captured.json", {"id": case, "status": "error", "missing": [str(error)]})
            path.unlink(missing_ok=True)
        for path in sorted(watch.glob("*.sample.json")):
            try:
                sample_live(work, json.loads(path.read_text(encoding="utf-8")))
            except (OSError, ValueError, KeyError, TypeError) as error:
                print(f"probe sample failed: {error}", flush=True)
            path.unlink(missing_ok=True)
        time.sleep(0.5)


class Outcome(tuple):
    def __new__(cls, status, output, seconds, hang=None):
        result = super().__new__(cls, (status, output, seconds))
        result.hang = hang
        return result


class Watched:
    def __init__(self, watch, evidence, limit=CASE_LIMIT, ack_limit=ACK_LIMIT):
        self.watch = Path(watch)
        self.evidence = Path(evidence)
        self.limit = limit
        self.ack_limit = ack_limit
        self.sequence = 0
        if ctypes.CDLL(None, use_errno=True).prctl(36, 1, 0, 0, 0) != 0:
            raise OSError(ctypes.get_errno(), "cannot enable sandbox subreaper")

    def _kill_owned(self, proc):
        try:
            os.killpg(proc.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
        deadline = time.monotonic() + 20
        while time.monotonic() < deadline:
            for child in _children(os.getpid()):
                if child == proc.pid:
                    continue
                try:
                    os.kill(child, signal.SIGKILL)
                    os.waitpid(child, os.WNOHANG)
                except (ProcessLookupError, ChildProcessError):
                    pass
            if proc.poll() is not None and not _children(os.getpid()):
                break
            time.sleep(0.2)
        return _children(os.getpid())

    def __call__(self, argv, root, env, log, timeout=None):
        self.sequence += 1
        case = f"{self.sequence:03d}-{log.stem}"
        limit = self.limit if timeout is None else min(timeout, self.limit)
        log.parent.mkdir(parents=True, exist_ok=True)
        started = time.monotonic()
        chunks = []
        with log.open("wb") as output:
            output.write(("COMMAND " + repr(argv) + "\nCWD " + str(root) + "\n").encode())
            output.flush()
            proc = subprocess.Popen(argv, cwd=root, env=env, stdout=subprocess.PIPE,
                                    stderr=subprocess.STDOUT, start_new_session=True)
            if (env.get("MATRIX_RESOURCE_HOLD") == "1" and log.stem.startswith("npm")
                    and log.stem.endswith("-overlay-record")):
                sample_starttime = _starttime(proc.pid)
                def request_sample():
                    if sample_starttime and _starttime(proc.pid) == sample_starttime:
                        _atomic(self.watch / f"{case}.sample.json", {
                            "id": case, "pid": proc.pid, "starttime": sample_starttime,
                            "started": started, "log": str(log.resolve())})
                timer = threading.Timer(30, request_sample)
                timer.daemon = True
                timer.start()
            def read_output():
                try:
                    while chunk := os.read(proc.stdout.fileno(), 65536):
                        chunks.append(chunk)
                        output.write(chunk)
                        output.flush()
                except (OSError, ValueError):
                    pass
            reader = threading.Thread(target=read_output, daemon=True)
            reader.start()
            hang = None
            try:
                status = proc.wait(timeout=limit)
            except subprocess.TimeoutExpired:
                request = {"id": case, "pid": proc.pid, "starttime": _starttime(proc.pid),
                           "driver_pid": os.getpid(), "driver_starttime": _starttime(os.getpid()),
                           "log": str(log.resolve()), "root": str(root), "limit_s": limit,
                           "observer": argv[argv.index("--observer") + 1] if "--observer" in argv else None,
                           "stoop_debug": env.get("STOOP_DEBUG")}
                _atomic(self.watch / f"{case}.request.json", request)
                acknowledgement = self.watch / f"{case}.captured.json"
                deadline = time.monotonic() + self.ack_limit
                while not acknowledgement.exists() and time.monotonic() < deadline:
                    time.sleep(0.2)
                capture_result = (json.loads(acknowledgement.read_text(encoding="utf-8"))
                                  if acknowledgement.exists() else {"status": "no acknowledgement", "missing": ["host capture"]})
                remaining = self._kill_owned(proc)
                status = proc.poll()
                hang = {"id": case, "stage": log.stem.rsplit("-", 1)[-1], "limit_s": limit,
                        "capture_dir": f"hangs/{case}", "capture": capture_result, "remaining": remaining}
                message = f"\nMATRIX HANG {hang['stage']} after {limit}s; capture {hang['capture_dir']}\n"
                chunks.append(message.encode())
                output.write(message.encode())
                output.flush()
            reader.join(timeout=10)
        text = b"".join(chunks).decode("utf-8", errors="replace")
        seconds = time.monotonic() - started
        print(f"{log.name}: exit={status} seconds={seconds:.6f}" + (" HANG" if hang else ""), flush=True)
        return Outcome(status, text, seconds, hang)
