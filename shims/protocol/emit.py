#!/usr/bin/env python3
"""Emit one v1 event for the fake runtime used by stoop's tests."""
import json
import os
import secrets
import stat
import sys

folder = os.environ.get("STOOP_SHIM_EVENTS")
token = os.environ.get("STOOP_SHIM_RUN")
if not folder or not token:
    sys.exit(0)
try:
    directory = os.lstat(folder)
    if not stat.S_ISDIR(directory.st_mode):
        sys.exit(0)
    if os.name == "posix" and (
        directory.st_uid != os.geteuid() or stat.S_IMODE(directory.st_mode) != 0o700
    ):
        sys.exit(0)
except OSError:
    sys.exit(0)

args = sys.argv[1:]
if len(args) >= 2 and args[0] == "env":
    op = args[1]
    if op == "enum" and len(args) == 2:
        event = {"t": "env", "op": op}
    elif op in ("get", "has", "set", "unset") and len(args) == 3:
        event = {"t": "env", "op": op, "name": args[2]}
    else:
        sys.exit("invalid environment event")
elif len(args) == 4 and args[0] == "file" and args[3] in ("true", "false"):
    event = {"t": "file", "op": args[1], "p": os.path.abspath(args[2]), "ok": args[3] == "true"}
elif len(args) == 2 and args[0] == "spawn":
    event = {"t": "spawn", "exe": args[1]}
elif args == ["cap", "file"]:
    event = {"t": "cap", "what": "file"}
elif len(args) == 2 and args[0] in ("lost", "fault"):
    event = {"t": args[0], "why": args[1]}
else:
    sys.exit("invalid event arguments")

if os.environ.get("STOOP_SHIM_FAULT") == "fake":
    event = {"t": "fault", "why": "injected fake hook failure"}

pid = os.getpid()
inst = secrets.token_hex(8)
path = os.path.join(folder, "%d-%s.ndjson" % (pid, inst))
flags = os.O_CREAT | os.O_EXCL | os.O_WRONLY | os.O_APPEND
flags |= getattr(os, "O_CLOEXEC", 0)
fd = os.open(path, flags, 0o600)
try:
    records = [
        {"t": "hello", "v": 1, "run": token, "rt": "fake", "rtv": "1", "pid": pid,
         "ppid": os.getppid(), "inst": inst, "sync": True, "seq": 0},
        dict(event, seq=1),
        {"t": "bye", "seq": 2},
    ]
    for record in records:
        encoded = (json.dumps(record, separators=(",", ":"), ensure_ascii=True) + "\n").encode("utf-8")
        if len(encoded) > 65536 or os.write(fd, encoded) != len(encoded):
            raise OSError("event write failed")
finally:
    os.close(fd)
