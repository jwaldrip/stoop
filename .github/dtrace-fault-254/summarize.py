#!/usr/bin/env python3
import re
import sys
import urllib.parse
from pathlib import Path


def fields(line):
    return dict(re.findall(r"([a-z_]+)=([^\s]+)", line))


def recorder_faults(path):
    text = urllib.parse.unquote(path.read_text(errors="replace"))
    for line in text.splitlines():
        if not re.search(r"syscall::(?:open|open_nocancel):return", line):
            continue
        if "invalid address" not in line or "DTrace fault context:" not in line:
            continue
        context = fields(line.split("DTrace fault context:", 1)[1])
        if context.get("errno") == "0" and "saved" in context and "entry" in context:
            yield context, line


def summary(directory):
    sidecar = (directory / "sidecar.log").read_text(errors="replace").splitlines()
    returns = [fields(line) for line in sidecar if line.startswith("SRET ")]
    errors = [line for line in sidecar if line.startswith("SERROR ")]
    no_entry = [line for line in sidecar if line.startswith("SNOENTRY ")]
    control_lines = (directory / "controls.log").read_text(errors="replace").splitlines()
    for line in control_lines:
        if not line.startswith("CONTROL mode="):
            continue
        control = fields(line)
        matches = [item for item in returns if item.get("pid") == control.get("pid")
                   and item.get("ptr", "").lower() == control.get("ptr", "").lower()]
        print("CONTROL_MATCH", line, "count=", len(matches))
        for item in matches:
            print("CONTROL_RETURN", " ".join(f"{key}={value}" for key, value in item.items()))
    print(f"SIDECAR_COUNTS returns={len(returns)} errors={len(errors)} noentry={len(no_entry)}")
    for path in sorted(directory.glob("*.log")):
        if not re.fullmatch(r"(?:node|core)-\d+\.log", path.name):
            continue
        for fault, line in recorder_faults(path):
            print("RECORDER_FAULT", path.name, line)
            matches = []
            for item in returns:
                try:
                    same = (item.get("pid") == fault.get("pid") and item.get("tid") == fault.get("tid")
                            and int(item.get("ptr", "0"), 16) == int(fault["saved"], 16)
                            and abs(int(item["entry"]) - int(fault["entry"])) <= 1_000_000)
                except (KeyError, ValueError):
                    same = False
                if same:
                    matches.append(item)
            print(f"PAIRING file={path.name} matches={len(matches)}")
            for item in matches:
                print("PAIRED_RETURN", " ".join(f"{key}={value}" for key, value in item.items()))
            for item in sidecar:
                if item.startswith(("SEXEC ", "SEXIT ", "SVM ", "SVMRET ", "SFAST ", "SREAL ", "SINTERVENE ")):
                    if fields(item).get("pid") == fault.get("pid"):
                        print("PROCESS_EVENT", item)
    for line in errors[:30]:
        print("SIDECAR_ERROR", line)
    for line in no_entry[:10]:
        print("SIDECAR_NOENTRY", line)
    stderr = (directory / "sidecar.err").read_text(errors="replace")
    print("SIDECAR_STDERR_BEGIN")
    print(stderr[-12000:])
    print("SIDECAR_STDERR_END")


if __name__ == "__main__":
    if len(sys.argv) != 3:
        raise SystemExit("usage: summarize.py has-fault LOG | summary DIRECTORY")
    if sys.argv[1] == "has-fault":
        raise SystemExit(0 if next(recorder_faults(Path(sys.argv[2])), None) else 1)
    if sys.argv[1] == "summary":
        summary(Path(sys.argv[2]))
    else:
        raise SystemExit("unknown operation")
