#!/usr/bin/env python3
"""Run both observer invocations in the record step's Actions environment."""

import json
import os
from pathlib import Path
import subprocess
import sys
import time


def main():
    binary = os.environ["MATRIX_BINARY"]
    marker = os.environ.get("MATRIX_MARKER")
    action = os.environ.get("GITHUB_ACTION", "")
    if not marker or not sys.argv[1:] or sys.argv[1] != "sh":
        return subprocess.run([binary, *sys.argv[1:]]).returncode
    path = Path(marker).parent.parent / "evidence" / "pairs" / (Path(marker).name + ".json")
    if action.endswith("_skip"):
        if not path.is_file():
            print("paired record step did not produce a result", file=sys.stderr)
            return 1
        print("record and replay ran together in the preceding step")
        return 0
    if not action.endswith("_record"):
        return subprocess.run([binary, *sys.argv[1:]]).returncode
    path.parent.mkdir(parents=True, exist_ok=True)
    results = {}
    workdir = os.getcwd()
    try:
        os.chdir(path.parent.parent.parent)
        for phase in ("record", "skip"):
            start = time.perf_counter()
            process = subprocess.run([binary, *sys.argv[1:]], cwd=workdir, stdout=subprocess.PIPE,
                                     stderr=subprocess.STDOUT, text=True, errors="replace")
            results[phase] = {"exit": process.returncode, "seconds": time.perf_counter() - start,
                              "skipped": "stoop: skip " in process.stdout, "output": process.stdout}
            print(process.stdout, end="", flush=True)
    finally:
        os.chdir(workdir)
    path.write_text(json.dumps(results), encoding="utf-8")
    return results["record"]["exit"] or results["skip"]["exit"]


if __name__ == "__main__":
    raise SystemExit(main())
