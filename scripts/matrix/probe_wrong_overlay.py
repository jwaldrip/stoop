#!/usr/bin/env python3
"""Inject a wrong overlay provenance to exercise the gate's failure path."""
import json
from pathlib import Path
import sys

for path in Path(sys.argv[1]).glob("runner-*/results.json"):
    result = json.loads(path.read_text(encoding="utf-8"))
    if result.get("runner") != "macos-latest":
        continue
    for workload, modes in result.get("measurements", {}).items():
        for mode, data in modes.items():
            records = data.get("records", [])
            if mode != "native" and records:
                records[0]["tracer"] = "deliberately-wrong-overlay"
                path.write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
                print(f"NEGATIVE_CONTROL {workload} / {mode}: deliberately-wrong-overlay")
                raise SystemExit(0)
raise SystemExit("negative control could not find a measured macOS overlay")
