#!/usr/bin/env python3
"""Probe each phase against the real unsupported Windows build."""
import json
from pathlib import Path
import sys

import portable

binary, expected, label = sys.argv[1:]
portable.refusal(Path(binary).resolve(), expected)
evidence = portable.BASE / "evidence"
result = json.loads((evidence / "refusal.json").read_text(encoding="utf-8"))
(evidence / f"{label}.json").write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
for mode, item in result.items():
    print(f"PHASE_CONTROL expected={expected} mode={mode} exit={item['exit']} proof={item['proof']} job={item['job']} passed={item['passed']}")
if not all(item["passed"] for item in result.values()):
    raise SystemExit(1)
