#!/usr/bin/env python3
"""Require the wrong-phase failure to reject otherwise valid observations."""
import json
import sys

import portable

phase, wrong = sys.argv[1:]
evidence = portable.BASE / "evidence"
control = json.loads((evidence / "control.json").read_text(encoding="utf-8"))
negative = json.loads((evidence / "negative.json").read_text(encoding="utf-8"))
assert set(control) == set(negative) == {"default", "auto", "overlay"}
for mode in ("default", "auto", "overlay"):
    good, bad = control[mode], negative[mode]
    assert good["phase"] == phase and good["passed"] is True, (mode, good)
    assert bad["phase"] == wrong and bad["passed"] is False, (mode, bad)
    assert portable.windows_refusal_matches(phase, mode, bad["exit"], bad["output"], bad["proof"], bad["job"]), (mode, bad)
    print(f"EXPECTED_FAILURE actual={phase} wrong={wrong} mode={mode}")
