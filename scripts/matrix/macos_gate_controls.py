#!/usr/bin/env python3
"""Exercise the gate on reduced macOS artifacts from Actions run 48583680284."""
import copy
import json
from pathlib import Path

import gate

fixtures = json.loads((Path(__file__).with_name("fixture-macos-gate.json")).read_text(encoding="utf-8"))
for item in fixtures:
    runner, kind = item["runner"], item["kind"]
    _, failures, _ = gate.inspect(item)
    if kind == "failed-portable":
        required = f"{runner}: no measured overlay row for make / nfs"
        assert any(required in message for message in failures), (runner, failures)
        assert any(runner in message and "no unique proof" in message for message in failures), (runner, failures)
        print(f"EXPECTED_REFUSAL {required}")
    elif kind == "startup-proof":
        assert not failures, (runner, failures)
        print(f"GOOD_STARTUP_PROOF {runner} overlay-nfs contract=2")
        bad = copy.deepcopy(item)
        bad["measurements"]["startup"]["nfs"]["records"][0]["tracer"] = "deliberately-wrong-overlay"
        _, failures, _ = gate.inspect(bad)
        refusal = next((message for message in failures if "deliberately-wrong-overlay" in message), None)
        assert refusal and runner in refusal, (runner, failures)
        print(f"EXPECTED_REFUSAL {refusal}")
        bad = copy.deepcopy(item)
        bad["measurements"]["startup"]["nfs"]["runs"] = [{"reason": ["stoop: not traced; running without a proof"]}]
        _, failures, _ = gate.inspect(bad)
        assert any("unexpected untraced run" in message and runner in message for message in failures)
        print(f"EXPECTED_REFUSAL {runner}: unexpected untraced run")
    else:
        raise AssertionError(f"unknown fixture kind {kind}")
