#!/usr/bin/env python3
"""Run only the lifted sandbox npm observer comparison."""
import json
import os
from pathlib import Path
import sys

import fixtures
import sandbox

base = Path(os.environ["RUNNER_TEMP"]) / "targeted-npm"
binary = Path(os.environ["MATRIX_BINARY"])
if sys.argv[1] == "prepare":
    fixtures.prepare(Path(os.environ["GITHUB_WORKSPACE"]), base / "seed", ("npm",))
else:
    fixtures.WORKLOADS = ("npm",)
    sandbox.EXTRA_WORKLOADS = ()
    result = sandbox.phase(binary, base / "seed", base / "lifted", os.environ["MATRIX_RUNNER"], "lifted")
    print(json.dumps(result, indent=2), flush=True)
    checks = result["dominance"]
    ptrace = result["rows"][0]["ptrace"]
    overlay = result["rows"][0]["overlay"]
    evidence = base / "lifted" / "evidence"
    def inputs(item):
        data = json.loads((evidence / item["proof"]).read_text(encoding="utf-8"))
        return {(entry["path"], entry["id"]) for entry in data["proofs"][0]["inputs"]}
    trace_inputs, overlay_inputs = inputs(ptrace), inputs(overlay)
    expected = {("node:internal/modules/cjs/loader", "a"), ("node:internal/modules/helpers", "a")}
    if (result["failures"] or len(checks) != 1 or checks[0]["violations"]
            or checks[0]["cache_state"]["equal"] is not True
            or not expected.issubset(trace_inputs) or ("node:internal", "a") not in overlay_inputs):
        raise SystemExit("targeted npm comparison did not meet its proof requirements")
