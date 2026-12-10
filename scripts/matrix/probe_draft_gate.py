#!/usr/bin/env python3
"""Exercise the selection and gate with intentionally absent macOS artifacts."""
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile

import aggregate
import gate
import selection

phase = sys.argv[1]
if phase not in {"draft", "ready"}:
    raise SystemExit("phase must be draft or ready")
with tempfile.TemporaryDirectory() as temp:
    root = Path(temp)
    output = root / "selection-output"
    output.write_text("")
    os.environ.update(GITHUB_EVENT_NAME="pull_request", GITHUB_OUTPUT=str(output),
                      MATRIX_PR_DRAFT="true" if phase == "draft" else "false")
    if selection.main() != 0:
        raise SystemExit("selection failed")
    values = dict(line.split("=", 1) for line in output.read_text().splitlines())
    expected = json.loads(values["expected"])
    draft = json.loads(values["macos_draft_skipped"])
    for runner in expected:
        if runner.startswith("macos-"):
            continue
        folder = root / f"matrix-{runner}"
        folder.mkdir()
        tier = "smb" if runner.startswith("windows-") else "fuse-userns"
        tracer = "overlay-smb" if tier == "smb" else "overlay-fuse"
        data = {"runner": runner, "measurements": {"make": {"auto": {
                    "requested_observer": "overlay", "requested_tier": "auto",
                    "records": [{"tier": tier, "tracer": tracer, "contract": 2}]}}},
                "startup": {}, "observations": {}, "failures": [],
                "checks": {key: [{"name": "control", "passed": True}] for key in gate.CHECKS}}
        (folder / "results.json").write_text(json.dumps(data))
        if runner in {"ubuntu-24.04", "ubuntu-24.04-arm"}:
            (folder / "sandbox.json").write_text(json.dumps({"runner": runner, "phases": []}))
    results = aggregate.combine(root, expected, {})
    paths = []
    for index, result in enumerate(results):
        path = root / f"output-{index}.json"
        path.write_text(json.dumps(result))
        paths.append(str(path))
    command = [sys.executable, str(Path(gate.__file__))]
    if draft:
        command.append("--draft-macos-skipped")
    process = subprocess.run(command + paths, text=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    print(process.stdout, end="")
    if phase == "draft":
        assert draft and process.returncode == 0
        assert "macOS: not run because the pull request is a draft" in process.stdout
    else:
        assert not draft and process.returncode == 1
        assert "macos-latest: platform rows not run" in process.stdout
        assert "macos-15-intel: platform rows not run" in process.stdout
    evidence = Path(os.environ["RUNNER_TEMP"]) / f"draft-gate-{phase}.json"
    evidence.write_text(json.dumps({"phase": phase, "exit": process.returncode,
                                    "expected": expected, "output": process.stdout}, indent=2))
    raise SystemExit(process.returncode)
