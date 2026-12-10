#!/usr/bin/env python3
"""Package the final historical observer comparison and its evidence."""

import hashlib
import json
import os
from pathlib import Path
import re
import tarfile

base = Path(os.environ["RUNNER_TEMP"]) / "overlay-archive"
full = base / "run-48557061470"
g1 = base / "run-48542624125"
expected = {"matrix-linux-ubuntu-24.04", "matrix-linux-ubuntu-24.04-arm",
            "matrix-sandbox-ubuntu-24.04", "matrix-sandbox-ubuntu-24.04-arm",
            "matrix-bin-linux-x86_64", "matrix-bin-linux-arm64", "matrix-report"}
missing = sorted(name for name in expected if not (full / name).is_dir())
missing += [name for name in ("targeted-npm-ubuntu-24.04", "targeted-npm-ubuntu-24.04-arm")
            if not (g1 / name).is_dir()]
if missing:
    raise SystemExit("missing artifacts: " + ", ".join(missing))
for prefix in ("matrix-seed-", "matrix-bin-"):
    if not any(path.name.startswith(prefix) for path in full.iterdir()):
        raise SystemExit("missing artifact category: " + prefix)
rows = {}
for path in sorted((full / "matrix-report" / "matrix-final").glob("runner-*/results.json")):
    result = json.loads(path.read_text(encoding="utf-8"))
    runner = result.get("runner")
    if runner not in {"ubuntu-24.04", "ubuntu-24.04-arm"}:
        continue
    checks = result.get("checks", {}).get("dominance", [])
    not_compared = result.get("observations", {}).get("not-compared", [])
    rows[runner] = [{"name": item["name"], "compared": item.get("compared"),
                     "violations": len(item.get("violations", []))} for item in checks]
    rows[runner] += [{"name": item["workload"] + " / " + item["mode"], "compared": None,
                      "violations": None, "reason": item.get("reason")} for item in not_compared]
    if len(checks) != 32 or len(not_compared) != 4 or any(item.get("violations") for item in checks):
        raise SystemExit(f"unexpected comparison rows for {runner}")
if len(rows) != 2:
    raise SystemExit("missing Linux runner comparison results")
versions = {}
for log in sorted((base / "job-logs").glob("*.log")):
    text = log.read_text(encoding="utf-8", errors="replace")
    images = re.findall(r"Image: (ubuntu-[^\s]+).*?Version: ([^\s]+)", text, re.S)
    node = re.findall(r"Acquiring ([0-9.]+) - (?:x64|arm64)", text)
    python = re.findall(r"Successfully set up CPython \(([^)]+)\)", text)
    rust = re.findall(r"rustc (1\.[0-9.]+ \([^)]+\))", text)
    versions[log.stem] = {"image": list(images[0]) if images else None,
                          "node": node[0] if node else None,
                          "python": python[0] if python else None,
                          "rustc": rust[0] if rust else None}
manifest = {"comparison_run": 48557061470,
            "comparison_head": "a5da1aafd5278a52d29d7bded9496d9f254a4226",
            "g1_run": 48542624125,
            "g1_head": "5f0a0fd6be6c96fdf0d1bc6b9f91e0085bfb3b86",
            "g1_binary_head": "16ddb2943f97271fa947c87e598392ae8d3cdbc1",
            "archive_run": os.environ["GITHUB_RUN_ID"], "comparison_rows": rows,
            "runner_images_and_tool_versions_by_job": versions,
            "retention_days": 90}
(base / "manifest.json").write_text(json.dumps(manifest, indent=2, sort_keys=True) + "\n", encoding="utf-8")
archive_path = Path(os.environ["RUNNER_TEMP"]) / "overlay-dominance-final.tar.gz"
with tarfile.open(archive_path, "w:gz") as archive:
    archive.add(base, arcname="overlay-dominance-final")
hash_value = hashlib.file_digest(archive_path.open("rb"), "sha256").hexdigest()
print(f"ARCHIVE_SHA256 {hash_value}  {archive_path.name}", flush=True)
