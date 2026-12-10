#!/usr/bin/env python3
"""Resolve the dispatch inputs and fixed runner matrix."""

import json
import os
from pathlib import Path
import sys


TIERS = {"auto", "fuse-userns", "fuse-sudo", "nfs-sudo", "fuse-host"}


def selection(event, repeats, tiers, extra_a, extra_b, is_draft):
    if event == "pull_request":
        repeats, tiers, extra_a, extra_b = "1", "auto", "", ""
    count = int(repeats or "5")
    values = [value.strip() for value in (tiers or "auto").split(",") if value.strip()]
    if count < 1 or not values or len(values) != len(set(values)) or any(value not in TIERS for value in values):
        raise ValueError("repeats must be positive and tiers must be distinct known tiers")
    if "auto" not in values:
        values.insert(0, "auto")
    if "nfs-sudo" not in values:
        values.append("nfs-sudo")
    linux = [
        {"runner": "ubuntu-24.04", "artifact": "matrix-bin-linux-x86_64", "binary": "stoop"},
        {"runner": "ubuntu-24.04-arm", "artifact": "matrix-bin-linux-arm64", "binary": "stoop"},
    ]
    slim = {"runner": "ubuntu-slim", "artifact": "matrix-bin-linux-x86_64", "binary": "stoop"}
    for label in (extra_a.strip(), extra_b.strip()):
        if label:
            if any(not (char.isascii() and (char.isalnum() or char in "._-")) for char in label):
                raise ValueError("extra runner labels may contain only letters, numbers, dot, underscore and hyphen")
            linux.append({"runner": label, "artifact": "matrix-bin-linux-x86_64", "binary": "stoop"})
    portable = [
        {"runner": "macos-latest", "artifact": "matrix-bin-macos-arm64", "binary": "stoop"},
        {"runner": "macos-15-intel", "artifact": "matrix-bin-macos-x86_64", "binary": "stoop"},
        {"runner": "windows-2025", "artifact": "matrix-bin-windows-x86_64", "binary": "stoop.exe"},
        {"runner": "windows-2022", "artifact": "matrix-bin-windows-x86_64", "binary": "stoop.exe"},
    ]
    names = [item["runner"] for item in linux + [slim] + portable]
    if len(names) != len(set(names)):
        raise ValueError("runner labels must be distinct")
    linux_reuse = linux + [slim]
    seed = [{**item, "modes": "overlay"} for item in linux_reuse + [portable[0], portable[2]]]
    reuse = []
    for item in seed:
        scenarios = ("fresh", "moved", "recloned") if item["runner"] in {entry["runner"] for entry in linux_reuse} else ("fresh",)
        for scenario in scenarios:
            reuse.append({**item, "scenario": scenario})
    macos_draft_skipped = event == "pull_request" and is_draft
    if macos_draft_skipped:
        names = [name for name in names if not name.startswith("macos-")]
        portable = [item for item in portable if not item["runner"].startswith("macos-")]
        seed = [item for item in seed if not item["runner"].startswith("macos-")]
        reuse = [item for item in reuse if not item["runner"].startswith("macos-")]
    result = {"linux": linux, "portable": portable, "expected": names, "repeats": list(range(1, count + 1)),
              "tiers": ",".join(values), "seed": seed, "reuse": reuse, "macos_draft_skipped": macos_draft_skipped}
    platforms = {"linux_x86": "matrix-bin-linux-x86_64", "linux_arm": "matrix-bin-linux-arm64",
                 "mac_arm": "matrix-bin-macos-arm64", "mac_x86": "matrix-bin-macos-x86_64",
                 "windows": "matrix-bin-windows-x86_64"}
    for name, artifact in platforms.items():
        if name.startswith("linux_"):
            result[name] = [item for item in linux if item["artifact"] == artifact]
        result["portable_" + name] = [item for item in portable if item["artifact"] == artifact]
        result["seed_" + name] = [item for item in seed if item["artifact"] == artifact]
        result["reuse_" + name] = [item for item in reuse if item["artifact"] == artifact]
    return result


def main():
    try:
        event = os.environ.get("GITHUB_EVENT_NAME", "")
        draft = os.environ.get("MATRIX_PR_DRAFT", "")
        if event == "pull_request" and draft not in {"true", "false"}:
            raise ValueError("pull_request event is missing its draft state")
        data = selection(event, os.environ.get("MATRIX_REPEATS", "5"),
                         os.environ.get("MATRIX_TIERS", "auto"), os.environ.get("MATRIX_EXTRA_A", ""),
                         os.environ.get("MATRIX_EXTRA_B", ""), draft == "true")
        with Path(os.environ["GITHUB_OUTPUT"]).open("a", encoding="utf-8") as output:
            for key, value in data.items():
                encoded = value if key == "tiers" else json.dumps(value, separators=(",", ":"))
                output.write(f"{key}={encoded}\n")
    except (KeyError, OSError, ValueError) as error:
        print(f"matrix selection: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
