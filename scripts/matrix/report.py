#!/usr/bin/env python3
"""Render the recorded matrix measurements as Markdown."""

import argparse
import json
import math
from pathlib import Path
import sys


FIELDS = ("record median / max", "skip median / max",
          "startup p50 / p95 (ms; driver time.perf_counter)", "inputs", "tier / tracer", "unplannable")


def _cell(value):
    return str(value).replace("|", "\\|").replace("\n", " ")


def _number(value):
    if isinstance(value, bool) or not isinstance(value, (int, float)) or not math.isfinite(value):
        return None
    return f"{value:.6f}"


def _pair(values, first, second):
    if not isinstance(values, dict):
        return "not measured"
    left, right = _number(values.get(first)), _number(values.get(second))
    if left is None or right is None:
        return "not measured"
    return f"{left} / {right}"


def _mode_order(mode):
    preferred = {"native": 0, "ptrace": 1, "dtrace": 2}
    return preferred.get(mode, 3), mode


def _instrument(measurements, mode):
    for row in measurements.values():
        timing = row.get(mode, {}).get("record")
        if isinstance(timing, dict) and timing.get("source"):
            return timing["source"]
    return "instrument not measured"


def _values(data, startup, mode):
    records = data.get("records", [])
    if not isinstance(records, list):
        raise ValueError(f"{mode}: records must be a list")
    if any(not isinstance(record, dict) for record in records):
        raise ValueError(f"{mode}: invalid record")
    counts = sorted({record["input_count"] for record in records
                     if isinstance(record.get("input_count"), int)
                     and not isinstance(record.get("input_count"), bool)})
    identities = sorted({(str(record.get("tier") or "-"), str(record.get("tracer") or "-"))
                         for record in records})
    reasons = {json.dumps(record["unplannable"], ensure_ascii=False)
               for record in records if isinstance(record.get("unplannable"), list)}
    if any("unplannable" not in record for record in records):
        reasons.add("not measured")
    return [
        _pair(data.get("record"), "median_s", "max_s"),
        _pair(data.get("skip"), "median_s", "max_s"),
        _pair(startup.get(mode), "p50_ms", "p95_ms"),
        ", ".join(map(str, counts)) if counts else "not measured",
        "; ".join(f"{tier} / {tracer}" for tier, tracer in identities) if identities else "not measured",
        "; ".join(sorted(reasons)) if reasons else "not measured",
    ]


def render(result):
    if not isinstance(result, dict) or not isinstance(result.get("runner"), str):
        raise ValueError("result needs a runner name")
    measurements = result.get("measurements", {})
    startup = result.get("startup", {})
    if not isinstance(measurements, dict) or not isinstance(startup, dict):
        raise ValueError("measurements and startup must be objects")
    for workload, modes in measurements.items():
        if not isinstance(modes, dict) or any(not isinstance(data, dict) for data in modes.values()):
            raise ValueError(f"{workload}: invalid mode measurements")
    modes = sorted({mode for row in measurements.values() for mode in row}, key=_mode_order)
    columns = ["Workload"]
    for mode in modes:
        instrument = _instrument(measurements, mode)
        columns.extend([f"{mode} {FIELDS[0]} (s; {instrument})",
                        f"{mode} {FIELDS[1]} (s; {instrument})",
                        *[f"{mode} {field}" for field in FIELDS[2:]]])
    lines = [f"## {_cell(result['runner'])}", ""]
    if result.get("not_run"):
        lines.extend(["not run: no results artifact", ""])
    lines.extend(["| " + " | ".join(columns) + " |",
                  "| " + " | ".join(["---"] * len(columns)) + " |"])
    for workload, row in sorted(measurements.items()):
        cells = [workload]
        for mode in modes:
            data = row.get(mode)
            cells.extend(_values(data, startup, mode) if data is not None else ["not measured"] * len(FIELDS))
        lines.append("| " + " | ".join(_cell(value) for value in cells) + " |")
    startup_failures = [(mode, data["reason"]) for mode, data in startup.items()
                        if isinstance(data, dict) and data.get("reason")]
    if startup_failures:
        lines.extend(["", "### Startup measurement notes", ""])
        for mode, reason in startup_failures:
            lines.append(f"- {_cell(mode)}: not measured: {_cell(reason)}")
    unsupported = result.get("observations", {}).get("windows-unsupported")
    if unsupported is not None:
        lines.extend(["", "### Unsupported Windows build", "",
                      "| Expected behavior | Exit | Command ran | Proof | Message |",
                      "| --- | --- | --- | --- | --- |"])
        cells = [unsupported.get("passed"), unsupported.get("exit"),
                 unsupported.get("command_ran", "unknown"), unsupported.get("proof"),
                 unsupported.get("output", "").strip()]
        lines.append("| " + " | ".join(_cell(value) for value in cells) + " |")
    sandbox = result.get("observations", {}).get("ci-sandbox", [])
    if sandbox:
        lines.extend(["", "### CI sandbox", "",
                      "| Phase | Workload | Ptrace | Overlay | Tier | Overlay reason | Dominance violations |",
                      "| --- | --- | --- | --- | --- | --- | --- |"])
        for phase in sandbox:
            for row in phase.get("rows", []):
                def state(item):
                    if item.get("error"):
                        return "not measured: " + item["error"]
                    return (f"proof={bool(item.get('proof'))}; ran={item.get('command_ran')}; "
                            f"exit={item.get('record_exit')}; skipped={item.get('skipped')}")
                trace, overlay = row.get("ptrace", {}), row.get("overlay", {})
                phase_label = f"{phase.get('phase', 'unknown')} (apparmor_userns={phase.get('apparmor_userns')})"
                cells = [phase_label, row.get("workload", "unknown"),
                         state(trace), state(overlay), overlay.get("tier") or "not measured",
                         "; ".join(overlay.get("reason", [])) or "-",
                         row.get("dominance_violations", "not measured")]
                lines.append("| " + " | ".join(_cell(value) for value in cells) + " |")
            for failure in phase.get("failures", []):
                lines.append(f"- {_cell(phase.get('phase', 'unknown'))}: {_cell(failure)}")
    observations = result.get("observations", {}).get("net-loopback", [])
    if observations:
        lines.extend(["", "### Net loopback", "",
                      "| Mode | Recorded | Second run skipped | Record messages | Second run messages |",
                      "| --- | --- | --- | --- | --- |"])
        for item in observations:
            cells = [item.get("mode", "unknown"), item.get("recorded", "unknown"),
                     item.get("second_skipped", "unknown"),
                     "; ".join(item.get("record_messages", [])) or "-",
                     "; ".join(item.get("second_messages", [])) or "-"]
            lines.append("| " + " | ".join(_cell(value) for value in cells) + " |")
    return "\n".join(lines) + "\n"


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("results", nargs="+", type=Path)
    args = parser.parse_args(argv)
    reports = []
    for path in args.results:
        try:
            with path.open(encoding="utf-8") as source:
                reports.append(render(json.load(source)))
        except (OSError, UnicodeError, json.JSONDecodeError, ValueError, TypeError) as error:
            print(f"{path}: cannot render results: {error}", file=sys.stderr)
            return 1
    print("\n".join(report.rstrip("\n") for report in reports))
    return 0


if __name__ == "__main__":
    sys.exit(main())
