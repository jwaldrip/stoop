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

def _cache_state(value):
    if not isinstance(value, dict) or value.get("equal") is None:
        return "not measured"
    if value["equal"]:
        return "equal " + json.dumps(value.get("ptrace"), sort_keys=True)
    return "different " + json.dumps({"ptrace": value.get("ptrace"), "overlay": value.get("overlay")}, sort_keys=True)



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
        ("; ".join(f"{tier} / {tracer}" for tier, tracer in identities)
         + (" (record and replay in one step)" if data.get("paired_same_step") else "")) if identities else "not measured",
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
    if result["runner"] == "ubuntu-slim" and "cargo" in result.get("not_measured_workloads", []):
        reason = ("cargo (not measured: this clean-build corpus exceeded ubuntu-slim's 15-minute job limit; "
                  "see https://github.com/jwaldrip/stoop/actions/runs/48462986832/job/148879688319)")
        lines.append("| " + " | ".join([_cell(reason)] + ["not measured"] * (len(columns) - 1)) + " |")
    limits = result.get("observations", {}).get("step-shell-limits")
    if limits is not None:
        lines.extend(["", f"Step shell descriptor limit: soft {_cell(limits.get('soft'))}, hard {_cell(limits.get('hard'))}."])
    checks = result.get("checks", {}).get("dominance", [])
    not_compared = result.get("observations", {}).get("not-compared", [])
    if checks or not_compared:
        lines.extend(["", "### Dominance", "",
                      "| Check | Violations | Compared | Untracked tracer paths (overlay) | Listing ids not compared | Cache state |",
                      "| --- | --- | --- | --- | --- | --- |"])
        for check in checks:
            untracked = check.get("untracked")
            if isinstance(untracked, list):
                details = [f"{item['key']} [{item.get('tracer_id', 'unknown')}] (held: {item.get('held') or 'not held'})" for item in untracked]
                untracked_text = "; ".join(details[:8]) + (f"; +{len(details) - 8} more" if len(details) > 8 else "")
            else:
                untracked_text = "not measured"
            listings = check.get("listings")
            listing_text = ("; ".join(item["key"] for item in listings) + " (listing on both sides; ids not comparable)"
                            if listings else "-" if isinstance(listings, list) else "not measured")
            name = str(check.get("name")) + (" (tracer ran with --allow-network)" if check.get("tracer_allow_network") else "")
            cells = [name, len(check.get("violations", [])), check.get("compared", "not measured"),
                     untracked_text or "-", listing_text, _cache_state(check.get("cache_state"))]
            lines.append("| " + " | ".join(_cell(value) for value in cells) + " |")
        for item in not_compared:
            cells = [f"{item.get('workload')} / {item.get('mode')}", "not compared", "not measured",
                     item.get("reason"), "not measured", "not measured"]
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
        lines.extend(["", "### GitHub runner sandbox outcome", "",
                      "| Setup | Workloads | Command ran | Proof recorded | Replay skipped | Tier / tracer | Reason |",
                      "| --- | --- | --- | --- | --- | --- | --- |"])
        for phase in sandbox:
            overlays = [row.get("overlay", {}) for row in phase.get("rows", [])]
            count = len(overlays)
            def total(key):
                return f"{sum(item.get(key) is True for item in overlays)}/{count}" if count else "not measured"
            tiers = sorted({f"{item.get('tier') or '-'} / {item.get('tracer') or '-'}" for item in overlays})
            reasons = sorted({reason for item in overlays for reason in item.get("reason", [])})
            setup = ("without sysctl line" if phase.get("phase") == "stock"
                     else "sudo -n sysctl -w kernel.apparmor_restrict_unprivileged_userns=0")
            cells = [setup, count, total("command_ran"), total("proof_recorded"), total("skipped"),
                     "; ".join(tiers) or "not measured", "; ".join(reasons) or "-"]
            lines.append("| " + " | ".join(_cell(value) for value in cells) + " |")
        lines.extend(["", "### CI sandbox", "",
                      "| Phase | Workload | Ptrace | Overlay | Tier | Overlay reason | Dominance violations |",
                      "| --- | --- | --- | --- | --- | --- | --- |"])
        sandbox_notes = []
        for phase in sandbox:
            for row in phase.get("rows", []):
                def state(item):
                    if item.get("hang"):
                        detail = item["hang"]
                        return f"HANG {detail.get('stage')} after {detail.get('limit_s')}s; {detail.get('capture_dir')}"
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
                if row.get("workload", "").startswith("npm") and not trace.get("proof_recorded"):
                    why = "; ".join(trace.get("reason", [])) or "no ptrace proof"
                    sandbox_notes.append(f"- {_cell(phase.get('phase'))} / {_cell(row['workload'])}: no ptrace comparison: {_cell(why)}")
            for failure in phase.get("failures", []):
                sandbox_notes.append(f"- {_cell(phase.get('phase', 'unknown'))}: {_cell(failure)}")
        if sandbox_notes:
            lines.extend(["", *sandbox_notes])
    nested = [(workload, mode, run) for workload in ("nested", "nested_overlay")
              for mode, data in measurements.get(workload, {}).items() if mode != "native"
              for run in data.get("runs", [])]
    for phase in sandbox:
        for row in phase.get("rows", []):
            if row.get("workload") in {"nested", "nested_overlay"}:
                for mode in ("ptrace", "overlay"):
                    if mode in row:
                        nested.append((f"sandbox {phase.get('phase')} / {row['workload']}", mode, row[mode]))
    if nested:
        lines.extend(["", "### Nested execution", "",
                      "| Workload | Outer mode / tier | Outer proof | Inner tier | Inner untraced | Inner reasons | Read / write recorded | Changed input reran |",
                      "| --- | --- | --- | --- | --- | --- | --- | --- |"])
        for workload, mode, run in nested:
            inner, control = run.get("inner", {}), run.get("outer_control")
            proof = run.get("classification") or ("recorded" if run.get("proof_recorded") else "not recorded")
            access = (f"read={control['read_recorded']}; write={control['write_recorded']}"
                      if control else "not measured")
            changed = (f"reran={control['input_change_reran']}; output changed={control['output_reflects_change']}"
                       if control else "not measured")
            cells = [workload, f"{mode} / {run.get('tier') or '-'}", proof, inner.get("tier") or "none",
                     inner.get("untraced", "not measured"), "; ".join(inner.get("reasons", [])) or "-", access, changed]
            lines.append("| " + " | ".join(_cell(value) for value in cells) + " |")
    renames = result.get("observations", {}).get("rename-cases", [])
    if renames:
        lines.extend(["", "### Rename observations (not a gate)", "",
                      "| Case | Observer | Recorded | Input paths and ids | Result 1 | Run 2 | Result 2 | Tracer-only paths | Reason |",
                      "| --- | --- | --- | --- | --- | --- | --- | --- | --- |"])
        for item in renames:
            inputs = "; ".join(f"{entry['path']} = {entry['id']}" for entry in item.get("inputs", [])) or "-"
            only = "; ".join(f"{entry['path']} = {entry['id']}" for entry in item.get("tracer_only", [])) or "-"
            reason = item.get("error") or item.get("proof_error") or "; ".join(item.get("reason", [])) or "-"
            cells = [item.get("case"), item.get("observer"), item.get("recorded", "not measured"), inputs,
                     json.dumps(item.get("result1")), item.get("run2", "not measured"),
                     json.dumps(item.get("result2")), only, reason]
            lines.append("| " + " | ".join(_cell(value) for value in cells) + " |")
    boundary = result.get("observations", {}).get("tool-boundary", [])
    if boundary:
        lines.extend(["", "### Tool directory changes", "",
                      "| Observer | Changed directories | Tier / tracer | Command ran | Proof recorded | Replay outcome | Expected | View unchanged |",
                      "| --- | --- | --- | --- | --- | --- | --- | --- |"])
        for item in boundary:
            cells = [item.get("observer"), ", ".join(item.get("tool_directories", [])),
                     f"{item.get('tier') or '-'} / {item.get('tracer') or '-'}",
                     item.get("command_ran"), item.get("proof_recorded"), item.get("replay_outcome"),
                     item.get("expected"), item.get("view_unchanged")]
            lines.append("| " + " | ".join(_cell(value) for value in cells) + " |")
    if result["runner"] == "ubuntu-slim":
        fallbacks = result.get("observations", {}).get("untraced-fallback", [])
        if fallbacks:
            lines.extend(["", f"### Ran without a proof on this runner: {len(fallbacks)}", "",
                          "| Workload | Tier | Record exit | Replay exit | Reason |",
                          "| --- | --- | --- | --- | --- |"])
            for item in fallbacks:
                cells = [item["workload"], item["tier"], item["record_exit"], item["replay_exit"],
                         "; ".join(item["reason"])]
                lines.append("| " + " | ".join(_cell(value) for value in cells) + " |")
        exits = [item for item in result.get("observations", {}).get("exit-seven", []) if item.get("mode") != "ptrace"]
        if exits:
            lines.extend(["", "### Slim overlay availability", "",
                          "| Mode | Tier started | Command ran | Exit | Proof recorded | Reason |",
                          "| --- | --- | --- | --- | --- | --- |"])
            for item in exits:
                cells = [item.get("mode"), item.get("tier") or "none", item.get("command_ran", "unknown"),
                         item.get("exit"), item.get("proof_recorded", "unknown"), "; ".join(item.get("reason", [])) or "-"]
                lines.append("| " + " | ".join(_cell(value) for value in cells) + " |")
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
