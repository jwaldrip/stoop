#!/usr/bin/env python3
"""Gate matrix results on correctness, never on timings or input counts."""

import argparse
import json
from pathlib import Path
import sys


CHECKS = ("reuse", "file_command", "teardown")
FUSE_TRACER = "overlay-fuse"
TIER_TRACERS = {
    "fuse-userns": FUSE_TRACER,
    "fuse-sudo": FUSE_TRACER,
    "fuse-host": FUSE_TRACER,
    "nfs-sudo": "overlay-nfs",
    "nfs": "overlay-nfs",
    "smb": "overlay-smb",
}


def _requested_mode(mode):
    if mode in {"overlay", "overlay-fuse", "overlay-nfs", "overlay-smb"}:
        return "overlay", None
    tier = mode.removeprefix("overlay-")
    if tier == "auto" or tier in TIER_TRACERS:
        return "overlay", tier
    return None, None


def _slim_fallback_run(run):
    if not isinstance(run, dict):
        return False
    def explains(lines):
        return isinstance(lines, list) and any(isinstance(line, str) and "not traced" in line
                                                and "running without a proof" in line for line in lines)
    return (run.get("classification") == "ran without a proof on this runner"
            and run.get("record_exit") == 0 and run.get("skip_exit") == 0
            and run.get("command_ran") is True and run.get("replay_command_ran") is True
            and explains(run.get("reason")) and explains(run.get("replay_reason")))


def _expected_untraced_pair(result, data):
    runner = result.get("runner")
    if runner == "ubuntu-slim":
        runs = data.get("runs")
        return isinstance(runs, list) and bool(runs) and all(_slim_fallback_run(run) for run in runs)
    if runner == "windows-2022":
        observations = result.get("observations")
        controls = observations.get("windows-unsupported") if isinstance(observations, dict) else None
        pair = data.get("unsupported_control")
        return (isinstance(pair, dict) and pair.get("passed") is True
                and pair.get("proof") is False and pair.get("job") is False
                and isinstance(controls, dict)
                and all(isinstance(controls.get(mode), dict) and controls[mode].get("passed") is True
                        and controls[mode].get("proof") is False and controls[mode].get("job") is False
                        for mode in ("default", "auto", "overlay")))
    return False


def _tracer_findings(result):
    measurements = result.get("measurements")
    runner = result.get("runner", "unknown platform")
    if measurements is None or measurements == {}:
        message = f"{runner}: no measured overlay row"
        return [message], [message], True
    if not isinstance(measurements, dict):
        return [f"{runner}: invalid measurements"], [f"{runner}: invalid measurements"], False
    findings, failures = [], []
    missing = False
    seen_tracer = False
    for workload, modes in sorted(measurements.items()):
        if not isinstance(modes, dict):
            message = f"{workload}: invalid modes"
            findings.append(message)
            failures.append(message)
            continue
        for mode, data in sorted(modes.items()):
            if mode == "native":
                continue
            label = f"{runner}: {workload} / {mode}"
            seen_tracer = True
            if not isinstance(data, dict):
                message = f"{label}: invalid measurement"
                findings.append(message)
                failures.append(message)
                continue
            allowed_untraced = _expected_untraced_pair(result, data)
            runs = data.get("runs", [])
            if not isinstance(runs, list):
                message = f"{label}: invalid runs"
                findings.append(message)
                failures.append(message)
                continue
            for run in runs:
                if not isinstance(run, dict):
                    message = f"{label}: invalid run"
                    findings.append(message)
                    failures.append(message)
                    continue
                for key in ("reason", "replay_reason"):
                    reasons = run.get(key, [])
                    if not isinstance(reasons, list) or any(not isinstance(line, str) for line in reasons):
                        message = f"{label}: invalid {key}"
                        findings.append(message)
                        failures.append(message)
                        continue
                    for line in reasons:
                        if ("not traced" in line.lower() or "running without a proof" in line.lower()) and not (
                                allowed_untraced or (runner == "ubuntu-slim" and _slim_fallback_run(run))):
                            message = f"{label}: unexpected untraced run: {line}"
                            findings.append(message)
                            failures.append(message)
            records = data.get("records")
            if records is None or records == []:
                if not allowed_untraced:
                    message = f"{runner}: no measured overlay row for {workload} / {mode}"
                    findings.append(message)
                    failures.append(message)
                missing = True
                continue
            if not isinstance(records, list):
                message = f"{label}: invalid records"
                findings.append(message)
                failures.append(message)
                continue
            expected_records = sum(not (runner == "ubuntu-slim" and _slim_fallback_run(run)) for run in runs)
            if runs and len(records) != expected_records:
                message = f"{label}: {len(records)} proof records for {expected_records} proof-required runs"
                findings.append(message)
                failures.append(message)
            observer = data.get("requested_observer")
            tier = data.get("requested_tier")
            mode_observer, mode_tier = _requested_mode(mode)
            if observer != mode_observer or mode_observer is None:
                message = f"{label}: requested observer {observer!r} does not match mode"
                findings.append(message)
                failures.append(message)
                continue
            if mode_tier is not None and tier != mode_tier:
                message = f"{label}: requested tier {tier!r} does not match mode"
                findings.append(message)
                failures.append(message)
                continue
            for index, record in enumerate(records, 1):
                prefix = f"{label} record {index}"
                if not isinstance(record, dict):
                    message = f"{prefix}: invalid record"
                elif observer == "overlay":
                    actual_tier = record.get("tier")
                    selected = actual_tier if tier == "auto" else tier
                    expected = TIER_TRACERS.get(selected)
                    mode_tracer = mode if mode in {"overlay-fuse", "overlay-nfs", "overlay-smb"} else None
                    actual = record.get("tracer")
                    if actual_tier is None:
                        message = f"{prefix}: selected overlay tier was not reported"
                    elif expected is None:
                        message = f"{prefix}: unknown requested overlay tier {selected!r}"
                    elif tier != "auto" and actual_tier != tier:
                        message = f"{prefix}: requested tier {tier}, recorded tier {actual_tier}"
                    elif mode_tracer is not None and expected != mode_tracer:
                        message = f"{prefix}: tier {selected} does not match mode {mode}"
                    elif actual != expected:
                        message = f"{prefix}: requested {selected}, tracer {actual!r}, expected {expected}"
                    elif record.get("contract") != 2:
                        message = f"{prefix}: overlay contract {record.get('contract')!r}, expected 2"
                    else:
                        message = None
                else:
                    message = f"{prefix}: invalid requested observer {observer!r}"
                if message is not None:
                    findings.append(message)
                    failures.append(message)
    if not seen_tracer:
        message = f"{runner}: no measured overlay row"
        findings.append(message)
        failures.append(message)
        missing = True
    return findings, failures, missing


def inspect(result):
    """Return all findings, failures, and whether a check was not measured.

    Checks carry a boolean passed; measurements record their requested overlay tier and proof.
    """
    if not isinstance(result, dict):
        return ["invalid results: expected an object"], ["invalid results: expected an object"], False
    findings, failures, missing = _tracer_findings(result)
    unmeasured = result.get("not_measured_workloads", [])
    if not isinstance(unmeasured, list):
        findings.append("invalid not_measured_workloads list")
        failures.append("invalid not_measured_workloads list")
    else:
        for workload in unmeasured:
            findings.append(f"{workload}: not measured")
            missing = True
    errors = result.get("failures", [])
    if not isinstance(errors, list):
        findings.append("invalid failures list")
        failures.append("invalid failures list")
    else:
        for error in errors:
            message = f"run failure: {result.get('runner', 'unknown platform')}: {error}"
            findings.append(message)
            failures.append(message)
    checks = result.get("checks", {})
    if not isinstance(checks, dict):
        findings.append("invalid checks object")
        failures.append("invalid checks object")
        return findings, failures, missing
    for check in CHECKS:
        items = checks.get(check)
        if items is None or items == []:
            findings.append(f"{check}: not measured")
            missing = True
            continue
        if not isinstance(items, list):
            message = f"{check}: invalid result list"
            findings.append(message)
            failures.append(message)
            continue
        for index, item in enumerate(items, 1):
            label = f"{check} / {item.get('name', index)}" if isinstance(item, dict) else f"{check} / {index}"
            if not isinstance(item, dict):
                messages = [f"{label}: invalid result"]
            elif item.get("passed") is True:
                messages = []
            elif item.get("passed") is False:
                messages = [f"{label}: failed {item.get('detail', '')}".rstrip()]
            else:
                messages = [f"{label}: invalid passed value"]
            findings.extend(messages)
            failures.extend(messages)
    return findings, failures, missing


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("results", nargs="+", type=Path)
    parser.add_argument("--require-all", action="store_true", help="fail if a correctness check was not measured")
    parser.add_argument("--draft-macos-skipped", action="store_true",
                        help="report macOS omitted from a draft pull request")
    args = parser.parse_args(argv)
    if args.draft_macos_skipped:
        print("macOS: not run because the pull request is a draft")
    failed = False
    unreadable = False
    for path in args.results:
        try:
            with path.open(encoding="utf-8") as source:
                result = json.load(source)
        except (OSError, UnicodeError, json.JSONDecodeError) as error:
            print(f"{path}: cannot read results: {error}", file=sys.stderr)
            unreadable = True
            continue
        findings, failures, missing = inspect(result)
        for finding in findings:
            print(f"{path}: {finding}")
        if not findings:
            print(f"{path}: correctness checks passed")
        failed |= bool(failures) or (args.require_all and missing)
    return int(unreadable or failed)


if __name__ == "__main__":
    sys.exit(main())
