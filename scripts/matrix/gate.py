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


def _expected_untraced_platform(result):
    runner = result.get("runner")
    observations = result.get("observations")
    if not isinstance(observations, dict):
        return False
    if runner == "ubuntu-slim":
        fallbacks = observations.get("untraced-fallback")
        return (isinstance(fallbacks, list) and bool(fallbacks)
                and all(isinstance(item, dict) and item.get("record_exit") == 0
                        and item.get("replay_exit") == 0 and item.get("reason") for item in fallbacks))
    if runner == "windows-2022":
        controls = observations.get("windows-unsupported")
        return (isinstance(controls, dict)
                and all(isinstance(controls.get(mode), dict) and controls[mode].get("passed") is True
                        and controls[mode].get("proof") is False and controls[mode].get("job") is False
                        for mode in ("default", "auto", "overlay")))
    return False


def _tracer_findings(result):
    measurements = result.get("measurements")
    if measurements is None or measurements == {}:
        message = f"{result.get('runner', 'unknown platform')}: no measured overlay row"
        return (["tracer: not measured"], [], True) if _expected_untraced_platform(result) else (
            ["tracer: not measured", message], [message], True)
    if not isinstance(measurements, dict):
        return ["tracer: invalid measurements"], ["tracer: invalid measurements"], False
    findings, failures = [], []
    missing = False
    seen_tracer = False
    seen_measured = False
    for workload, modes in sorted(measurements.items()):
        if not isinstance(modes, dict):
            message = f"{workload}: invalid modes"
            findings.append(message)
            failures.append(message)
            continue
        for mode, data in sorted(modes.items()):
            if mode == "native":
                continue
            label = f"{workload} / {mode}"
            seen_tracer = True
            if not isinstance(data, dict):
                message = f"{label}: invalid measurement"
                findings.append(message)
                failures.append(message)
                continue
            records = data.get("records")
            if records is None or records == []:
                findings.append(f"{label} tracer: not measured")
                missing = True
                continue
            if not isinstance(records, list):
                message = f"{label}: invalid records"
                findings.append(message)
                failures.append(message)
                continue
            seen_measured = True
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
        findings.append("tracer: not measured")
        missing = True
    if not seen_measured and not _expected_untraced_platform(result):
        message = f"{result.get('runner', 'unknown platform')}: no measured overlay row"
        findings.append(message)
        failures.append(message)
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
            message = f"run failure: {error}"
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
