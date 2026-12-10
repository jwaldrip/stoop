#!/usr/bin/env python3
"""Join runner artifacts and GitHub Actions step timings into runner results."""

import argparse
import copy
from datetime import datetime
import json
from pathlib import Path
import statistics
import sys
from urllib.error import HTTPError, URLError
from urllib.request import Request, urlopen

import fixtures


def jobs_api(repository, run, attempt):
    page, jobs = 1, []
    while True:
        url = (f"https://api.github.com/repos/{repository}/actions/runs/{run}/attempts/"
               f"{attempt}/jobs?per_page=100&page={page}")
        request = Request(url, headers={"Accept": "application/vnd.github+json",
                                       "X-GitHub-Api-Version": "2022-11-28",
                                       "User-Agent": "stoop-overlay-matrix"})
        with urlopen(request, timeout=30) as response:
            data = json.load(response)
        batch = data.get("jobs")
        if not isinstance(batch, list):
            raise ValueError("jobs API returned no jobs list")
        jobs.extend(batch)
        if len(batch) < 100:
            return {job["name"]: job for job in jobs}
        page += 1


def step_seconds(job, name):
    matches = [step for step in job.get("steps", []) if step.get("name") == name]
    if len(matches) != 1:
        return None
    step = matches[0]
    if not step.get("started_at") or not step.get("completed_at"):
        return None
    parse = lambda value: datetime.fromisoformat(value.replace("Z", "+00:00"))
    return (parse(step["completed_at"]) - parse(step["started_at"])).total_seconds()

def stats(samples, source="GitHub Actions jobs API, 1 s resolution"):
    if not samples:
        return None
    return {"median_s": statistics.median(samples), "max_s": max(samples), "samples_s": samples,
            "source": source}


def _load(path):
    with path.open(encoding="utf-8") as source:
        value = json.load(source)
    if not isinstance(value, dict):
        raise ValueError(f"{path}: expected JSON object")
    return value


def combine(artifacts, expected, jobs):
    groups, startups, reuses, sandboxes = {}, {}, {}, {}
    for path in sorted(artifacts.glob("*/results.json")):
        data = _load(path)
        runner = data.get("runner")
        if not isinstance(runner, str):
            raise ValueError(f"{path}: runner is missing")
        if data.get("infrastructure_error"):
            raise ValueError(f"{runner}: {data['infrastructure_error']}")
        groups.setdefault(runner, []).append((path, data))
    for path in sorted(artifacts.glob("*/startup.json")):
        data = _load(path)
        if data.get("runner") in startups:
            raise ValueError(f"duplicate startup result for {data['runner']}")
        startups[data.get("runner")] = (path, data)
    for path in sorted(artifacts.glob("*/reuse.json")):
        data = _load(path)
        runner = data.get("runner")
        reuses.setdefault(runner, []).extend(data.get("checks", {}).get("reuse", []))
    for path in sorted(artifacts.glob("*/sandbox.json")):
        data = _load(path)
        runner = data.get("runner")
        if runner in sandboxes:
            raise ValueError(f"duplicate sandbox result for {runner}")
        sandboxes[runner] = (path, data)
    combined = []
    for runner in expected:
        if runner not in groups:
            startup = startups.get(runner, (None, {}))[1]
            combined.append({"runner": runner, "not_run": True, "measurements": {},
                             "startup": startup.get("modes", {}), "observations": {},
                             "checks": {}, "failures": ["platform rows not run: no results artifact"]})
            continue
        entries = groups[runner]
        first = entries[0][1]
        if not first.get("job_name"):
            result = copy.deepcopy(first)
            result["measurements"] = {}
            result["startup"] = {}
            result["failures"] = []
            result["checks"] = {name: [] for name in ("dominance", "reuse", "file_command", "teardown")}
            result["observations"] = {}
            for artifact, sample in entries:
                for workload, modes in sample.get("measurements", {}).items():
                    if workload in result["measurements"]:
                        raise ValueError(f"duplicate {runner} workload {workload}")
                    result["measurements"][workload] = copy.deepcopy(modes)
                    for data in result["measurements"][workload].values():
                        for record in data.get("records", []):
                            record["proof_artifact"] = artifact.parent.name
                result["startup"].update(sample.get("startup", {}))
                for key, value in sample.get("observations", {}).items():
                    if key == "untraced-fallback":
                        result["observations"].setdefault(key, []).extend(copy.deepcopy(value))
                    else:
                        result["observations"][key] = copy.deepcopy(value)
                result["failures"].extend(sample.get("failures", []))
                for name, checks in sample.get("checks", {}).items():
                    copied = copy.deepcopy(checks)
                    for check in copied:
                        check["proof_artifact"] = artifact.parent.name
                    result["checks"].setdefault(name, []).extend(copied)
        else:
            result = copy.deepcopy(first)
            result["measurements"] = {}
            result["failures"] = []
            result["checks"] = {name: [] for name in ("dominance", "reuse", "file_command", "teardown")}
            result["observations"] = {}
            for artifact, sample in entries:
                job_name = sample.get("job_name")
                if job_name not in jobs:
                    raise ValueError(f"jobs API has no completed job {job_name!r}")
                job = jobs[job_name]
                result["failures"].extend(sample.get("failures", []))
                result["observations"].update(sample.get("observations", {}))
                for name, checks in sample.get("checks", {}).items():
                    result["checks"].setdefault(name, []).extend(checks)
                for workload, modes in sample.get("measurements", {}).items():
                    row = result["measurements"].setdefault(workload, {})
                    for mode, data in modes.items():
                        if mode not in row:
                            row[mode] = copy.deepcopy(data)
                            row[mode]["records"] = []
                            row[mode]["record_samples"] = []
                            row[mode]["skip_samples"] = []
                        target = row[mode]
                        for record in data.get("records", []):
                            record = copy.deepcopy(record)
                            record["proof_artifact"] = artifact.parent.name
                            target["records"].append(record)
                        for phase in ("record", "skip"):
                            seconds = (data["paired_seconds"].get(phase) if data.get("paired_same_step")
                                       else step_seconds(job, data.get("step_names", {}).get(phase)))
                            if seconds is None:
                                result.setdefault("measurement_warnings", []).append(
                                    f"{job_name}: {mode} {workload} {phase} timing not measured")
                            else:
                                target[phase + "_samples"].append(seconds)
            for modes in result["measurements"].values():
                for data in modes.values():
                    for phase in ("record", "skip"):
                        source = "paired process time.perf_counter" if data.get("paired_same_step") else "GitHub Actions jobs API, 1 s resolution"
                        data[phase] = stats(data.pop(phase + "_samples"), source)
        for check in reuses.get(runner, []):
            if runner == "ubuntu-slim" and check.get("classification") == "ran without a proof on this runner":
                result["observations"].setdefault("untraced-fallback", []).append({
                    "workload": "reuse " + check["name"], "tier": "auto", "record_exit": 0,
                    "replay_exit": 0, "reason": [check["fallback_reason"]]})
            else:
                result["checks"]["reuse"].append(check)
        if runner in startups:
            artifact, startup = startups[runner]
            for mode, data in startup.get("modes", {}).items():
                item = copy.deepcopy(data)
                item["proof_artifact"] = artifact.parent.name
                result["startup"][mode] = item
        if runner in sandboxes:
            artifact, sandbox = sandboxes[runner]
            result["observations"]["ci-sandbox"] = sandbox.get("phases", [])
            for phase in sandbox.get("phases", []):
                result["failures"].extend(phase.get("failures", []))
                for check in phase.get("dominance", []):
                    item = copy.deepcopy(check)
                    item["proof_artifact"] = artifact.parent.name
                    for key in ("trace_proof", "overlay_proof"):
                        if item.get(key):
                            item[key] = f"{phase['phase']}/evidence/{item[key]}"
                    result["checks"]["dominance"].append(item)
        elif runner in {"ubuntu-24.04", "ubuntu-24.04-arm"}:
            result["failures"].append("CI sandbox: not run, no result artifact")
        expected_workloads = fixtures.LINUX_WORKLOADS if runner in {"ubuntu-24.04", "ubuntu-24.04-arm"} else fixtures.WORKLOADS
        result["not_measured_workloads"] = sorted(set(expected_workloads) - result["measurements"].keys())
        combined.append(result)
    return combined


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--artifacts", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--expected", required=True, help="JSON array of runner names")
    parser.add_argument("--repository", required=True)
    parser.add_argument("--run", required=True)
    parser.add_argument("--attempt", required=True)
    options = parser.parse_args()
    try:
        expected = json.loads(options.expected)
        if not isinstance(expected, list) or not all(isinstance(value, str) for value in expected):
            raise ValueError("expected runners must be a JSON string array")
        jobs = jobs_api(options.repository, options.run, options.attempt)
        results = combine(options.artifacts, expected, jobs)
        options.output.mkdir(parents=True, exist_ok=True)
        for index, result in enumerate(results):
            target = options.output / f"runner-{index:02}" / "results.json"
            target.parent.mkdir()
            target.write_text(json.dumps(result, indent=2, sort_keys=True) + "\n", encoding="utf-8")
            print(f"{result['runner']}: {target}")
    except (OSError, ValueError, TypeError, KeyError, HTTPError, URLError) as error:
        print(f"matrix aggregation failed: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
