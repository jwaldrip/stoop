#!/usr/bin/env python3
"""Join runner artifacts and GitHub Actions step timings into runner results."""

import argparse
import copy
from datetime import datetime
import json
import math
from pathlib import Path
import statistics
import sys
from urllib.error import HTTPError, URLError
from urllib.request import Request, urlopen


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


def stats(samples):
    if not samples:
        return None
    return {"median_s": statistics.median(samples), "max_s": max(samples), "samples_s": samples,
            "source": "GitHub Actions jobs API"}


def _load(path):
    with path.open(encoding="utf-8") as source:
        value = json.load(source)
    if not isinstance(value, dict):
        raise ValueError(f"{path}: expected JSON object")
    return value


def combine(artifacts, expected, jobs):
    groups, startups, reuses = {}, {}, {}
    for path in sorted(artifacts.rglob("results.json")):
        data = _load(path)
        runner = data.get("runner")
        if not isinstance(runner, str):
            raise ValueError(f"{path}: runner is missing")
        if data.get("infrastructure_error"):
            raise ValueError(f"{runner}: {data['infrastructure_error']}")
        groups.setdefault(runner, []).append((path, data))
    for path in sorted(artifacts.rglob("startup.json")):
        data = _load(path)
        if data.get("runner") in startups:
            raise ValueError(f"duplicate startup result for {data['runner']}")
        startups[data.get("runner")] = (path, data)
    for path in sorted(artifacts.rglob("reuse.json")):
        data = _load(path)
        runner = data.get("runner")
        reuses.setdefault(runner, []).extend(data.get("checks", {}).get("reuse", []))
    missing = sorted(set(expected) - groups.keys())
    if missing:
        raise ValueError("missing runner results: " + ", ".join(missing))
    combined = []
    for runner in expected:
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
                result["observations"].update(sample.get("observations", {}))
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
                            seconds = step_seconds(job, data.get("step_names", {}).get(phase))
                            if seconds is None:
                                result.setdefault("measurement_warnings", []).append(
                                    f"{job_name}: {mode} {workload} {phase} timing not measured")
                            else:
                                target[phase + "_samples"].append(seconds)
            for modes in result["measurements"].values():
                for data in modes.values():
                    for phase in ("record", "skip"):
                        data[phase] = stats(data.pop(phase + "_samples"))
        result["checks"]["reuse"].extend(reuses.get(runner, []))
        if runner in startups:
            artifact, startup = startups[runner]
            job_name = startup.get("job_name")
            if job_name not in jobs:
                raise ValueError(f"jobs API has no startup job {job_name!r}")
            result["failures"].extend(startup.get("failures", []))
            for mode, data in startup.get("modes", {}).items():
                if not data.get("valid"):
                    continue
                samples = [step_seconds(jobs[job_name], name) for name in data.get("step_names", [])]
                if len(samples) != 20 or any(value is None for value in samples):
                    result.setdefault("measurement_warnings", []).append(
                        f"{runner} {mode}: startup timings not measured")
                    continue
                ordered = sorted(samples)
                result["startup"][mode] = {"p50_s": statistics.median(samples),
                                           "p95_s": ordered[math.ceil(0.95 * len(ordered)) - 1],
                                           "samples_s": samples, "source": "GitHub Actions jobs API",
                                           "proof_duration_ms": data.get("proof_duration_ms", []),
                                           "proof_artifact": artifact.parent.name}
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
