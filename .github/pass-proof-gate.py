#!/usr/bin/env python3
"""Admit only a completed main-branch Collector deployment for the pass proof."""
import json
import os
from pathlib import Path
import re
import subprocess
import sys

REPOSITORY = "jwaldrip/stoop"
REPOSITORY_ID = "1461965814"
OWNER_ID = "43164"
SHA = re.compile(r"^[0-9a-f]{40}$")
MODE = re.compile(r"^\S+Z Passes unauthenticated route: HTTP (410|401) \(enabled=(false|true)\)\r?$", re.MULTILINE)


def candidate(event, repository, repository_id, owner_id):
    if repository != REPOSITORY or repository_id != REPOSITORY_ID or owner_id != OWNER_ID:
        return None, "unexpected repository identity"
    run = event.get("workflow_run") if isinstance(event, dict) else None
    if not isinstance(run, dict):
        return None, "missing upstream workflow run"
    head_repo = run.get("head_repository")
    if (run.get("event") != "push" or run.get("head_branch") != "main"
            or not isinstance(head_repo, dict) or head_repo.get("full_name") != repository
            or run.get("conclusion") != "success"):
        return None, "upstream is not a successful push to this repository's main branch"
    run_id, attempt, sha = run.get("id"), run.get("run_attempt"), run.get("head_sha")
    if (type(run_id) is not int or run_id <= 0 or type(attempt) is not int or attempt <= 0
            or not isinstance(sha, str) or not SHA.fullmatch(sha)):
        return None, "invalid upstream run identity"
    return (run_id, attempt, sha), None


def deployment(jobs):
    selected = {}
    for name in ("release / deploy", "release / proof"):
        matching = [job for job in jobs if job.get("name") == name]
        if len(matching) != 1 or matching[0].get("status") != "completed" or matching[0].get("conclusion") != "success":
            return None, "upstream deploy and proof jobs did not both succeed"
        selected[name] = matching[0]
    job_id = selected["release / deploy"].get("id")
    if type(job_id) is not int or job_id <= 0:
        return None, "invalid deploy job identity"
    return job_id, None


def mode_from_log(log):
    matches = MODE.findall(log)
    if len(matches) != 1:
        return None
    return {("410", "false"): "off", ("401", "true"): "on"}.get(matches[0])


def api(path):
    result = subprocess.run(["gh", "api", path], check=True, capture_output=True, text=True)
    return result.stdout


def jobs_for_attempt(run_id, attempt):
    jobs = []
    page = 1
    while True:
        result = json.loads(api(f"repos/{REPOSITORY}/actions/runs/{run_id}/attempts/{attempt}/jobs?per_page=100&page={page}"))
        batch = result.get("jobs")
        if not isinstance(batch, list):
            raise ValueError("invalid upstream job response")
        jobs.extend(batch)
        if len(batch) < 100:
            return jobs
        page += 1


def output(deploy, reason, sha=None, mode=None):
    with open(os.environ["GITHUB_STEP_SUMMARY"], "a", encoding="utf-8") as summary:
        print(("Deploy admitted: " if deploy else "Not a deploy: ") + reason, file=summary)
    with open(os.environ["GITHUB_OUTPUT"], "a", encoding="utf-8") as result:
        print(f"deploy={'true' if deploy else 'false'}", file=result)
        if deploy:
            print(f"sha={sha}\nmode={mode}", file=result)


def main():
    event = json.loads(Path(os.environ["GITHUB_EVENT_PATH"]).read_text(encoding="utf-8"))
    identity, reason = candidate(event, os.environ.get("GITHUB_REPOSITORY"),
                                 os.environ.get("GITHUB_REPOSITORY_ID"), os.environ.get("GITHUB_REPOSITORY_OWNER_ID"))
    if reason:
        output(False, reason)
        return
    run_id, attempt, sha = identity
    job_id, reason = deployment(jobs_for_attempt(run_id, attempt))
    if reason:
        output(False, reason)
        return
    ancestry = subprocess.run(["git", "merge-base", "--is-ancestor", sha, "HEAD"], check=False)
    if ancestry.returncode == 1:
        output(False, "upstream commit is not an ancestor of main")
        return
    if ancestry.returncode != 0:
        raise RuntimeError("could not verify main ancestry")
    mode = mode_from_log(api(f"repos/{REPOSITORY}/actions/jobs/{job_id}/logs"))
    if mode is None:
        output(False, "deploy did not record a pass-service mode")
        return
    output(True, "successful Collector deploy and proof on main", sha, mode)


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, subprocess.CalledProcessError, json.JSONDecodeError) as error:
        print(f"Cannot verify the upstream deployment: {type(error).__name__}", file=sys.stderr)
        sys.exit(1)
