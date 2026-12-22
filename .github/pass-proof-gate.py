#!/usr/bin/env python3
"""Admit only a complete, current main-branch Collector deployment."""
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import time

REPOSITORY = "jwaldrip/stoop"
REPOSITORY_ID = "1461965814"
OWNER_ID = "43164"
SHA = re.compile(r"^[0-9a-f]{40}$")
MODE = re.compile(r"^\S+Z Passes unauthenticated route: HTTP (410|401) \(enabled=(false|true)\)\r?$", re.MULTILINE)


class EvidenceError(Exception):
    pass


def candidate(event, repository, repository_id, owner_id):
    if not isinstance(event, dict) or not isinstance(event.get("workflow_run"), dict):
        raise EvidenceError("malformed workflow event")
    if repository != REPOSITORY or repository_id != REPOSITORY_ID or owner_id != OWNER_ID:
        return None, "unexpected repository identity"
    run = event["workflow_run"]
    if run.get("event") != "push" or run.get("head_branch") != "main" or run.get("conclusion") != "success":
        return None, "upstream is not a successful push to this repository's main branch"
    head_repo = run.get("head_repository")
    if not isinstance(head_repo, dict) or not isinstance(head_repo.get("full_name"), str):
        raise EvidenceError("malformed upstream repository")
    if head_repo["full_name"] != repository:
        return None, "upstream is not a successful push to this repository's main branch"
    run_id, attempt, sha = run.get("id"), run.get("run_attempt"), run.get("head_sha")
    if (type(run_id) is not int or run_id <= 0 or type(attempt) is not int or attempt <= 0
            or not isinstance(sha, str) or not SHA.fullmatch(sha)):
        raise EvidenceError("malformed upstream run identity")
    return (run_id, attempt, sha), None


def deployment(jobs):
    selected = {}
    for name in ("release / deploy", "release / proof"):
        matching = [job for job in jobs if isinstance(job, dict) and job.get("name") == name]
        if len(matching) > 1:
            raise EvidenceError("ambiguous upstream deploy jobs")
        if not matching or matching[0].get("status") != "completed" or matching[0].get("conclusion") != "success":
            return None, "upstream deploy and proof jobs did not both succeed"
        selected[name] = matching[0]
    job_id = selected["release / deploy"].get("id")
    if type(job_id) is not int or job_id <= 0:
        raise EvidenceError("malformed deploy job identity")
    return job_id, None


def mode_from_log(log):
    # Job logs can contain terminal escapes. They stay in memory and are never printed.
    text = re.sub(r"\x1b\[[0-?]*[ -/]*[@-~]", "", log.decode("utf-8"))
    matches = MODE.findall(text)
    if len(matches) != 1:
        raise EvidenceError("deploy log did not contain exactly one pass-service mode")
    mode = {("410", "false"): "off", ("401", "true"): "on"}.get(matches[0])
    if mode is None:
        raise EvidenceError("deploy log contained an inconsistent pass-service mode")
    return mode


def api(path, *, paginate=False, log=False):
    args = ["gh", "api"]
    if paginate:
        args += ["--paginate", "--slurp"]
    if log:
        args.append("--allow-escape-sequences")
    args.append(path)
    for attempt in range(3):
        try:
            return subprocess.run(args, check=True, capture_output=True, timeout=20).stdout
        except (OSError, subprocess.CalledProcessError, subprocess.TimeoutExpired) as error:
            if attempt == 2:
                raise EvidenceError("cannot read upstream Actions evidence") from error
            time.sleep(0.25 * (attempt + 1))
    raise EvidenceError("cannot read upstream Actions evidence")


def jobs_for_attempt(run_id, attempt):
    pages = json.loads(api(f"repos/{REPOSITORY}/actions/runs/{run_id}/attempts/{attempt}/jobs?per_page=100", paginate=True))
    if not isinstance(pages, list) or not pages:
        raise EvidenceError("malformed upstream jobs pages")
    total = None
    jobs = []
    for page in pages:
        if not isinstance(page, dict) or type(page.get("total_count")) is not int or not isinstance(page.get("jobs"), list):
            raise EvidenceError("malformed upstream jobs page")
        if total is None:
            total = page["total_count"]
        if page["total_count"] != total:
            raise EvidenceError("inconsistent upstream jobs count")
        jobs.extend(page["jobs"])
    if (len(jobs) != total or any(not isinstance(job, dict) or type(job.get("id")) is not int for job in jobs)
            or len({job["id"] for job in jobs}) != len(jobs)):
        raise EvidenceError("incomplete upstream jobs list")
    return jobs


def current_attempt(run_id):
    run = json.loads(api(f"repos/{REPOSITORY}/actions/runs/{run_id}"))
    attempt = run.get("run_attempt") if isinstance(run, dict) else None
    if type(attempt) is not int or attempt <= 0:
        raise EvidenceError("malformed current Collector attempt")
    return attempt


def on_main(sha):
    remote = subprocess.run(["git", "ls-remote", "--exit-code", "origin", "refs/heads/main"], capture_output=True, timeout=20)
    if remote.returncode == 2:
        return False
    if remote.returncode != 0:
        raise EvidenceError("cannot read the main branch")
    fetched = subprocess.run(["git", "fetch", "--no-tags", "origin", "+refs/heads/main:refs/remotes/origin/pass-proof-main"], capture_output=True, timeout=20)
    if fetched.returncode != 0:
        raise EvidenceError("cannot fetch the main branch")
    ancestry = subprocess.run(["git", "merge-base", "--is-ancestor", sha, "refs/remotes/origin/pass-proof-main"], capture_output=True, timeout=20)
    if ancestry.returncode not in (0, 1):
        raise EvidenceError("cannot verify main ancestry")
    return ancestry.returncode == 0


def evidence(read):
    for attempt in range(3):
        try:
            return read()
        except (EvidenceError, OSError, ValueError, UnicodeError, subprocess.TimeoutExpired) as error:
            if attempt == 2:
                if isinstance(error, EvidenceError):
                    raise
                raise EvidenceError("cannot read or parse deployment evidence") from error
            time.sleep(0.25 * (attempt + 1))
    raise EvidenceError("cannot read deployment evidence")


# The previous 1500-second limit expired during successful releases of up to 2237 seconds.
RELEASE_WAIT = 3000


def release_commit(sha):
    # Release only runs on changes to Cargo.toml. Look for the merge on
    # main, not the pull request commit that originally changed the file.
    result = subprocess.run(["git", "log", "-1", "--first-parent", "--format=%H", sha, "--", "Cargo.toml"],
                            capture_output=True, text=True, timeout=20)
    commit = result.stdout.strip()
    if result.returncode or not SHA.fullmatch(commit):
        raise EvidenceError("cannot find the commit that set the release version")
    return commit


def wait_for_release(sha):
    # Prefer the push itself, which can contain more than one commit.
    pushed = sha
    deadline = time.monotonic() + RELEASE_WAIT
    run_id = None
    while True:
        path = f"repos/{REPOSITORY}/actions/workflows/release.yml/runs?event=push&branch=main&head_sha={sha}&per_page=2"
        listing = json.loads(api(path))
        runs = listing.get("workflow_runs")
        if run_id is None and runs == [] and listing.get("total_count") == 0:
            if sha == pushed:
                sha = release_commit(pushed)
                if sha != pushed:
                    continue
            return  # Both callers still require the published client.
        if not isinstance(runs, list) or len(runs) != 1 or listing.get("total_count") != 1:
            raise EvidenceError("incomplete or ambiguous release history")
        run = runs[0]
        if (run.get("head_sha") != sha or run.get("head_branch") != "main" or run.get("event") != "push"
                or type(run.get("id")) is not int or run["id"] <= 0 or run_id not in (None, run["id"])):
            raise EvidenceError("mismatched release identity")
        run_id = run["id"]
        if run.get("status") == "completed":
            # An earlier release can have failed after publishing. For a
            # later push the caller checks the actual publication, as before.
            if sha == pushed and run.get("conclusion") != "success":
                raise EvidenceError(f"Release run {run_id} did not succeed")
            return
        if run.get("status") not in {"queued", "in_progress", "requested", "waiting", "pending"}:
            raise EvidenceError("unknown release state")
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise EvidenceError(f"Release run {run_id} is still pending; client read not verified")
        time.sleep(min(30, remaining))


def check_pages_release(sha, version):
    if not SHA.fullmatch(sha) or not re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+", version):
        raise EvidenceError("invalid commit or documented version")

    def published():
        latest = json.loads(api(f"repos/{REPOSITORY}/releases/latest"))
        return latest.get("tag_name") == f"v{version}" and latest.get("draft") is False and latest.get("prerelease") is False

    if published():
        return
    wait_for_release(sha)
    if not published():
        raise EvidenceError(f"documentation requires published v{version}")


def output(deploy, reason, sha=None, mode=None):
    with open(os.environ["GITHUB_STEP_SUMMARY"], "a", encoding="utf-8") as summary:
        print(("Deploy admitted: " if deploy else "Not a deploy: ") + reason, file=summary)
    with open(os.environ["GITHUB_OUTPUT"], "a", encoding="utf-8") as result:
        print(f"deploy={'true' if deploy else 'false'}", file=result)
        if deploy:
            print(f"sha={sha}\nmode={mode}", file=result)


def main():
    try:
        event = json.loads(Path(os.environ["GITHUB_EVENT_PATH"]).read_text(encoding="utf-8"))
        identity, reason = candidate(event, os.environ.get("GITHUB_REPOSITORY"),
                                     os.environ.get("GITHUB_REPOSITORY_ID"), os.environ.get("GITHUB_REPOSITORY_OWNER_ID"))
        if reason:
            output(False, reason)
            return 0
        run_id, attempt, sha = identity
        source = f"Collector run {run_id}, attempt {attempt}, commit {sha}"
        latest = evidence(lambda: current_attempt(run_id))
        if attempt < latest:
            output(False, f"{source} superseded by attempt {latest}")
            return 0
        if attempt != latest:
            raise EvidenceError("event attempt exceeds the current Collector attempt")
        job_id, reason = evidence(lambda: deployment(jobs_for_attempt(run_id, attempt)))
        if reason:
            output(False, f"{source}: {reason}")
            return 0
        if not evidence(lambda: on_main(sha)):
            output(False, f"{source}: commit is not on refs/heads/main")
            return 0
        mode = evidence(lambda: mode_from_log(api(f"repos/{REPOSITORY}/actions/jobs/{job_id}/logs", log=True)))
        if mode == "on":
            wait_for_release(sha)
            if evidence(lambda: current_attempt(run_id)) != attempt:
                raise EvidenceError("Collector attempt changed during publication")
        output(True, source, sha, mode)
        return 0
    except Exception as error:
        reason = str(error) if isinstance(error, EvidenceError) else "cannot read or parse deployment evidence"
        with open(os.environ["GITHUB_STEP_SUMMARY"], "a", encoding="utf-8") as summary:
            print(f"Proof blocked: {reason}", file=summary)
        print(f"Proof blocked: {reason}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    if sys.argv[1:2] == ["--pages"]:
        check_pages_release(os.environ["GITHUB_SHA"], sys.argv[2])
    else:
        sys.exit(main())
