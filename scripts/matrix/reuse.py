#!/usr/bin/env python3
"""Record and replay reuse proofs on separate Actions runners."""

import argparse
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tarfile

import dominance


COMMAND = "from pathlib import Path; print('REUSE_EXECUTED ' + Path('input.txt').read_text().strip())"


def execute(argv, cwd, env):
    process = subprocess.run(argv, cwd=cwd, env=env, stdout=subprocess.PIPE,
                             stderr=subprocess.STDOUT, text=True, errors="replace", timeout=300)
    return process.returncode, process.stdout


def environment():
    env = {key: value for key, value in os.environ.items()
           if not key.startswith(("STOOP_", "GIT_", "CARGO_", "RUSTUP_"))}
    env["STOOP_SHIMS"] = "off"
    env["STOOP_REPORT"] = "off"
    return env


def args(binary, root, mode):
    return [str(binary), "run", "--root", str(root), "--store", str(root / ".stoop"),
            "--key", "reuse-" + mode, "--observer", mode, "--", sys.executable, "-c", COMMAND]


def read_proof(root, mode):
    path = root / ".stoop" / "proofs" / ("reuse-" + mode + ".json")
    return dominance.read_proof(path) if path.is_file() else None


def valid(proof, mode):
    if proof is None:
        return False
    tracer = (proof.get("provenance") or {}).get("tracer", "")
    return tracer == "ptrace-seccomp" if mode == "ptrace" else tracer.startswith("overlay-")


def seed(binary, folder, modes):
    root = folder / "checkout"
    root.mkdir(parents=True, exist_ok=False)
    (root / "input.txt").write_text("reuse input\n", encoding="utf-8")
    commands = [["git", "init", "-q"], ["git", "add", "input.txt"],
                ["git", "-c", "user.name=Matrix", "-c", "user.email=matrix@example.invalid",
                 "-c", "commit.gpgsign=false", "commit", "-qm", "fixture"]]
    for command in commands:
        subprocess.run(command, cwd=root, check=True)
    env = environment()
    results = {}
    for mode in modes:
        command = args(binary, root, mode)
        first_code, first = execute(command, root, env)
        original = read_proof(root, mode)
        second_code, second = execute(command, root, env)
        success = (first_code == second_code == 0 and "REUSE_EXECUTED" in first
                   and "stoop: skip " in second and "REUSE_EXECUTED" not in second
                   and valid(original, mode))
        results[mode] = {"passed": success, "record_exit": first_code, "record_output": first,
                         "repeat_exit": second_code, "repeat_output": second,
                         "tracer": (original or {}).get("provenance", {}).get("tracer")}
    (folder / "seed.json").write_text(json.dumps(results, indent=2) + "\n", encoding="utf-8")
    archive_path = folder.parent / "reuse-seed.tar.gz"
    with tarfile.open(archive_path, "w:gz") as archive:
        archive.add(root, arcname="checkout")
        archive.add(folder / "seed.json", arcname="seed.json")
    return archive_path


def replay(binary, archive_path, folder, scenario, modes):
    if folder.exists():
        shutil.rmtree(folder)
    folder.mkdir(parents=True)
    with tarfile.open(archive_path, "r:gz") as archive:
        archive.extractall(folder, filter="fully_trusted")
    root = folder / "checkout"
    seed_results = json.loads((folder / "seed.json").read_text(encoding="utf-8"))
    if scenario == "moved":
        target = folder.parent / "matrix-reuse-moved" / "checkout"
        if target.parent.exists():
            shutil.rmtree(target.parent)
        target.parent.mkdir()
        shutil.copytree(root, target, symlinks=True)
        root = target
    elif scenario == "recloned":
        original = folder / "original"
        root.rename(original)
        subprocess.run(["git", "clone", "--quiet", "--no-local", str(original), str(root)], check=True)
        subprocess.run(["git", "-C", str(root), "remote", "remove", "origin"], check=True)
        shutil.copytree(original / ".stoop", root / ".stoop")
    elif scenario != "fresh":
        raise ValueError(f"unknown reuse scenario: {scenario}")
    env = environment()
    checks = []
    for mode in modes:
        original = read_proof(root, mode)
        code, output = execute(args(binary, root, mode), root, env)
        passed = (seed_results.get(mode, {}).get("passed") is True and valid(original, mode)
                  and code == 0 and "stoop: skip " in output and "REUSE_EXECUTED" not in output)
        checks.append({"name": f"{scenario} / {mode}", "passed": passed,
                       "detail": f"exit={code}; output={output}", "tracer": (original or {}).get("provenance", {}).get("tracer")})
    return checks


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("operation", choices=("seed", "fresh", "moved", "recloned"))
    parser.add_argument("--binary", type=Path, required=True)
    parser.add_argument("--folder", type=Path, required=True)
    parser.add_argument("--archive", type=Path)
    parser.add_argument("--modes", default="overlay")
    parser.add_argument("--output", type=Path)
    options = parser.parse_args()
    modes = options.modes.split(",")
    if any(mode not in {"ptrace", "overlay"} for mode in modes):
        raise SystemExit("reuse modes must be ptrace or overlay")
    try:
        if options.operation == "seed":
            print(seed(options.binary.resolve(), options.folder, modes))
        else:
            if options.archive is None or options.output is None:
                raise ValueError("replay needs --archive and --output")
            checks = replay(options.binary.resolve(), options.archive, options.folder, options.operation, modes)
            options.output.parent.mkdir(parents=True, exist_ok=True)
            options.output.write_text(json.dumps({"runner": os.environ.get("MATRIX_RUNNER"),
                                                  "scenario": options.operation,
                                                  "checks": {"reuse": checks}}, indent=2) + "\n", encoding="utf-8")
            print(json.dumps(checks, indent=2))
    except (OSError, RuntimeError, ValueError, subprocess.SubprocessError, tarfile.TarError) as error:
        if options.output:
            options.output.parent.mkdir(parents=True, exist_ok=True)
            options.output.write_text(json.dumps({"runner": os.environ.get("MATRIX_RUNNER"),
                                      "scenario": options.operation,
                                      "checks": {"reuse": [{"name": options.operation,
                                      "passed": False, "detail": str(error)}]}}, indent=2) + "\n", encoding="utf-8")
        print(f"reuse: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
