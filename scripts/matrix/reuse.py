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

import proofs




def execute(argv, cwd, env):
    process = subprocess.run(argv, cwd=cwd, env=env, stdout=subprocess.PIPE,
                             stderr=subprocess.STDOUT, text=True, errors="replace", timeout=300)
    return process.returncode, process.stdout


def environment():
    if os.name == "nt":
        env = {key: os.environ[key] for key in ("SystemRoot", "SYSTEMROOT", "WINDIR", "COMSPEC", "SYSTEMDRIVE")
               if key in os.environ}
        system_root = env.get("SystemRoot") or env.get("SYSTEMROOT") or env.get("WINDIR", r"C:\Windows")
        git = shutil.which("git")
        if git is None:
            raise RuntimeError("Git is unavailable for the reuse fixture")
        env["PATH"] = os.pathsep.join((str(Path(system_root) / "System32"), system_root, str(Path(git).parent)))
    else:
        env = {"PATH": "/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin"}
    env["STOOP_REPORT"] = "off"
    return env


def args(binary, root, mode, helper):
    # This fixture tests proof reuse, not output capture. Replayed logs contain the
    # execution marker, and captured output stores are bound to their original path.
    return [str(binary), "run", "--root", str(root), "--store", str(root / ".stoop"),
            "--no-outputs", "--key", "reuse-" + mode, "--observer", mode, "--", str(helper)]


def read_proof(root, mode):
    path = root / ".stoop" / "proofs" / ("reuse-" + mode + ".json")
    return proofs.read_proof(path) if path.is_file() else None


def valid(proof, mode):
    if proof is None:
        return False
    provenance = proof.get("provenance") or {}
    tracer = provenance.get("tracer", "")
    return tracer.startswith("overlay-") and provenance.get("contract") == 2

def fallback_reason(code, output):
    if code != 0 or "REUSE_EXECUTED" not in output:
        return None
    tiers = ("fuse-userns", "fuse-sudo", "nfs-sudo", "fuse-host")
    return next((line for line in output.splitlines()
                 if "not traced (overlay could not start:" in line
                 and "); running without a proof" in line
                 and all(f"{tier}:" in line for tier in tiers)), None)



def seed(binary, folder, modes):
    root = folder / "checkout"
    root.mkdir(parents=True, exist_ok=False)
    (root / "input.txt").write_text("reuse input\n", encoding="utf-8")
    compiler = shutil.which("cc") or shutil.which("gcc") or shutil.which("clang")
    if not compiler:
        raise RuntimeError("a C compiler is required for the reuse fixture")
    helper = folder / ("reuse-command.exe" if os.name == "nt" else "reuse-command")
    flags = ["-static"] if sys.platform.startswith("linux") else []
    subprocess.run([compiler, *flags, "-O2", str(Path(__file__).with_name("reuse_command.c")),
                    "-o", str(helper)], check=True)
    commands = [["git", "init", "-q"], ["git", "add", "input.txt"],
                ["git", "-c", "user.name=Matrix", "-c", "user.email=matrix@example.invalid",
                 "-c", "commit.gpgsign=false", "commit", "-qm", "fixture"]]
    for command in commands:
        subprocess.run(command, cwd=root, check=True)
    env = environment()
    results = {}
    for mode in modes:
        command = args(binary, root, mode, helper)
        first_code, first = execute(command, root, env)
        original = read_proof(root, mode)
        second_code, second = execute(command, root, env)
        success = (first_code == second_code == 0 and "REUSE_EXECUTED" in first
                   and "stoop: skip " in second and "REUSE_EXECUTED" not in second
                   and valid(original, mode))
        results[mode] = {"passed": success, "record_exit": first_code, "record_output": first,
                         "repeat_exit": second_code, "repeat_output": second,
                         "fallback": mode == "overlay" and original is None
                         and bool(fallback_reason(first_code, first)) and bool(fallback_reason(second_code, second)),
                         "tracer": (original or {}).get("provenance", {}).get("tracer")}
    (folder / "seed.json").write_text(json.dumps(results, indent=2) + "\n", encoding="utf-8")
    archive_path = folder.parent / "reuse-seed.tar.gz"
    with tarfile.open(archive_path, "w:gz") as archive:
        archive.add(root, arcname="checkout")
        archive.add(helper, arcname=helper.name)
        archive.add(folder / "seed.json", arcname="seed.json")
    return archive_path


def replay(binary, archive_path, folder, scenario, modes):
    if folder.exists():
        shutil.rmtree(folder)
    folder.mkdir(parents=True)
    with tarfile.open(archive_path, "r:gz") as archive:
        archive.extractall(folder, filter="fully_trusted")
    root = folder / "checkout"
    helper = folder / ("reuse-command.exe" if os.name == "nt" else "reuse-command")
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
        code, output = execute(args(binary, root, mode, helper), root, env)
        passed = (seed_results.get(mode, {}).get("passed") is True and valid(original, mode)
                  and code == 0 and "stoop: skip " in output and "REUSE_EXECUTED" not in output)
        item = {"name": f"{scenario} / {mode}", "passed": passed,
                "detail": f"exit={code}; output={output}", "tracer": (original or {}).get("provenance", {}).get("tracer")}
        reason = fallback_reason(code, output)
        if (os.environ.get("MATRIX_RUNNER") == "ubuntu-slim" and mode == "overlay" and original is None
                and seed_results.get(mode, {}).get("fallback") is True and reason):
            item["classification"] = "ran without a proof on this runner"
            item["fallback_reason"] = reason
        checks.append(item)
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
    if any(mode != "overlay" for mode in modes):
        raise SystemExit("reuse mode must be overlay")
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
