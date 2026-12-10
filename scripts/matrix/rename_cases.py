#!/usr/bin/env python3
"""Observe file and directory rename behavior without making it a gate."""

import os
from pathlib import Path
import shutil
import subprocess


CASES = {
    "c1": 'mv config config.old; printf "new\\n" > config; cat config.old > result',
    "c2": 'exec 3< dir/file; d=moved.$$; mv dir "$d"; mkdir dir; printf "new\\n" > dir/file; cat <&3 > result',
    "c3": 'mv dir moved; cat moved/file > result',
    "c4": 'mv dir moved; cat moved/file > result; mv moved dir',
    "c5": 'exec 3< dir/file; mv dir moved; cat <&3 > result',
    "c6": 'd=moved.$$; mv dir "$d"; mkdir dir; printf "new\\n" > dir/file; cat "$d/file" > result',
}


def setup(root):
    root.mkdir(parents=True, exist_ok=False)
    (root / "dir").mkdir()
    (root / "config").write_text("old\n", encoding="utf-8")
    (root / "dir/file").write_text("old\n", encoding="utf-8")
    env = {key: value for key, value in os.environ.items() if not key.startswith("GIT_")}
    env.update({"GIT_CONFIG_GLOBAL": os.devnull, "GIT_CONFIG_SYSTEM": os.devnull,
                "GIT_TERMINAL_PROMPT": "0"})
    for command in (["git", "-c", "init.defaultBranch=main", "init", "-q"],
                    ["git", "add", "--", "config", "dir/file"],
                    ["git", "-c", "user.name=Matrix", "-c", "user.email=matrix@example.invalid",
                     "-c", "commit.gpgsign=false", "commit", "-qm", "fixture"]):
        subprocess.run(command, cwd=root, env=env, check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE)


def prepare_second(root, case):
    if case in {"c3", "c5"}:
        directory = root / "dir"
        if directory.exists():
            shutil.rmtree(directory)
        (root / "moved").rename(directory)
    if case in {"c3", "c4", "c5"}:
        (root / "dir/file").write_text("changed\n", encoding="utf-8")


def observe(binary, evidence, env, execute, proof_at):
    rows = []
    for case, command in CASES.items():
        for observer in ("ptrace", "overlay"):
            root = evidence.parent / "rename-cases" / f"{case}-{observer}"
            store = evidence / "rename-stores" / f"{case}-{observer}"
            row = {"case": case, "observer": observer}
            rows.append(row)
            try:
                setup(root)
                store.mkdir(parents=True, exist_ok=False)
                argv = [str(binary), "run", "--root", str(root), "--store", str(store), "--key", "rename",
                        "--observer", observer, "--", "sh", "-c", command]
                first = execute(argv, root, env, evidence / "logs" / f"rename-{case}-{observer}-first.log")
                try:
                    proof, _ = proof_at(store, "rename")
                except ValueError as error:
                    row["proof_error"] = str(error)
                    proof = None
                inputs = []
                for entry in (proof or {}).get("inputs", []):
                    path = Path(entry["path"])
                    path = path if path.is_absolute() else root / path
                    path = Path(os.path.abspath(os.path.normpath(path)))
                    if (path == root or root in path.parents) and ".git" not in path.relative_to(root).parts:
                        inputs.append({"path": path.relative_to(root).as_posix(), "id": entry["id"]})
                output = root / "result"
                first_result = output.read_text(encoding="utf-8") if output.is_file() else None
                prepare_second(root, case)
                second = execute(argv, root, env, evidence / "logs" / f"rename-{case}-{observer}-second.log")
                row.update({"recorded": proof is not None, "record_exit": first[0], "inputs": inputs,
                            "result1": first_result, "run2": "skipped" if "stoop: skip " in second[1] else
                            "executed" if second[0] == 0 else "failed", "run2_exit": second[0],
                            "result2": output.read_text(encoding="utf-8") if output.is_file() else None,
                            "reason": [line for line in first[1].splitlines() if "not recorded" in line or "not traced" in line]})
            except (OSError, ValueError, subprocess.SubprocessError) as error:
                row["error"] = str(error)
    for case in CASES:
        tracer = next(row for row in rows if row["case"] == case and row["observer"] == "ptrace")
        overlay = next(row for row in rows if row["case"] == case and row["observer"] == "overlay")
        if tracer.get("recorded") and overlay.get("recorded"):
            def comparable(path):
                parts = Path(path).parts
                return tuple("moved.<pid>" if case in {"c2", "c6"} and part.startswith("moved.")
                             and part.removeprefix("moved.").isdigit() else part for part in parts)
            overlay_paths = {comparable(entry["path"]) for entry in overlay["inputs"]}
            tracer["tracer_only"] = [entry for entry in tracer["inputs"] if comparable(entry["path"]) not in overlay_paths]
    return rows
