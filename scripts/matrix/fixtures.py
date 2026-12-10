#!/usr/bin/env python3
"""Prepare the corpus and verify each copy starts with identical bytes."""

import ast
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tarfile


WORKLOADS = ("cargo", "npm", "pytest", "make", "walk", "nested", "nested_overlay",
             "dir-rename", "rmdir-nonempty")
GIT_CASES = ("git-tracked", "git-untracked-file", "git-untracked-dir", "git-listing", "git-head")
LINUX_WORKLOADS = WORKLOADS + GIT_CASES
SEMANTIC_FIXTURES_S1_TO_S7 = ()


def run(argv, cwd, env=None):
    if os.name == "nt" and Path(argv[0]).suffix.lower() in {".cmd", ".bat"}:
        argv = [os.environ.get("COMSPEC", "cmd.exe"), "/d", "/s", "/c", subprocess.list2cmdline(argv)]
    subprocess.run(argv, cwd=cwd, env=env, check=True)


def digest(root):
    """Hash paths, entry types, modes and file bytes without following links."""
    state = hashlib.sha256()
    for directory, dirs, files in os.walk(root, followlinks=False):
        dirs.sort()
        files.sort()
        for name in dirs + files:
            path = Path(directory) / name
            relative = path.relative_to(root).as_posix().encode("utf-8")
            info = path.lstat()
            if path.is_symlink():
                kind = b"L" + os.readlink(path).encode("utf-8")
            elif path.is_dir():
                kind = b"D"
            else:
                kind = b"F"
            state.update(len(relative).to_bytes(8, "big") + relative + kind)
            state.update((info.st_mode & 0o111).to_bytes(2, "big"))
            if kind == b"F":
                state.update(info.st_size.to_bytes(8, "big"))
                with path.open("rb") as source:
                    while chunk := source.read(1024 * 1024):
                        state.update(chunk)
    return state.hexdigest()


def _archive(source, target):
    target.mkdir(parents=True)
    process = subprocess.Popen(["git", "-C", str(source), "archive", "--format=tar", "HEAD"], stdout=subprocess.PIPE)
    assert process.stdout is not None
    try:
        with tarfile.open(fileobj=process.stdout, mode="r|") as archive:
            archive.extractall(target, filter="fully_trusted")
    finally:
        process.stdout.close()
    if process.wait():
        raise RuntimeError("git archive failed")


def tracked_snapshot(root):
    """Snapshot the checkout index before an observer records a proof."""
    root = Path(os.path.abspath(os.path.normpath(root)))
    if not (root / ".git").exists():
        return {"version": 1, "root": str(root), "git": False}
    env = {name: value for name, value in os.environ.items()
           if not name.startswith("GIT_") and name not in {"EDITOR", "VISUAL", "PAGER"}}
    env.update({"GIT_CEILING_DIRECTORIES": str(root.parent), "GIT_TERMINAL_PROMPT": "0",
                "GIT_NO_LAZY_FETCH": "1", "GIT_ALLOW_PROTOCOL": ""})
    command = ["git", "-C", str(root), "--no-pager", "--no-optional-locks",
               "-c", "core.fsmonitor=false", "-c", "core.hooksPath=/dev/null",
               "-c", "maintenance.auto=false", "-c", "protocol.allow=never",
               "ls-files", "--stage", "-z"]
    result = subprocess.run(command, env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    if result.returncode:
        raise RuntimeError("cannot snapshot Git index: " + result.stderr.decode(errors="replace").strip())
    files = sorted({os.fsdecode(record.split(b"\t", 1)[1]) for record in result.stdout.split(b"\0")
                    if b"\t" in record})
    nested = []
    for directory, dirs, _files in os.walk(root, followlinks=False):
        dirs[:] = [name for name in dirs if name != ".git"]
        for name in tuple(dirs):
            candidate = Path(directory) / name
            if (candidate / ".git").exists():
                nested.append(candidate.relative_to(root).as_posix())
                dirs.remove(name)
    return {"version": 1, "root": str(root), "git": True, "files": files, "nested": sorted(nested),
            "folds": sys.platform == "darwin" or (root / ".GIT").exists()}


def prepare_git_case(root, name, script):
    root.mkdir(parents=True)
    tracked = ["src/input.txt"] if name != "git-listing" else ["pkg/a.txt", "pkg/b.txt"]
    for path in tracked:
        target = root / path
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(f"tracked {path}\n", encoding="utf-8")
    untracked = {"git-untracked-file": "src/scratch.txt", "git-untracked-dir": "build/out/data.txt",
                 "git-listing": "pkg/untracked.txt"}.get(name)
    if untracked:
        target = root / untracked
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text("untracked input\n", encoding="utf-8")
    shutil.copy2(script, root / ".matrix-workload.py")
    env = {key: value for key, value in os.environ.items() if not key.startswith("GIT_")}
    env.update({"GIT_CONFIG_GLOBAL": os.devnull, "GIT_CONFIG_SYSTEM": os.devnull,
                "GIT_TERMINAL_PROMPT": "0"})
    run(["git", "-c", "init.defaultBranch=main", "init", "-q"], root, env)
    run(["git", "add", "--", ".matrix-workload.py", *tracked], root, env)
    run(["git", "-c", "user.name=Matrix", "-c", "user.email=matrix@example.invalid",
         "-c", "commit.gpgsign=false", "commit", "-qm", "fixture"], root, env)


def prepare(source, seed, workloads=WORKLOADS):
    source, seed = Path(source), Path(seed)
    seed.mkdir(parents=True, exist_ok=False)
    cache_seeds = seed / ".matrix-cache-seeds"
    if "cargo" in workloads:
        _archive(source, seed / "cargo")
        cargo_home = Path(os.environ.get("CARGO_HOME", Path.home() / ".cargo"))
        cargo_seed = cache_seeds / "cargo-home"
        cargo_seed.mkdir(parents=True)
        for name in ("registry", "git", "config", "config.toml"):
            source_path = cargo_home / name
            if source_path.is_dir():
                shutil.copytree(source_path, cargo_seed / name)
            elif source_path.is_file():
                shutil.copy2(source_path, cargo_seed / name)
    if "npm" in workloads:
        npm = seed / "npm"
        (npm / "src").mkdir(parents=True)
        (npm / "tests").mkdir()
        (npm / "package.json").write_text(json.dumps({
            "name": "stoop-matrix-jest", "version": "1.0.0", "private": True,
            "scripts": {"test": "jest"}, "devDependencies": {"jest": "29.7.0"},
        }, indent=2) + "\n", encoding="utf-8")
        (npm / "src/sum.js").write_text("module.exports = (a, b) => a + b;\n", encoding="utf-8")
        (npm / "tests/sum.test.js").write_text(
            "const sum = require('../src/sum');\ntest('adds inputs', () => expect(sum(19, 23)).toBe(42));\n",
            encoding="utf-8")
        npm_command = shutil.which("npm")
        if not npm_command:
            raise RuntimeError("npm is unavailable")
        npm_cache = cache_seeds / "npm"
        npm_cache.mkdir(parents=True)
        env = os.environ.copy()
        env["npm_config_cache"] = str(npm_cache)
        run([npm_command, "--logs-max=0", "install", "--package-lock-only", "--ignore-scripts", "--no-audit", "--no-fund"], npm, env)
        run([npm_command, "--logs-max=0", "ci", "--no-audit", "--no-fund"], npm, env)
        shutil.rmtree(npm / "node_modules")
    if "npm-cache-in-checkout" in workloads:
        if "npm" not in workloads:
            raise ValueError("npm-cache-in-checkout needs the npm fixture")
        cached = seed / "npm-cache-in-checkout"
        shutil.copytree(seed / "npm", cached)
        shutil.copytree(npm_cache, cached / ".npm-cache")
    if "pytest" in workloads:
        trial_file = source / ".github/pytest-trial/driver.py"
        tree = ast.parse(trial_file.read_text(encoding="utf-8"), filename=str(trial_file))
        names = {"save", "unit_path", "project"}
        definitions = [node for node in tree.body if isinstance(node, ast.FunctionDef) and node.name in names]
        if {node.name for node in definitions} != names:
            raise RuntimeError("pytest trial generator changed")
        context = {"WORK": seed, "TESTS": 12, "json": json}
        exec(compile(ast.Module(body=definitions, type_ignores=[]), str(trial_file), "exec"), context)
        context["project"]("pytest", unit_env=False, units_enabled=False)
    if "make" in workloads:
        make = seed / "make"
        (make / "include").mkdir(parents=True)
        (make / "include/answer.h").write_text("#define ANSWER 42\n", encoding="utf-8")
        (make / "main.c").write_text(
            '#include <stdio.h>\n#include "answer.h"\nint main(void) { printf("answer=%d\\n", ANSWER); return 0; }\n',
            encoding="utf-8")
        compiler = shutil.which("cc") or shutil.which("clang") or shutil.which("gcc")
        if not compiler:
            raise RuntimeError("a C compiler is unavailable")
        (make / "Makefile").write_text(
            'CC = ' + compiler.replace("\\", "/").replace(" ", "\\ ") + '\n'
            'CFLAGS += -Iinclude -MMD -MP\nall: build/demo\n'
            'build/demo: build/main.o\n\t$(CC) $^ -o $@\n'
            'build/main.o: main.c | build\n\t$(CC) $(CFLAGS) -c $< -o $@\n'
            'build:\n\tmkdir -p $@\n-include build/main.d\n', encoding="utf-8")
    if "walk" in workloads:
        walk = seed / "walk" / "tree"
        for i in range(200):
            directory = walk / f"d{i:03}"
            directory.mkdir(parents=True)
            for j in range(100):
                (directory / f"f{j:03}").write_bytes(f"{i:03}:{j:03}\n".encode())
    for name in ("nested", "nested_overlay"):
        if name in workloads:
            nested = seed / name
            nested.mkdir()
            (nested / "input.txt").write_text("nested input\n", encoding="utf-8")
    if "dir-rename" in workloads:
        for name in ("x", "y"):
            directory = seed / "dir-rename" / name
            directory.mkdir(parents=True)
            (directory / "input.txt").write_text(f"{name} input\n", encoding="utf-8")
    if "rmdir-nonempty" in workloads:
        directory = seed / "rmdir-nonempty" / "d"
        directory.mkdir(parents=True)
        (directory / "input.txt").write_text("nonempty\n", encoding="utf-8")
    for name in workloads:
        script = source / "scripts/matrix/workload.py"
        if name in GIT_CASES:
            prepare_git_case(seed / name, name, script)
        else:
            shutil.copy2(script, seed / name / ".matrix-workload.py")
    fingerprints = {name: digest(seed / name) for name in workloads}
    (seed / "fingerprints.json").write_text(json.dumps(fingerprints, indent=2) + "\n", encoding="utf-8")
    return fingerprints


def restore(seed, root, name):
    seed, root = Path(seed), Path(root)
    if root.exists():
        shutil.rmtree(root)
    shutil.copytree(seed / name, root, symlinks=True)
    fingerprints = json.loads((seed / "fingerprints.json").read_text(encoding="utf-8"))
    actual = digest(root)
    if actual != fingerprints[name]:
        raise RuntimeError(f"{name}: fixture bytes differ: expected {fingerprints[name]}, got {actual}")
    return actual


if __name__ == "__main__":
    if len(sys.argv) != 4 or sys.argv[1] != "prepare":
        raise SystemExit("usage: fixtures.py prepare SOURCE SEED")
    prepare(Path(sys.argv[2]), Path(sys.argv[3]))
