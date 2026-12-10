#!/usr/bin/env python3
"""Run one matrix workload from its isolated fixture root."""

import os
from pathlib import Path
import shutil
import subprocess
import sys


SEMANTIC_FIXTURES_S1_TO_S7 = ()  # M2 supplies the permanent semantics suite.


def run(argv):
    if os.name == "nt" and Path(argv[0]).suffix.lower() in {".cmd", ".bat"}:
        argv = [os.environ.get("COMSPEC", "cmd.exe"), "/d", "/s", "/c", subprocess.list2cmdline(argv)]
    subprocess.run(argv, check=True)


def program(name):
    path = shutil.which(name)
    if path is None:
        raise RuntimeError(f"required program is unavailable: {name}")
    return path


def walk():
    count = total = 0
    for directory, dirs, files in os.walk("tree"):
        dirs.sort()
        for name in sorted(files):
            path = Path(directory) / name
            size = path.stat().st_size
            with path.open("rb") as source:
                data = source.read()
            if len(data) != size:
                raise RuntimeError(f"file changed during walk: {path}")
            count += 1
            total += len(data)
    if count != 20000 or total != 160000:
        raise RuntimeError(f"walk read {count} files and {total} bytes")
    print(f"WALK_OK files={count} bytes={total}", flush=True)


def main():
    name = sys.argv[1]
    print(f"MATRIX_WORKLOAD_START {name}", flush=True)
    if name == "cargo":
        run([program("cargo"), "build", "--release", "--locked", "--offline", "--bin", "stoop"])
    elif name in {"npm", "npm-cache-in-checkout"}:
        if name == "npm-cache-in-checkout":
            os.environ["npm_config_cache"] = str(Path(".npm-cache").resolve())
        npm = program("npm")
        run([npm, "--logs-max=0", "ci", "--offline", "--no-audit", "--no-fund"])
        run([npm, "--logs-max=0", "test", "--", "--runInBand"])
    elif name == "pytest":
        run([sys.executable, "-m", "pytest", "-q", "-s", "tests"])
    elif name == "make":
        run([program("make")])
        binary = Path("build") / ("demo.exe" if os.name == "nt" else "demo")
        run([str(binary.resolve())])
    elif name == "walk":
        walk()
    elif name == "dir-rename":
        if not Path("x").exists():
            os.rename("y", "x")
            os.rename("yold", "y")
        run([program("sh"), "-c", "mv y yold && mv x y"])
    elif name == "rmdir-nonempty":
        run([program("sh"), "-c", "rmdir d || true"])
    elif name in {"nested", "nested_overlay"}:
        observer = "overlay" if name == "nested_overlay" else os.environ.get("MATRIX_OBSERVER", "auto")
        store = Path(os.environ["MATRIX_INNER_STORE"])
        run([os.environ["MATRIX_BINARY"], "run", "--root", ".", "--store", str(store),
             "--key", "nested", "--observer", observer, "--", sys.executable, "-c",
             "from pathlib import Path; text=Path('input.txt').read_text(); Path('inner-output.txt').write_text(text); print('INNER_EXECUTED ' + text.strip())"])
    elif name == "git-tracked":
        print(Path("src/input.txt").read_text(encoding="utf-8"), end="")
    elif name == "git-untracked-file":
        print(Path("src/scratch.txt").read_text(encoding="utf-8"), end="")
    elif name == "git-untracked-dir":
        print(Path("build/out/data.txt").read_text(encoding="utf-8"), end="")
    elif name == "git-listing":
        print("\n".join(sorted(os.listdir("pkg"))))
    elif name == "git-head":
        print(Path(".git/HEAD").read_text(encoding="utf-8"), end="")
        print(Path("src/input.txt").read_text(encoding="utf-8"), end="")
    else:
        raise ValueError(f"unknown workload: {name}")
    if marker := os.environ.get("MATRIX_MARKER"):
        path = Path(marker)
        path.parent.mkdir(parents=True, exist_ok=True)
        with path.open("a", encoding="utf-8") as output:
            output.write(f"{name}\n")
    print(f"MATRIX_WORKLOAD_OK {name}", flush=True)


if __name__ == "__main__":
    main()
