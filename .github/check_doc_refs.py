#!/usr/bin/env python3
"""Check public action examples against the repository's release tags."""

import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
ACTION = re.compile(r"jwaldrip/stoop@([^\s<`\"'&]*)")
VERSION = re.compile(r"v(?:0|[1-9]\d*)\.(?:0|[1-9]\d*)\.(?:0|[1-9]\d*)\Z")


def check(paths, tag_exists):
    errors = []
    count = 0
    for path in paths:
        for match in ACTION.finditer(path.read_text(encoding="utf-8")):
            count += 1
            ref = match.group(1)
            if not VERSION.fullmatch(ref):
                errors.append(f"{path}: action ref {ref!r} is not a release tag")
            elif not tag_exists(ref):
                errors.append(f"{path}: release tag {ref} does not exist")
    if not count:
        errors.append("no documentation action references found")
    return errors


def main():
    paths = [ROOT / "README.md"]
    for directory in (ROOT / "docs", ROOT / "site/pages", ROOT / "site/static"):
        if directory.exists():
            paths.extend(p for p in directory.rglob("*") if p.suffix in {".md", ".html"})

    def tag_exists(tag):
        return subprocess.run(
            ["git", "rev-parse", "--verify", "--quiet", f"refs/tags/{tag}^{{commit}}"],
            cwd=ROOT, stdout=subprocess.DEVNULL, check=False,
        ).returncode == 0

    errors = check(paths, tag_exists)
    if errors:
        print("\n".join(errors), file=sys.stderr)
        return 1
    print("Documentation action refs point to existing release tags")
    return 0


if __name__ == "__main__":
    sys.exit(main())
