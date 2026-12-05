#!/usr/bin/env python3
"""Check public action examples against the repository's release tags."""

import json
import os
import re
import subprocess
import sys
import urllib.error
import urllib.request
from functools import lru_cache
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
ACTION = re.compile(r"jwaldrip/stoop@([^\s<`\"'&]*)")
VERSION = re.compile(r"v(?:0|[1-9]\d*)\.(?:0|[1-9]\d*)\.(?:0|[1-9]\d*)\Z")


def check(paths, published_release):
    errors = []
    count = 0
    for path in paths:
        for match in ACTION.finditer(path.read_text(encoding="utf-8")):
            count += 1
            ref = match.group(1)
            if not VERSION.fullmatch(ref):
                errors.append(f"{path}: action ref {ref!r} is not a release tag")
            elif not published_release(ref):
                errors.append(f"{path}: {ref} is not an existing published release tag")
    if not count:
        errors.append("no documentation action references found")
    return errors


def main():
    paths = [ROOT / "README.md"]
    for directory in (ROOT / "docs", ROOT / "site/pages", ROOT / "site/static"):
        if directory.exists():
            paths.extend(p for p in directory.rglob("*") if p.suffix in {".md", ".html"})

    @lru_cache(maxsize=None)
    def published_release(tag):
        if subprocess.run(
            ["git", "rev-parse", "--verify", "--quiet", f"refs/tags/{tag}^{{commit}}"],
            cwd=ROOT, stdout=subprocess.DEVNULL, check=False,
        ).returncode != 0:
            return False
        headers = {"Accept": "application/vnd.github+json", "User-Agent": "stoop-doc-check"}
        if token := os.environ.get("GH_TOKEN"):
            headers["Authorization"] = f"Bearer {token}"
        request = urllib.request.Request(
            f"https://api.github.com/repos/jwaldrip/stoop/releases/tags/{tag}",
            headers=headers,
        )
        try:
            with urllib.request.urlopen(request, timeout=30) as response:
                release = json.load(response)
        except (urllib.error.URLError, ValueError) as error:
            print(f"Cannot verify release {tag}: {error}", file=sys.stderr)
            return False
        return release.get("tag_name") == tag and not release.get("draft", True) and bool(release.get("published_at"))

    errors = check(paths, published_release)
    if errors:
        print("\n".join(errors), file=sys.stderr)
        return 1
    print("Documentation action refs point to published release tags")
    return 0


if __name__ == "__main__":
    sys.exit(main())
