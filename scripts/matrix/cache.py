#!/usr/bin/env python3
"""Give each measured workload its own seeded caches and empty temporary directory."""

from pathlib import Path
import os
import shutil
import tempfile

import fixtures


class WorkloadCache:
    def __init__(self, seed, root, workload, env):
        self.base = Path(tempfile.mkdtemp(prefix="s3m-", dir="/tmp" if os.name != "nt" else None))
        self.paths = {}
        self.env = env.copy()
        try:
            temporary = self.base / "tmp"
            temporary.mkdir()
            self.paths["temporary"] = temporary
            self.env.update({"TMPDIR": str(temporary), "TMP": str(temporary), "TEMP": str(temporary)})
            seeds = Path(seed) / ".matrix-cache-seeds"
            if workload in {"npm", "npm-cache-in-checkout"}:
                if workload == "npm-cache-in-checkout":
                    npm = Path(root) / ".npm-cache"
                else:
                    npm = self.base / "npm"
                    shutil.copytree(seeds / "npm", npm)
                self.paths["npm"] = npm
                self.env["npm_config_cache"] = str(npm)
            if workload == "cargo":
                home = self.base / "cargo-home"
                shutil.copytree(seeds / "cargo-home", home)
                target = self.base / "cargo-target"
                target.mkdir()
                self.paths.update({"cargo-home": home, "cargo-target": target})
                self.env.update({"CARGO_HOME": str(home), "CARGO_TARGET_DIR": str(target)})
        except BaseException:
            shutil.rmtree(self.base)
            raise

    def snapshot(self):
        return {name: fixtures.digest(path) for name, path in sorted(self.paths.items())}

    def close(self):
        shutil.rmtree(self.base)


def comparison(trace, overlay):
    result = {}
    for stage in ("record", "replay"):
        left = (trace or {}).get(stage)
        right = (overlay or {}).get(stage)
        result[stage] = {"equal": left == right if left is not None and right is not None else None,
                         "ptrace": left, "overlay": right}
    return result
