#!/usr/bin/env python3
"""Give npm observers independent caches with the same initial state."""

from pathlib import Path
import os
import shutil
import tempfile

import fixtures


class WorkloadCache:
    def __init__(self, seed, root, workload, env):
        self.base = None
        self.paths = {}
        self.env = env.copy()
        if workload not in {"npm", "npm-cache-in-checkout"}:
            return
        self.base = Path(tempfile.mkdtemp(prefix="s3m-", dir="/tmp" if os.name != "nt" else None))
        try:
            temporary = self.base / "tmp"
            temporary.mkdir()
            self.paths["temporary"] = temporary
            self.env.update({"TMPDIR": str(temporary), "TMP": str(temporary), "TEMP": str(temporary)})
            if workload == "npm-cache-in-checkout":
                npm = Path(root) / ".npm-cache"
            else:
                npm = self.base / "npm"
                shutil.copytree(Path(seed) / ".matrix-cache-seeds" / "npm", npm)
            self.paths["npm"] = npm
            self.env["npm_config_cache"] = str(npm)
            self.env["npm_config_offline"] = "true"
            self.env["MATRIX_ALLOW_NETWORK"] = "1"
        except BaseException:
            shutil.rmtree(self.base)
            raise

    def snapshot(self):
        return {name: fixtures.digest(path) for name, path in sorted(self.paths.items())}

    def close(self):
        if self.base is not None:
            shutil.rmtree(self.base)


def comparison(trace, overlay):
    return {"equal": trace == overlay if trace is not None and overlay is not None else None,
            "ptrace": trace, "overlay": overlay}
