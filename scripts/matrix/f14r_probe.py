#!/usr/bin/env python3
"""Run only the two npm cases for the F14R sandbox probe."""

import fixtures
import sandbox

fixtures.WORKLOADS = ("npm",)

if __name__ == "__main__":
    raise SystemExit(sandbox.main())
