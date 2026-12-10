#!/usr/bin/env bash
# Probe, never merged. Cost of path lookups, stats and reads through the overlay for one
# cache setting, next to the same work without stoop.
# usage: probe-bench.sh <stoop binary>
set -u
stoop=$(readlink -f "$1")
base=$(mktemp -d "${RUNNER_TEMP:-/tmp}/bench.XXXXXX")
dir="$base/w"
mkdir -p "$dir"
cd "$dir" || exit 1
git init -q .
python3 - <<'PY'
import os
for a in range(20):
    for b in range(10):
        d = f"tree/d{a:02d}/e{b:02d}"
        os.makedirs(d)
        for c in range(100):
            with open(f"{d}/f{c:03d}.txt", "w") as h:
                h.write("x" * 1000)
PY
cat > "$base/bench.py" <<'PY'
import os, sys, time
root = sys.argv[1]
paths = []
def phase(name, fn):
    t = time.perf_counter()
    n = fn()
    print(f"BENCH {name:16s} {int((time.perf_counter() - t) * 1000):7d} ms  {n} ops", flush=True)
def walk():
    for d, _, fs in os.walk(root):
        for f in fs:
            paths.append(os.path.join(d, f))
    return len(paths)
def stat_all():
    for p in paths:
        os.stat(p)
    return len(paths)
def read_all():
    for p in paths:
        with open(p, "rb") as h:
            h.read()
    return len(paths)
def negative():
    for p in paths:
        os.path.exists(p + ".missing")
    return len(paths)
def stat_one():
    for _ in range(20000):
        os.stat(paths[0])
    return 20000
def read_one():
    for _ in range(20000):
        with open(paths[0], "rb") as h:
            h.read()
    return 20000
def missing_one():
    for _ in range(20000):
        os.path.exists(paths[0] + ".missing")
    return 20000
phase("walk-cold", walk)
phase("stat-after-walk", stat_all)
phase("read-cold", read_all)
phase("stat-warm-1", stat_all)
phase("stat-warm-2", stat_all)
phase("read-warm", read_all)
phase("negative-cold", negative)
phase("negative-warm", negative)
phase("stat-one-file", stat_one)
phase("read-one-file", read_one)
phase("missing-one-name", missing_one)
PY
echo "== plain (no stoop)"
python3 "$base/bench.py" tree
echo "== overlay"
t0=$(date +%s%N)
STOOP_STORE="$base/store" "$stoop" run --root . --observer overlay --key bench -- \
  bash -c "awk -v r=\"\$PWD\" '\$5==r {print \"MOUNT\", \$0}' /proc/self/mountinfo; python3 '$base/bench.py' tree" 2>&1 \
  | grep -v 'mounted NFS'
echo "TOTAL overlay run, recording included: $(( ($(date +%s%N) - t0) / 1000000 )) ms"
rm -rf "$base" 2>/dev/null
exit 0
