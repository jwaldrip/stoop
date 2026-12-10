#!/bin/bash
# Probe only. Runs the overlay semantics suite under fs_usage and prints every file-system call
# that names a case root, with the NFS requests the overlay server recorded (MACGIT lines).
set -uo pipefail
BIN=${1:?absolute path to stoop required}
case "$BIN" in /*) ;; *) echo 'stoop binary must have an absolute path' >&2; exit 2 ;; esac
OUT="${RUNNER_TEMP:-/tmp}/probe-macos-git"
rm -rf "$OUT"
mkdir -p "$OUT"
rm -f /tmp/macgit-probe.log
stamp() { date -u '+utc=%Y-%m-%dT%H:%M:%S%z epoch=%s'; }

echo "CLOCK start $(stamp)"
sudo -n /bin/sh -c 'echo $$ > "$1"; exec /usr/bin/fs_usage -w -F -f filesys -f pathname' fs-usage "$OUT/fs.pid" > "$OUT/fs.raw" 2>&1 &
collector=$!
for _ in $(seq 1 50); do [ -s "$OUT/fs.pid" ] && break; sleep 0.1; done
fspid=$(cat "$OUT/fs.pid" 2>/dev/null || true)
echo "FS_USAGE_PID=${fspid:-unavailable}"
sleep 2

bash scripts/overlay-semantics.sh "$BIN" > "$OUT/suite.log" 2>&1
suite=$?
sleep 2
echo "CLOCK end $(stamp)"
if [ -n "$fspid" ]; then sudo -n /bin/kill -INT "$fspid" 2>/dev/null || true; fi
wait "$collector" 2>/dev/null || true
echo "SUITE_EXIT=$suite FS_RAW_LINES=$(wc -l < "$OUT/fs.raw")"

echo '--- suite output ---'
cat "$OUT/suite.log"

echo '--- MACGIT probe log (overlay server, guard and refusal lines in time order) ---'
cat /tmp/macgit-probe.log 2>/dev/null || echo 'no MACGIT lines were written'

grep -F 'overlay-semantics' "$OUT/fs.raw" > "$OUT/cases.raw" || true
echo "CASE_ROWS=$(wc -l < "$OUT/cases.raw")"
echo '--- case rows that name .git (every process) ---'
grep -F '.git' "$OUT/cases.raw" || echo 'none'
echo '--- case rows per process (count) ---'
awk '{print $NF}' "$OUT/cases.raw" | sort | uniq -c | sort -rn | head -60
echo '--- case rows from processes other than stoop ---'
grep -v -E ' stoop\.[0-9]+$' "$OUT/cases.raw" | head -4000 || echo 'none'
exit 0
