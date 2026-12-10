#!/usr/bin/env bash
# Probe, never merged. Runs inside (or, for the control, outside) the sandbox.
# usage: probe-sandbox-inner.sh <dir> <tier or -> <stoop> <observer>
dir=$1 tier=$2 stoop=$3 observer=$4
cd "$dir/w" || exit 90
export STOOP_STORE="$dir/store" STOOP_DEBUG=1 STOOP_REPORT=off
if [ "$tier" != - ]; then export STOOP_OVERLAY_TIERS="$tier"; fi
echo "  context: uid=$(id -u) gid=$(id -g) groups=$(id -G | tr ' ' ',') $(grep -E 'NoNewPrivs|CapBnd|CapEff' /proc/self/status | tr '\n\t' '  ')"
echo "  userns allowed here: $(unshare --user --map-root-user true 2>&1 && echo yes)"
echo "  /dev/fuse: $(ls -l /dev/fuse 2>&1)"
for n in 1 2; do
  "$stoop" run --root . --observer "$observer" --key k -- \
    sh -c 'awk -v r="$PWD" "\$5==r {print \"MOUNT\", \$(NF-2)}" /proc/self/mountinfo; echo "content: $(cat f)"' > "$dir/out.$n" 2>&1
  echo "  RUN $n exit=$?"
  grep -vE '^$' "$dir/out.$n" | head -14 | sed 's/^/      /'
done
exit 0
