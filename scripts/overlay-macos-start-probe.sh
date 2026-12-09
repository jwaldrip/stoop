#!/usr/bin/env bash
# PROBE, never merge. Measures what the guard from #294 does when the invoking process
# dies while the guard is about to start the command. Always exits 0: read the log.
set -uo pipefail

BIN="${1:?usage: overlay-macos-start-probe.sh /absolute/path/to/stoop}"
for name in "${!STOOP_@}"; do unset "$name"; done
T=$(mktemp -d /tmp/stoop-start-probe.XXXXXXXX)
T=$(cd "$T" && pwd -P)
export HOME="$T/home" TMPDIR="$T/tmp"
export PATH="/usr/bin:/bin:/usr/sbin:/sbin"
export STOOP_SHIMS=off
mkdir -p "$HOME" "$TMPDIR"

own_mounts() { mount | grep -F " on $T/" || true; }
guard_pid() {
  ps -axo pid=,args= | awk -v exe="$BIN" -v tmp="$TMPDIR/" '$2 == exe && $3 == "__overlay_guard" && index($0, tmp) {print $1}'
}

probe() { # probe LABEL DELAY_MS COMMAND...
  local label=$1 delay=$2
  shift 2
  local root="$T/$label" out="$T/$label.out" owner guard
  mkdir -p "$root"
  echo input > "$root/in"
  printf '#!/bin/sh\nprintf "ran\\n" > "$1"\n' > "$root/start.sh"
  chmod +x "$root/start.sh"
  echo "=== $label: delay ${delay}ms, command: $*"
  (cd "$root" && exec env STOOP_STORE="$T/store-$label" STOOP_DEBUG=1 STOOP_TEST_OVERLAY_SPAWN_DELAY_MS="$delay" \
    "$BIN" run --root "$root" --observer overlay --key "$label" -- "$@" "$T/$label-ran") >"$out" 2>&1 &
  owner=$!
  for ((i=0; i<200; i++)); do
    grep -Fq 'overlay starting command' "$out" && break
    kill -0 "$owner" 2>/dev/null || break
    sleep 0.05
  done
  if ! grep -Fq 'overlay starting command' "$out"; then
    echo "RESULT $label: guard never reached the command start"
    sed 's/^/    /' "$out"
    kill -KILL "$owner" 2>/dev/null
    wait "$owner" 2>/dev/null
    return
  fi
  kill -KILL "$owner"
  wait "$owner" 2>/dev/null
  local removed=no
  for ((i=0; i<150; i++)); do
    if [[ -z "$(own_mounts | grep -F " on $root ")" ]]; then removed=yes; break; fi
    sleep 0.1
  done
  guard=$(guard_pid | head -1)
  echo "RESULT $label: mount removed within 15s: $removed; guard still alive: ${guard:-no}; command ran: $([[ -e "$T/$label-ran" ]] && echo yes || echo no)"
  sed 's/^/    /' "$out"
  if [[ "$removed" == no && -n "$guard" ]]; then
    echo "--- where the guard is waiting:"
    sample "$guard" 1 -mayDie -file "$T/$label.sample" >/dev/null 2>&1
    awk '/Call graph:/{f=1} /Total number in stack/{f=0} f' "$T/$label.sample" | head -n 40 | cut -c1-170
  fi
  if [[ "$removed" == no ]]; then
    /sbin/umount -f "$root"
    echo "    forced unmount exit code: $?"
    sleep 2
    echo "    after the forced unmount: guard alive: $(guard_pid | head -1 | sed 's/^$/no/'); command ran: $([[ -e "$T/$label-ran" ]] && echo yes || echo no)"
    sed 's/^/    /' "$out" | tail -n 4
  fi
  for pid in $(guard_pid); do kill -KILL "$pid" 2>/dev/null; done
  sleep 0.5
}

probe inside-2s 2000 "$T/inside-2s/start.sh"
probe outside-2s 2000 /bin/sh -c 'printf "ran\n" > "$1"' sh
probe inside-8s 8000 "$T/inside-8s/start.sh"
probe outside-8s 8000 /bin/sh -c 'printf "ran\n" > "$1"' sh

echo "=== leftovers"
own_mounts
for root in "$T"/*/; do
  if own_mounts | grep -Fq " on ${root%/} "; then /sbin/umount -f "${root%/}"; fi
done
echo "mounts left: $(own_mounts | wc -l | tr -d ' ')"
exit 0
