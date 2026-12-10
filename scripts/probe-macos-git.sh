#!/bin/bash
set -euo pipefail

BIN=${1:?absolute path to stoop required}
case "$BIN" in /*) ;; *) echo 'stoop binary must have an absolute path' >&2; exit 2 ;; esac
for name in "${!STOOP_@}"; do unset "$name"; done
T=$(mktemp -d /tmp/g.XXXXXX)
T=$(cd "$T" && pwd -P)
export HOME="$T/home" TMPDIR="$T/tmp" GIT_CONFIG_NOSYSTEM=1 GIT_CONFIG_GLOBAL=/dev/null
export PATH=/usr/bin:/bin:/usr/sbin:/sbin STOOP_SHIMS=off
mkdir -p "$HOME" "$TMPDIR"

cleanup() {
  rc=$?
  trap - EXIT
  if mount | grep -F " on $T/"; then
    echo "ERROR: mount remains under $T; leaving the evidence in place" >&2
    exit 1
  fi
  rm -rf "$T"
  exit "$rc"
}
trap cleanup EXIT
trap 'exit 1' INT TERM

make_case() {
  local label=$1 mode=$2 root="$T/$1"
  mkdir -p "$root"
  printf 'input\n' > "$root/in"
  if [[ $mode == no-git ]]; then return; fi
  git init -q "$root"
  if [[ $mode == init ]]; then return; fi
  if [[ $label == e ]]; then mkdir "$root/files"; fi
  git -C "$root" add in
  git -C "$root" -c user.name=Probe -c user.email=probe@example.invalid commit -qm initial
  if [[ $label == f ]]; then printf '.git\n' > "$root/.stoopignore"; fi
}

run_once() {
  local label=$1 iteration=$2 root="$T/$1" store="$T/store-$1" token="${T##*/}/$1"
  shift 2
  local trace="$T/fs-$label-$iteration.log" output="$T/stoop-$label-$iteration.log"
  local pidfile="$T/fs-$label-$iteration.pid" collector fspid= rc fsrc
  echo "::group::case=$label iteration=$iteration root=$root command=$*"
  printf 'CLOCK '; date '+local=%Y-%m-%dT%H:%M:%S%z epoch_s=%s'
  /usr/bin/sudo -n /bin/sh -c 'echo $$ > "$1"; exec /usr/bin/fs_usage -w -f filesys -f pathname -f exec -t 60' fs-usage "$pidfile" > "$trace" 2>&1 &
  collector=$!
  for _ in $(seq 1 30); do [[ -s $pidfile ]] && break; sleep 0.1; done
  if [[ -s $pidfile ]]; then fspid=$(<"$pidfile"); fi
  sleep 1
  set +e
  (cd "$root" && STOOP_DEBUG=1 STOOP_STORE="$store" exec "$BIN" run --root "$root" --observer overlay --key "$label" -- "$@") > "$output" 2>&1
  rc=$?
  if [[ -n $fspid ]]; then /usr/bin/sudo -n /bin/kill -INT "$fspid" 2>/dev/null; fi
  set -e
  sleep 1
  if [[ -n $fspid ]]; then /usr/bin/sudo -n /bin/kill -TERM "$fspid" 2>/dev/null || true; fi
  set +e
  wait "$collector"
  fsrc=$?
  set -e
  echo "STOOP_EXIT=$rc FS_USAGE_EXIT=$fsrc FS_USAGE_PID=${fspid:-unavailable}"
  echo '--- complete stoop output ---'
  cat "$output"
  echo '--- fs_usage rows containing this case and .git ---'
  if ! (grep -F "$token" "$trace" | grep -F '.git'); then
    echo 'No matching case/.git rows; this may be a capture or pathname limitation.'
  fi
  echo '--- all fs_usage rows containing this case, including non-git calls ---'
  if ! grep -F "$token" "$trace"; then
    echo 'No case-path rows observed; fs_usage capture header follows.'
    head -40 "$trace"
  fi
  echo '--- all fs_usage .git rows, including paths shortened by fs_usage ---'
  if ! grep -F '.git' "$trace"; then echo 'No .git rows observed.'; fi
  echo '::endgroup::'
}

make_case a no-git
make_case b init
make_case c commit
make_case d commit
make_case e commit
make_case f commit

echo "PROBE_ROOT=$T"
uname -a
printf 'CLOCK '; date '+local=%Y-%m-%dT%H:%M:%S%z epoch_s=%s'
echo '--- initial relevant processes ---'
ps -axo pid,ppid,command | grep -E '[m]ds|[f]sevent|[g]it|[s]toop|[F]inder' || true

for label in a b c; do
  run_once "$label" 1 /bin/cat in
  run_once "$label" 2 /bin/cat in
done
# No Git command runs between this wait and either d invocation.
sleep 30
run_once d 1 /bin/cat in
run_once d 2 /bin/cat in
run_once e 1 /usr/bin/perl -e 'opendir(D,"files"); @n=readdir(D); print scalar(@n)'
run_once e 2 /usr/bin/perl -e 'opendir(D,"files"); @n=readdir(D); print scalar(@n)'
run_once f 1 /bin/cat in
run_once f 2 /bin/cat in

echo '--- summary of stoop outcomes ---'
for label in a b c d e f; do
  for iteration in 1 2; do
    printf 'case=%s iteration=%s: ' "$label" "$iteration"
    grep -E 'stoop: (recorded|skip|not recorded|observer)' "$T/stoop-$label-$iteration.log" | tr '\n' ';' || true
    printf '\n'
  done
done
