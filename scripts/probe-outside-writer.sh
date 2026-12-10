#!/usr/bin/env bash
# Probe, never merged.
# Question: what does a command observed through the overlay see when a process OUTSIDE
# the run changes the checkout while the command is running?
#
# usage: probe-outside-writer.sh <stoop binary> <plain|overlay>
#   plain   : the command runs without stoop. Control: every change must be seen at once.
#   overlay : the command runs under `stoop run --observer overlay`.
# Each case prints one line starting with CASE.
set -u
stoop=$(readlink -f "$1")
mode=$2
max=${PROBE_MAX_WAIT:-80}
base=$(mktemp -d "${RUNNER_TEMP:-/tmp}/outside.XXXXXX")
inside_pid=

run_inside() { # run_inside <dir> <store> <log> <script file>, in the background
  if [ "$mode" = plain ]; then
    ( cd "$1" && bash "$4" ) > "$3" 2>&1 &
  else
    ( cd "$1" && STOOP_STORE="$2" "$stoop" run --root . --observer overlay --key t -- bash "$4" ) > "$3" 2>&1 &
  fi
  inside_pid=$!
}

show_log() { sed 's/^/      /' "$1" | grep -v 'mounted NFS' | head -8; }

# seen_case <name> <setup, outside, before the run> <prime, inside> <condition, inside> <change, outside, during the run>
seen_case() {
  local name=$1 setup=$2 prime=$3 cond=$4 change=$5
  local dir="$base/$name/w" store="$base/$name/store" log="$base/$name/log" script="$base/$name/inside.sh"
  mkdir -p "$dir" "$store"
  ( cd "$dir" && git init -q . && bash -c "$setup" )
  {
    echo "max=$max"
    echo "$prime"
    echo ': > .primed'
    echo 't0=$(date +%s%N)'
    echo "until $cond 2>/dev/null; do"
    echo '  if [ $(( ($(date +%s%N) - t0) / 1000000000 )) -ge "$max" ]; then echo "SEEN never"; exit 0; fi'
    echo '  sleep 0.05'
    echo 'done'
    echo 'echo "SEEN $(date +%s%N)"'
  } > "$script"
  run_inside "$dir" "$store" "$log" "$script"
  local i=0
  while [ ! -e "$dir/.primed" ]; do
    i=$(( i + 1 ))
    if [ "$i" -gt 600 ]; then
      echo "CASE $name $mode INVALID: the command never wrote its marker"
      show_log "$log"
      kill "$inside_pid" 2>/dev/null
      return
    fi
    sleep 0.05
  done
  sleep 0.3
  ( cd "$dir" && bash -c "$change" )
  local wrote; wrote=$(date +%s%N)
  wait "$inside_pid"; local rc=$?
  local seen; seen=$(awk '/^SEEN /{v=$2} END{print v}' "$log")
  if [ -z "$seen" ]; then
    echo "CASE $name $mode INVALID: no result line (exit $rc)"
    show_log "$log"
  elif [ "$seen" = never ]; then
    echo "CASE $name $mode NOT SEEN within ${max}s"
  else
    echo "CASE $name $mode seen $(( (seen - wrote) / 1000000 )) ms after the outside change"
  fi
}

# A negative lookup, then the file is created outside.
seen_case neg-create 'true' 'test -e go; echo "primed: exists rc=$?"' 'test -e go' ': > go'
# A directory listing, then an entry is added outside.
seen_case listing 'mkdir d && : > d/old' 'ls d >/dev/null' 'ls d | grep -qx new' ': > d/new'
# A file is read, then replaced outside by rename (how most tools write their outputs).
seen_case replace 'printf old > f' 'cat f >/dev/null' '[ "$(cat f)" = new ]' 'printf new > f.tmp && mv f.tmp f'
# A file is stat-ed, then appended to outside. The command polls its size.
seen_case append-stat 'printf old > f' 'stat -c %s f >/dev/null' '[ "$(stat -c %s f)" -gt 3 ]' 'printf more >> f'
# A file is read, then appended to outside. The command opens and reads it again.
seen_case append-read 'printf old > f' 'cat f >/dev/null' '[ "$(cat f)" = oldmore ]' 'printf more >> f'
# A file is read, then rewritten in place outside with the same size.
seen_case rewrite-same-size 'printf aaaa > f' 'cat f >/dev/null' '[ "$(cat f)" = bbbb ]' 'printf bbbb > f'
# A descriptor stays open at end of file while the file grows outside.
seen_case open-fd-append 'printf old > f' 'exec 3< f; cat <&3 >/dev/null' '[ -n "$(cat <&3)" ]' 'printf more >> f'
# A file is seen, then removed outside.
seen_case delete 'printf x > f' 'test -e f' 'test ! -e f' 'rm f'

# Advisory locks: an outside process holds the lock, the command asks for it without waiting.
lock_case() { # lock_case <name> <outside holder command> <inside attempt, prints LOCKRC n>
  local name=$1 dir="$base/$1/w" store="$base/$1/store" log="$base/$1/log" script="$base/$1/inside.sh"
  mkdir -p "$dir" "$store"
  ( cd "$dir" && git init -q . && : > lockfile )
  ( cd "$dir" && eval "$2" ) &
  local holder=$!
  sleep 1
  echo "$3" > "$script"
  run_inside "$dir" "$store" "$log" "$script"
  wait "$inside_pid"
  local rc; rc=$(awk '/^LOCKRC /{v=$2} END{print v}' "$log")
  case "$rc" in
    1) echo "CASE $name $mode refused while an outside process holds the lock (coherent)" ;;
    0) echo "CASE $name $mode GRANTED while an outside process holds the lock (not coherent)" ;;
    *) echo "CASE $name $mode INVALID: no result"; show_log "$log" ;;
  esac
  kill "$holder" 2>/dev/null
  wait "$holder" 2>/dev/null
}
lock_case flock 'exec flock -x lockfile sleep 8' 'flock -n -x lockfile true; echo "LOCKRC $?"'
lock_case posix-lock \
  "exec python3 -c 'import fcntl,time; f=open(\"lockfile\",\"r+\"); fcntl.lockf(f, fcntl.LOCK_EX); time.sleep(8)'" \
  "python3 -c 'import fcntl,sys
f=open(\"lockfile\",\"r+\")
try:
    fcntl.lockf(f, fcntl.LOCK_EX | fcntl.LOCK_NB); print(\"LOCKRC 0\")
except OSError:
    print(\"LOCKRC 1\")'"

# A named pipe in the checkout: the writer is outside, the reader is the command.
fifo_case() {
  local dir="$base/fifo/w" store="$base/fifo/store" log="$base/fifo/log" script="$base/fifo/inside.sh"
  mkdir -p "$dir" "$store"
  ( cd "$dir" && git init -q . && mkfifo p )
  ( cd "$dir" && echo hi > p ) &
  local writer=$!
  echo 'got=$(timeout 5 cat p); echo "FIFO rc=$? got=[$got]"' > "$script"
  run_inside "$dir" "$store" "$log" "$script"
  wait "$inside_pid"
  local line; line=$(awk '/^FIFO /{v=$0} END{print v}' "$log")
  if [ -z "$line" ]; then
    echo "CASE fifo $mode INVALID: no result"; show_log "$log"
  else
    echo "CASE fifo $mode $line"
  fi
  kill "$writer" 2>/dev/null
  wait "$writer" 2>/dev/null
}
fifo_case

rm -rf "$base" 2>/dev/null
exit 0
