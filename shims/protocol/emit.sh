#!/bin/sh
# Emit one protocol v1 event for the debug-only fake runtime.
set -f
umask 077
LC_ALL=C
export LC_ALL

folder=${STOOP_SHIM_EVENTS-}
token=${STOOP_SHIM_RUN-}
[ -n "$folder" ] && [ -n "$token" ] && [ -d "$folder" ] && [ ! -L "$folder" ] || exit 0
uid=$(id -u 2>/dev/null; :)
metadata=$(stat -c '%u:%a' "$folder" 2>/dev/null; :)
case $metadata in
  *:*) ;;
  *) metadata=$(stat -f '%u:%Lp' "$folder" 2>/dev/null; :) ;;
esac
[ "$metadata" = "$uid:700" ] || exit 0

# ASCII names and paths need no escaping. The slower path handles arbitrary UTF-8
# and control bytes without writing values or asking another runtime to load.
quote() {
  case $1 in
    *[!A-Za-z0-9_./:,-]*)
      printf '%s' "$1" | od -An -v -tu1 | awk '
        BEGIN { ORS=""; printf "\"" }
        { for (i=1; i<=NF; i++) {
            n=$i+0
            if (n == 34) printf "\\\""
            else if (n == 92) printf "\\\\"
            else if (n < 32) printf "\\u%04x", n
            else printf "%c", n
          }
        }
        END { printf "\"" }
      '
      : ;;
    *) printf '"%s"' "$1" ;;
  esac
}

kind=${1-}
op=${2-}
case $kind:$op:$# in
  env:enum:2) event='"t":"env","op":"enum"' ;;
  env:get:3|env:has:3|env:set:3|env:unset:3)
    name=$(quote "$3")
    event="\"t\":\"env\",\"op\":\"$op\",\"name\":$name" ;;
  file:open:4|file:stat:4|file:lstat:4|file:access:4|file:readlink:4|file:readdir:4|file:realpath:4)
    case $4 in true|false) ok=$4 ;; *) exit 2 ;; esac
    path=$3
    case $path in /*) ;; *) path=$PWD/$path ;; esac
    # Resolve dots lexically, preserving the name of each symlink.
    original_ifs=$IFS
    IFS=/
    set -- $path
    IFS=$original_ifs
    path=
    for part do
      case $part in
        ''|.) ;;
        ..) path=${path%/*} ;;
        *) path=$path/$part ;;
      esac
    done
    [ -n "$path" ] || path=/
    encoded=$(quote "$path")
    event="\"t\":\"file\",\"op\":\"$op\",\"p\":$encoded,\"ok\":$ok" ;;
  spawn:*:2)
    encoded=$(quote "$2")
    event="\"t\":\"spawn\",\"exe\":$encoded" ;;
  cap:file:2) event='"t":"cap","what":"file"' ;;
  lost:*:2|fault:*:2)
    encoded=$(quote "$2")
    event="\"t\":\"$kind\",\"why\":$encoded" ;;
  *) exit 2 ;;
esac
if [ "${STOOP_SHIM_FAULT-}" = fake ]; then
  event='"t":"fault","why":"injected fake hook failure"'
fi

# od reads eight random bytes; the shell assembles its hex fields without a pipeline.
raw=$(od -An -N8 -tx1 /dev/urandom 2>/dev/null; :)
instance=
for byte in $raw; do instance=$instance$byte; done
[ "${#instance}" -eq 16 ] || exit 0
pid=$$
case ${PPID-0} in *[!0-9]*|'') ppid=0 ;; *) ppid=${PPID-0} ;; esac
file=$folder/$pid-$instance.ndjson
( set -C; : > "$file" ) 2>/dev/null || exit 0
run=$(quote "$token")
hello="{\"t\":\"hello\",\"v\":1,\"run\":$run,\"rt\":\"fake\",\"rtv\":\"1\",\"pid\":$pid,\"ppid\":$ppid,\"inst\":\"$instance\",\"sync\":true,\"seq\":0}"
# Keep each record below the pipe atomic-write minimum used by supported hosts.
if [ "${#event}" -ge 4000 ]; then
  event='"t":"fault","why":"reference event is too long"'
fi
printf '%s\n' "$hello" >> "$file" || exit 0
printf '{%s,"seq":1}\n' "$event" >> "$file" || exit 0
printf '%s\n' '{"t":"bye","seq":2}' >> "$file" || exit 0
