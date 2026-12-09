#!/bin/bash
set -euo pipefail

out="$RUNNER_TEMP/dtrace-fault-254"
mkdir -p "$out"

{
    sw_vers
    uname -a
    sysctl kern.version kern.osversion hw.model hw.memsize hw.ncpu hw.pagesize vm.pagesize || true
    csrutil status || true
    rustup --version
    cargo --version
    node --version
    sudo -n /usr/sbin/dtrace -V
    for probe in 'fbt::arm_fast_fault:entry' 'vminfo:::real_fault'; do
        printf '\nPROBE_CAPABILITY %s\n' "$probe"
        sudo -n /usr/sbin/dtrace -l -n "$probe" || true
    done
} > "$out/host.txt" 2>&1
cat "$out/host.txt"

sudo -n /bin/sh -c '
    pidfile=$1
    program=$2
    root=$3
    echo "$$" > "$pidfile"
    exec /usr/sbin/dtrace -Z -q -s "$program" "$root"
' sh "$out/sidecar.pid" "$PWD/.github/dtrace-fault-254/observe.d" "$$" \
    > "$out/sidecar.log" 2> "$out/sidecar.err" &
launcher=$!

cleanup() {
    if [ -f "$out/sidecar.pid" ]; then
        pid=$(<"$out/sidecar.pid")
        case "$pid" in
            ''|*[!0-9]*) echo "invalid sidecar pid" >&2 ;;
            *) sudo -n /bin/kill -INT "$pid" 2>/dev/null || true ;;
        esac
    fi
    wait "$launcher" 2>/dev/null || true
}
trap cleanup EXIT

ready=0
for _ in $(seq 1 200); do
    if grep -q '^SREADY ' "$out/sidecar.log"; then ready=1; break; fi
    if ! kill -0 "$launcher" 2>/dev/null; then break; fi
    sleep 0.1
done
if [ "$ready" -ne 1 ]; then
    echo 'SIDECAR_NOT_READY'
    cat "$out/sidecar.err"
    exit 1
fi

for mode in warm cold invalid; do
    for sample in 1 2 3 4; do
        printf 'CONTROL_START mode=%s sample=%s\n' "$mode" "$sample" | tee -a "$out/controls.log"
        "$RUNNER_TEMP/dtprobe" "$mode" | tee -a "$out/controls.log"
    done
done

case "$STOOP_STORE" in
    "$RUNNER_TEMP"/*) ;;
    *) echo 'refusing to remove a store outside runner temp' >&2; exit 1 ;;
esac

found=0
for iteration in $(seq 1 30); do
    node_log="$out/node-$iteration.log"
    printf 'ITERATION %s node\n' "$iteration"
    if cargo test --locked --features fault-injection --test shim_node \
        node_dynamic_env_diagnostic_and_recording -- --exact --nocapture --test-threads=1 \
        > "$node_log" 2>&1; then
        node_status=0
    else
        node_status=$?
    fi
    printf 'ITERATION_RESULT %s node exit=%s\n' "$iteration" "$node_status"
    if python3 .github/dtrace-fault-254/summarize.py has-fault "$node_log"; then
        printf 'TARGET_FAULT iteration=%s workload=node\n' "$iteration" | tee "$out/target.txt"
        found=1
        break
    fi
    if [ "$node_status" -ne 0 ]; then
        echo 'NODE_TEST_FAILED_WITHOUT_TARGET_FAULT'
        cat "$node_log"
        exit "$node_status"
    fi

    core_log="$out/core-$iteration.log"
    rm -rf -- "$STOOP_STORE"
    printf 'ITERATION %s core\n' "$iteration"
    if target/debug/stoop run -- cargo test --locked --features fault-injection \
        --bin stoop shim::pathshim::tests -- --nocapture > "$core_log" 2>&1; then
        core_status=0
    else
        core_status=$?
    fi
    printf 'ITERATION_RESULT %s core exit=%s\n' "$iteration" "$core_status"
    if python3 .github/dtrace-fault-254/summarize.py has-fault "$core_log"; then
        printf 'TARGET_FAULT iteration=%s workload=core\n' "$iteration" | tee "$out/target.txt"
        found=1
        break
    fi
    if [ "$core_status" -ne 0 ]; then
        echo 'CORE_TEST_FAILED_WITHOUT_TARGET_FAULT'
        cat "$core_log"
        exit "$core_status"
    fi
    if ! kill -0 "$launcher" 2>/dev/null; then
        echo 'SIDECAR_EXITED_EARLY'
        exit 1
    fi
done

if [ "$found" -eq 0 ]; then
    echo 'TARGET_FAULT_NOT_OBSERVED after=30' | tee "$out/target.txt"
fi
sleep 2
cleanup
trap - EXIT
python3 .github/dtrace-fault-254/summarize.py summary "$out" | tee "$out/summary.txt"
