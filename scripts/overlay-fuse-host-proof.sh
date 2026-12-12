#!/usr/bin/env bash
# Exercise the host FUSE observer without privileged mount setup.
set -euo pipefail

if [ "$#" -ne 1 ]; then
  echo "usage: $0 <stoop-binary>" >&2
  exit 2
fi

python3 - "$1" <<'PY'
import ctypes
import hashlib
import os
import platform
import re
import shutil
import signal
import stat
import subprocess
import sys
import tempfile
import time
from pathlib import Path

if sys.platform != 'linux':
    raise SystemExit('FAIL fuse-host proof: Linux is required')

binary = str(Path(sys.argv[1]).resolve(strict=True))
fusermount = shutil.which('fusermount3')
if not fusermount or not os.access('/dev/fuse', os.R_OK | os.W_OK):
    raise SystemExit('FAIL fuse-host proof: fusermount3 and read/write /dev/fuse are required')

# Keep orphaned descendants in this proof's process tree, even if a guard exits
# before a scan can inspect an elevated fusermount helper's environment.
libc = ctypes.CDLL(None, use_errno=True)
if libc.prctl(36, 1, 0, 0, 0) != 0:  # PR_SET_CHILD_SUBREAPER
    raise OSError(ctypes.get_errno(), 'could not set proof subreaper')

scratch = Path(tempfile.mkdtemp(prefix='stoop-fuse-host-proof.',
                               dir=os.environ.get('RUNNER_TEMP') or '/tmp')).resolve()
# A space in the mountpoint exercises mountinfo escape decoding.
root = scratch / 'checkout with space'
workload = scratch / 'workload.py'
markers = []
tracked_runs = []

# This program and its coordination files remain outside the observed checkout.
workload.write_text(r'''import os
import re
import stat
import subprocess
import sys
import time

root, mode = sys.argv[1:3]


def unescape(value):
    return re.sub(r"\\([0-7]{3})", lambda match: chr(int(match.group(1), 8)), value)


def check_mount():
    matches = []
    with open('/proc/self/mountinfo', encoding='utf-8') as stream:
        for line in stream:
            fields = line.split()
            separator = fields.index('-')
            if unescape(fields[4]) == root:
                matches.append((fields[0], fields[separator + 1], unescape(fields[separator + 2])))
    if len(matches) != 1 or matches[0][1:] != ('fuse.stoop', 'stoop'):
        raise AssertionError(f'expected one stoop FUSE mount at {root}, found {matches}')
    if not os.path.samefile('.', root):
        raise AssertionError('command cwd is outside the mounted root')
    print(f'WORKLOAD_MOUNT_OK id={matches[0][0]} type={matches[0][1]} source={matches[0][2]} cwd=mounted', flush=True)


def check_fds(role):
    fuse_device = os.stat('/dev/fuse').st_rdev
    for name in os.listdir('/proc/self/fd'):
        try:
            target = os.readlink(f'/proc/self/fd/{name}')
            metadata = os.stat(f'/proc/self/fd/{name}')
            with open(f'/proc/self/fdinfo/{name}', encoding='utf-8') as info:
                locked = any(line.startswith('lock:') for line in info)
        except FileNotFoundError:
            continue
        is_fuse = stat.S_ISCHR(metadata.st_mode) and metadata.st_rdev == fuse_device
        if (is_fuse or target.startswith('socket:[') or 'lock' in target.lower() or locked):
            raise AssertionError(f'{role} inherited forbidden fd {name}: {target}')
    print(f'WORKLOAD_FD_OK role={role}', flush=True)


def observe():
    for _ in range(5):
        os.stat(os.path.join(root, 'in.txt'))
        with open(os.path.join(root, 'in.txt'), 'rb') as stream:
            if not stream.read():
                raise AssertionError('empty input')
        os.stat(os.path.join(root, 'listed'))
        names = sorted(os.listdir(os.path.join(root, 'listed')))
        if 'first.txt' not in names:
            raise AssertionError(f'listed entry missing: {names}')
        try:
            os.stat(os.path.join(root, 'missing.txt'))
        except FileNotFoundError:
            pass
        else:
            raise AssertionError('negative lookup unexpectedly exists')


def publish_pid(path):
    temporary = path + '.tmp'
    with open(temporary, 'w', encoding='utf-8') as stream:
        stream.write(str(os.getpid()))
    os.replace(temporary, path)


check_mount()
check_fds(mode)
if mode == 'repeat':
    observe()
    for _ in range(3):
        subprocess.run([sys.executable, '-u', __file__, root, 'worker'], check=True)
elif mode == 'worker':
    observe()
elif mode == 'hold':
    ready, child_ready, release = sys.argv[3:6]
    subprocess.Popen([sys.executable, '-u', __file__, root, 'grandchild', child_ready],
                     start_new_session=True)
    deadline = time.monotonic() + 30
    while not os.path.exists(child_ready):
        if time.monotonic() >= deadline:
            raise RuntimeError('setsid grandchild did not become ready')
        time.sleep(0.05)
    publish_pid(ready)
    while not os.path.exists(release):
        time.sleep(0.1)
elif mode == 'grandchild':
    if os.getsid(0) != os.getpid():
        raise AssertionError('grandchild did not create a new session')
    publish_pid(sys.argv[3])
    while True:
        time.sleep(1)
elif mode == 'exit37':
    sys.exit(37)
else:
    raise ValueError(mode)
''', encoding='utf-8')

base_env = {key: value for key, value in os.environ.items()
            if not key.startswith(('STOOP_', 'GIT_'))
            and key not in ('GITHUB_ACTIONS', 'RUNNER_TEMP')}
base_env.update({
    'HOME': str(scratch / 'home'),
    'XDG_CONFIG_HOME': str(scratch / 'xdg'),
    'STOOP_DEBUG': '1',
    'STOOP_REPORT': 'off',
    'STOOP_OVERLAY_TIERS': 'fuse-host',
})


def fail(label, detail):
    raise RuntimeError(f'{label}: {detail}')


def unescape(value):
    return re.sub(r'\\([0-7]{3})', lambda match: chr(int(match.group(1), 8)), value)


def host_mounts():
    mounts = []
    with open('/proc/self/mountinfo', encoding='utf-8') as stream:
        for line in stream:
            fields = line.split()
            mountpoint = unescape(fields[4])
            if mountpoint == str(root) or mountpoint.startswith(str(root) + '/'):
                separator = fields.index('-')
                mounts.append((int(fields[0]), mountpoint, fields[separator + 1],
                               unescape(fields[separator + 2])))
    return mounts


def process_info(pid):
    try:
        text = Path(f'/proc/{pid}/stat').read_text(encoding='utf-8')
        fields = text[text.rfind(')') + 2:].split()
        return (fields[0], int(fields[1]), int(fields[3]), int(fields[19]))
    except (FileNotFoundError, ProcessLookupError):
        return None


def process_table():
    table = {}
    for item in Path('/proc').iterdir():
        if item.name.isdecimal():
            info = process_info(int(item.name))
            if info is not None:
                table[int(item.name)] = info
    return table


def track_descendants(tracked):
    table = process_table()
    owners = {os.getpid()} | {
        pid for pid, start in tracked.items()
        if pid in table and table[pid][3] == start
    }
    while True:
        children = {pid for pid, info in table.items() if info[1] in owners and pid not in owners}
        if not children:
            return
        for pid in children:
            tracked[pid] = table[pid][3]
        owners.update(children)


def reap_orphans(tracked):
    for pid, start in tracked.items():
        info = process_info(pid)
        if info is not None and info[0] == 'Z' and info[1] == os.getpid() and info[3] == start:
            try:
                os.waitpid(pid, os.WNOHANG)
            except ChildProcessError:
                pass


def wait_process(proc, tracked, timeout):
    deadline = time.monotonic() + timeout
    while True:
        track_descendants(tracked)
        result = proc.poll()
        if result is not None:
            track_descendants(tracked)
            return result
        if time.monotonic() >= deadline:
            raise subprocess.TimeoutExpired(proc.args, timeout)
        time.sleep(0.02)


def marked_pids(marker):
    needle = b'STOOP_PROOF_RUN_ID=' + marker.encode()
    found = set()
    for item in Path('/proc').iterdir():
        if not item.name.isdecimal():
            continue
        try:
            if item.stat().st_uid != os.getuid():
                continue
            if needle in (item / 'environ').read_bytes().split(b'\0'):
                found.add(int(item.name))
        except (FileNotFoundError, ProcessLookupError):
            continue
        except PermissionError:
            # Other same-user processes can be non-dumpable. Run descendants
            # are checked separately by PID and process start time.
            continue
    return found


def live_tracked(tracked):
    live = []
    for pid, start in tracked.items():
        info = process_info(pid)
        if info is not None and info[3] == start:
            live.append(pid)
    return sorted(live)


def teardown_state(marker, tracked):
    track_descendants(tracked)
    reap_orphans(tracked)
    marked = []
    for pid in marked_pids(marker):
        info = process_info(pid)
        if info is not None and info[0] != 'Z':
            marked.append(pid)
    return sorted(marked), live_tracked(tracked), host_mounts()


def wait_clean(label, marker, tracked, started):
    deadline = started + 20
    while True:
        state = teardown_state(marker, tracked)
        if not any(state):
            elapsed = time.monotonic() - started
            if elapsed > 20:
                fail(label, f'cleanup exceeded 20 seconds: {elapsed:.3f}s')
            print(f'PASS {label}: processes and mount gone in {elapsed:.3f}s', flush=True)
            return
        if time.monotonic() >= deadline:
            fail(label, f'cleanup exceeded 20 seconds; marked={state[0]}, '
                        f'tracked={state[1]}, mounts={state[2]}')
        time.sleep(0.1)


def send_kill(pid, start=None, marker=None):
    try:
        fd = os.pidfd_open(pid)
    except ProcessLookupError:
        return
    try:
        info = process_info(pid)
        if info is None or info[0] == 'Z' or (start is not None and info[3] != start):
            return
        if marker is not None:
            try:
                env = Path(f'/proc/{pid}/environ').read_bytes().split(b'\0')
            except (FileNotFoundError, ProcessLookupError, PermissionError):
                return
            if b'STOOP_PROOF_RUN_ID=' + marker.encode() not in env:
                return
        try:
            signal.pidfd_send_signal(fd, signal.SIGKILL)
        except ProcessLookupError:
            pass
    finally:
        os.close(fd)


def cleanup_run(label, marker, proc, tracked, mount_ids):
    track_descendants(tracked)
    if proc is not None and proc.poll() is None:
        proc.kill()
    for pid in marked_pids(marker):
        send_kill(pid, marker=marker)
    for pid, start in tracked.items():
        send_kill(pid, start=start)
    if proc is not None:
        try:
            proc.wait(timeout=10)
        except subprocess.TimeoutExpired:
            fail(label, 'could not reap stoop during cleanup')
    mounts = host_mounts()
    if mounts:
        # Never detach a covered mount or an unrelated filesystem.
        if (len(mounts) != 1 or mounts[0][1:] != (str(root), 'fuse.stoop', 'stoop')
                or (mount_ids and mounts[0][0] not in mount_ids)):
            fail(label, f'refusing to detach unexpected mounts: {mounts}')
        result = subprocess.run([fusermount, '-u', '-z', str(root)],
                                stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                                stderr=subprocess.STDOUT, text=True, timeout=10)
        if result.returncode != 0 and host_mounts():
            fail(label, f'fusermount3 cleanup failed: {result.stdout}')
    deadline = time.monotonic() + 20
    while True:
        state = teardown_state(marker, tracked)
        if not any(state):
            return
        for pid in state[0]:
            send_kill(pid, marker=marker)
        for pid in state[1]:
            send_kill(pid, start=tracked[pid])
        if time.monotonic() >= deadline:
            fail(label, f'scratch cleanup failed; marked={state[0]}, '
                        f'tracked={state[1]}, mounts={state[2]}')
        time.sleep(0.1)


def command(key, mode, *extra):
    return [binary, 'run', '--root', str(root), '--observer', 'overlay', '--key', key,
            '--', sys.executable, '-u', str(workload), str(root), mode, *map(str, extra)]


def environment(name, fault=False):
    marker = f'stoop-fuse-host-{scratch.name}-{name}'
    markers.append(marker)
    env = base_env.copy()
    env['STOOP_STORE'] = str(scratch / f'{name}-store')
    env['STOOP_PROOF_RUN_ID'] = marker
    if fault:
        env['STOOP_TEST_FUSE_NO_GUARD'] = '1'
    return env, marker


def checkout_manifest():
    entries = []
    for directory, dirs, files in os.walk(root, followlinks=False):
        dirs.sort()
        files.sort()
        for name in dirs + files:
            path = Path(directory) / name
            metadata = path.lstat()
            if stat.S_ISLNK(metadata.st_mode):
                content = ('link', os.readlink(path))
            elif stat.S_ISDIR(metadata.st_mode):
                content = ('dir',)
            elif stat.S_ISREG(metadata.st_mode):
                content = ('file', hashlib.sha256(path.read_bytes()).hexdigest())
            else:
                fail('checkout manifest', f'unexpected entry {path}')
            entries.append((str(path.relative_to(root)), stat.S_IMODE(metadata.st_mode), content))
    return entries


def assert_manifest(label, before):
    if checkout_manifest() != before:
        fail(label, 'checkout bytes, modes, or entries changed')
    print(f'PASS {label}: checkout bytes and entries unchanged', flush=True)


def log_text(log):
    return log.read_text(encoding='utf-8', errors='replace')


def require_workload(label, text, roles):
    lines = text.splitlines()
    if 'stoop: overlay frontend=fuse tier=fuse-host' not in lines:
        fail(label, 'missing fuse-host tier marker')
    if not re.search(r'^WORKLOAD_MOUNT_OK id=\d+ type=fuse\.stoop source=stoop cwd=mounted$',
                     text, re.MULTILINE):
        fail(label, 'workload did not observe its mounted cwd and FUSE source')
    for role, count in roles.items():
        if lines.count(f'WORKLOAD_FD_OK role={role}') != count:
            fail(label, f'descriptor check did not run {count} times for {role}')


def run_case(label, store, expect_record):
    before = checkout_manifest()
    env, marker = environment(label)
    env['STOOP_STORE'] = str(store)
    log = scratch / f'{label}.log'
    proc = None
    tracked = {}
    tracked_runs.append(tracked)
    try:
        with log.open('wb') as output:
            proc = subprocess.Popen(command('ci', 'repeat'), cwd=root, env=env,
                                    stdin=subprocess.DEVNULL, stdout=output,
                                    stderr=subprocess.STDOUT)
            result = wait_process(proc, tracked, 90)
        text = log_text(log)
        print(f'--- {label} exit={result}\n{text}', end='', flush=True)
        if result != 0:
            fail(label, f'stoop exited {result}')
        wait_clean(label, marker, tracked, time.monotonic())
        if expect_record:
            if not re.search(r'^stoop: recorded [0-9]+ inputs for ci$', text, re.MULTILINE):
                fail(label, 'missing recorded proof')
            require_workload(label, text, {'repeat': 1, 'worker': 3})
        # A skip replays the recorded log, which holds the workload's markers; they prove a start
        # only when the replay notice is missing.
        elif 'stoop: skip ci:' not in text or (
                'WORKLOAD_FD_OK' in text and 'stoop: replaying the log' not in text):
            fail(label, 'expected a skip without starting the workload')
        assert_manifest(label, before)
    finally:
        cleanup_run(label, marker, proc, tracked, set())


def descendants(table, pid):
    found = {pid}
    while True:
        extended = found | {child for child, info in table.items() if info[1] in found}
        if extended == found:
            return found
        found = extended


def signal_case(label, sig, fault=False):
    before = checkout_manifest()
    env, marker = environment(label, fault=fault)
    ready = scratch / f'{label}.ready'
    child_ready = scratch / f'{label}.child-ready'
    release = scratch / f'{label}.release'
    log = scratch / f'{label}.log'
    proc = None
    tracked = {}
    tracked_runs.append(tracked)
    mount_ids = set()
    try:
        with log.open('wb') as output:
            proc = subprocess.Popen(command(label, 'hold', ready, child_ready, release), cwd=root,
                                    env=env, stdin=subprocess.DEVNULL, stdout=output,
                                    stderr=subprocess.STDOUT)
            deadline = time.monotonic() + 60
            while not ready.exists():
                track_descendants(tracked)
                if proc.poll() is not None:
                    fail(label, f'stoop exited {proc.returncode} before readiness\n{log_text(log)}')
                if time.monotonic() >= deadline:
                    fail(label, f'workload did not become ready\n{log_text(log)}')
                time.sleep(0.1)
            text = log_text(log)
            print(f'--- {label} before shutdown\n{text}', end='', flush=True)
            require_workload(label, text, {'hold': 1, 'grandchild': 1})
            mounts = host_mounts()
            if len(mounts) != 1 or mounts[0][1:] != (str(root), 'fuse.stoop', 'stoop'):
                fail(label, f'expected exactly one host mount, found {mounts}')
            mount_ids.add(mounts[0][0])
            table = process_table()
            tree = descendants(table, proc.pid)
            hold_pid = int(ready.read_text(encoding='utf-8'))
            grandchild = int(child_ready.read_text(encoding='utf-8'))
            marked = marked_pids(marker)
            if hold_pid not in tree or grandchild not in tree or not {hold_pid, grandchild} <= marked:
                fail(label, f'marked workload tree missing: hold={hold_pid}, grandchild={grandchild}, '
                            f'tree={sorted(tree)}, marked={sorted(marked)}')
            if table[grandchild][2] != grandchild:
                fail(label, 'grandchild is not a session leader')
            guard = table[hold_pid][1]
            try:
                guard_args = Path(f'/proc/{guard}/cmdline').read_bytes().split(b'\0')
            except FileNotFoundError:
                fail(label, 'command parent exited before shutdown')
            if b'__fuse_guard' not in guard_args:
                fail(label, f'command parent is not __fuse_guard: {guard_args!r}')
            tracked.update({pid: table[pid][3] for pid in tree if pid in table})
            print(f'{label}: mount_id={mounts[0][0]} guard={guard} setsid={grandchild}', flush=True)
            started = time.monotonic()
            if sig is None:
                release.write_text('release\n', encoding='utf-8')
            else:
                os.kill(proc.pid, sig)
            wait_process(proc, tracked, 20)
            if sig is None and proc.returncode != 0:
                fail(label, f'normal exit returned {proc.returncode}')
            if sig is not None and proc.returncode == 0:
                fail(label, 'interrupted stoop reported success')
            if fault:
                # A transient survivor is inconclusive. It must still be alive at
                # the same deadline used by the positive teardown checker.
                deadline = started + 20
                while time.monotonic() < deadline:
                    track_descendants(tracked)
                    info = process_info(grandchild)
                    if info is None or info[0] == 'Z' or info[3] != tracked[grandchild]:
                        fail(label, 'fault control did not leave the setsid grandchild alive')
                    time.sleep(min(0.1, max(0, deadline - time.monotonic())))
                state = teardown_state(marker, tracked)
                guard_info = process_info(guard)
                if (grandchild not in state[0] or grandchild not in state[1]
                        or (guard_info is not None and guard_info[0] != 'Z'
                            and guard_info[3] == tracked[guard])):
                    fail(label, f'inconclusive fault control: guard={guard_info}, state={state}')
                print(f'PASS {label}: teardown checker detected surviving setsid pid={grandchild} '
                      f'after {time.monotonic() - started:.3f}s', flush=True)
            else:
                wait_clean(label, marker, tracked, started)
                assert_manifest(label, before)
    finally:
        try:
            cleanup_run(label, marker, proc, tracked, mount_ids)
        except Exception:
            if log.exists():
                print(f'--- {label} final log\n{log_text(log)}', file=sys.stderr, flush=True)
            raise
    if fault:
        assert_manifest(label, before)
        print(f'PASS {label}: only scratch processes and mount cleaned', flush=True)


def exit_status_case():
    label = 'exit-status'
    before = checkout_manifest()
    env, marker = environment(label)
    log = scratch / f'{label}.log'
    proc = None
    tracked = {}
    tracked_runs.append(tracked)
    try:
        with log.open('wb') as output:
            proc = subprocess.Popen(command(label, 'exit37'), cwd=root, env=env,
                                    stdin=subprocess.DEVNULL, stdout=output,
                                    stderr=subprocess.STDOUT)
            result = wait_process(proc, tracked, 90)
        text = log_text(log)
        print(f'--- {label} exit={result}\n{text}', end='', flush=True)
        require_workload(label, text, {'exit37': 1})
        if result != 37:
            fail(label, f'expected 37, got {result}')
        wait_clean(label, marker, tracked, time.monotonic())
        assert_manifest(label, before)
    finally:
        cleanup_run(label, marker, proc, tracked, set())


try:
    print(f'fuse-host proof architecture={platform.machine()} root={root}', flush=True)
    root.mkdir()
    (root / 'listed').mkdir()
    (root / 'in.txt').write_text('input version one\n', encoding='utf-8')
    (root / 'unused.txt').write_text('unused version one\n', encoding='utf-8')
    (root / 'listed' / 'first.txt').write_text('first\n', encoding='utf-8')
    (scratch / 'home').mkdir()
    (scratch / 'xdg').mkdir()
    if host_mounts():
        fail('setup', f'fresh checkout has mounts: {host_mounts()}')
    store = scratch / 'main-store'
    run_case('initial-record', store, True)
    run_case('unchanged-skip', store, False)
    (root / 'in.txt').write_text('input version two with changed length\n', encoding='utf-8')
    run_case('read-change-rerun', store, True)
    (root / 'unused.txt').write_text('unused version two with changed length\n', encoding='utf-8')
    run_case('unread-change-skip', store, False)
    (root / 'listed' / 'second.txt').write_text('second\n', encoding='utf-8')
    run_case('listed-entry-rerun', store, True)
    exit_status_case()
    signal_case('normal-exit', None)
    signal_case('sigterm', signal.SIGTERM)
    signal_case('sigkill', signal.SIGKILL)
    signal_case('fault-no-guard', signal.SIGKILL, fault=True)
    print('PASS fuse-host proof', flush=True)
except (OSError, ValueError, RuntimeError, subprocess.TimeoutExpired) as error:
    print(f'FAIL fuse-host proof: {error}', file=sys.stderr, flush=True)
    raise SystemExit(1)
finally:
    mounts = host_mounts()
    remaining = {marker: sorted(marked_pids(marker)) for marker in markers}
    remaining = {marker: pids for marker, pids in remaining.items() if pids}
    for tracked in tracked_runs:
        track_descendants(tracked)
        reap_orphans(tracked)
    remaining_tracked = sorted({pid for tracked in tracked_runs for pid in live_tracked(tracked)})
    if mounts or remaining or remaining_tracked:
        print(f'FAIL scratch retained at {scratch}: mounts={mounts}, processes={remaining}, '
              f'tracked={remaining_tracked}', file=sys.stderr, flush=True)
        raise SystemExit(1)
    shutil.rmtree(scratch)
PY
