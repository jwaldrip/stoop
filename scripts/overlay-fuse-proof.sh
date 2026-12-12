#!/usr/bin/env bash
# Exercise the explicitly selected private FUSE observer with a scratch checkout.
set -euo pipefail

if [ "$#" -ne 1 ]; then
  echo "usage: $0 <stoop-binary>" >&2
  exit 2
fi

scratch=$(mktemp -d "${RUNNER_TEMP:-/tmp}/stoop-fuse-proof.XXXXXXXX")
trap 'rm -rf -- "$scratch"' EXIT

# This program is outside the observed checkout. Its descriptor inspection and
# coordination files therefore cannot themselves become checkout dependencies.
cat > "$scratch/workload.py" <<'PY'
import os
import re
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
                if os.environ['STOOP_PROOF_TIER'] == 'fuse-userns':
                    flags = set(fields[5].split(','))
                    if not {'nosuid', 'nodev'} <= flags:
                        raise AssertionError(f'userns mount lacks nosuid or nodev: {flags}')
                matches.append((fields[separator + 1], unescape(fields[separator + 2])))
    if matches != [('fuse.stoop', 'stoop')]:
        raise AssertionError(f'expected stoop FUSE at {root}, found {matches}')
    print('WORKLOAD_MOUNT_OK type=fuse.stoop source=stoop', flush=True)


def check_userns(role):
    if os.environ['STOOP_PROOF_TIER'] != 'fuse-userns':
        return
    namespace = os.readlink('/proc/self/ns/user')
    if namespace == os.environ['STOOP_PROOF_HOST_USERNS']:
        raise AssertionError('workload did not enter a separate user namespace')
    uid = int(os.environ['STOOP_PROOF_UID'])
    gid = int(os.environ['STOOP_PROOF_GID'])
    if os.getresuid() != (uid, uid, uid) or os.getresgid() != (gid, gid, gid):
        raise AssertionError(f'workload identity changed: uid={os.getresuid()} gid={os.getresgid()}')
    for name, identity in (('uid_map', uid), ('gid_map', gid)):
        with open(f'/proc/self/{name}', encoding='utf-8') as stream:
            actual = stream.read().split()
        if actual != [str(identity), str(identity), '1']:
            raise AssertionError(f'{name} is not the single-entry identity map: {actual}')
    with open('/proc/self/setgroups', encoding='utf-8') as stream:
        if stream.read().strip() != 'deny':
            raise AssertionError('setgroups is not denied in the user namespace')
    print(f'WORKLOAD_USERNS_OK role={role} uid={uid} gid={gid} userns={namespace}', flush=True)


def check_fds(role):
    for name in os.listdir('/proc/self/fd'):
        try:
            target = os.readlink(f'/proc/self/fd/{name}')
            with open(f'/proc/self/fdinfo/{name}', encoding='utf-8') as info:
                locked = any(line.startswith('lock:') for line in info)
        except FileNotFoundError:
            # listdir's own descriptor may close before readlink.
            continue
        basename = os.path.basename(target).lower()
        if (target.startswith('/dev/fuse') or target.startswith('socket:[')
                or 'lock' in basename or '/locks/' in target.lower() or locked):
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


check_mount()
check_userns(mode)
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
    with open(ready, 'w', encoding='utf-8') as stream:
        stream.write('ready\n')
    while not os.path.exists(release):
        time.sleep(1)
elif mode == 'grandchild':
    if os.getsid(0) != os.getpid():
        raise AssertionError('grandchild did not create a new session')
    with open(sys.argv[3], 'w', encoding='utf-8') as stream:
        stream.write('ready\n')
    while True:
        time.sleep(1)
else:
    raise ValueError(mode)
PY

python3 - "$1" "$scratch" <<'PY'
import hashlib
import json
import os
import re
import signal
import stat
import subprocess
import sys
import time
from pathlib import Path

binary = str(Path(sys.argv[1]).resolve(strict=True))
scratch = Path(sys.argv[2]).resolve(strict=True)
root = scratch / 'checkout'
workload = scratch / 'workload.py'
tier = os.environ.get('STOOP_PROOF_TIER', 'fuse-sudo')
fallback_value = os.environ.get('STOOP_PROOF_EXPECT_USERNS_FALLBACK', '0')
if tier not in ('fuse-sudo', 'fuse-userns') or fallback_value not in ('0', '1'):
    raise SystemExit('invalid STOOP_PROOF_TIER or STOOP_PROOF_EXPECT_USERNS_FALLBACK')
expect_fallback = fallback_value == '1'
if expect_fallback and tier != 'fuse-sudo':
    raise SystemExit('fallback proof requires STOOP_PROOF_TIER=fuse-sudo')
root.mkdir()
(root / 'listed').mkdir()
(root / 'in.txt').write_text('input version one\n', encoding='utf-8')
(root / 'unused.txt').write_text('unused version one\n', encoding='utf-8')
(root / 'listed' / 'first.txt').write_text('first\n', encoding='utf-8')
(scratch / 'home').mkdir()
(scratch / 'xdg').mkdir()

# Prevent the runner's git, recording, and Actions settings from changing this
# proof's scope or sending a proof to a remote store.
base_env = {key: value for key, value in os.environ.items()
            if not key.startswith(('STOOP_', 'GIT_'))
            and key not in ('GITHUB_ACTIONS', 'RUNNER_TEMP')}
base_env.update({
    'HOME': str(scratch / 'home'),
    'XDG_CONFIG_HOME': str(scratch / 'xdg'),
    'STOOP_DEBUG': '1',
    'STOOP_REPORT': 'off',
    'STOOP_OVERLAY_TIERS': 'fuse-userns,fuse-sudo' if expect_fallback else tier,
    'STOOP_PROOF_TIER': tier,
})
if tier == 'fuse-userns':
    no_helpers = scratch / 'userns-no-helpers'
    no_helpers.mkdir()
    base_env['PATH'] = str(no_helpers)
    base_env.update({
        'STOOP_PROOF_HOST_USERNS': os.readlink('/proc/self/ns/user'),
        'STOOP_PROOF_UID': str(os.getuid()),
        'STOOP_PROOF_GID': str(os.getgid()),
    })


def fail(label, detail):
    raise RuntimeError(f'FAIL {label}: {detail}')


def assert_tier(label, text):
    marker = f'stoop: overlay frontend=fuse tier={tier}'
    if marker not in text.splitlines():
        fail(label, f'missing explicit tier marker: {marker}')
    if not expect_fallback:
        return
    prefix = 'stoop: overlay tier=fuse-userns unavailable: '
    stages = ('unshare user namespace', 'uid_map', 'deny setgroups', 'gid_map',
              'unshare mount and PID namespaces', 'make mounts private',
              'open /dev/fuse', 'mount FUSE')
    stage_pattern = re.compile(r'(?:' + '|'.join(map(re.escape, stages)) + r'):[ \t]*\S')
    denial_pattern = re.compile(
        r'operation not permitted|permission denied|os error (?:1|13)(?!\d)|\b(?:EPERM|EACCES)\b',
        re.IGNORECASE)
    reasons = [line[len(prefix):] for line in text.splitlines() if line.startswith(prefix)]
    if not any(stage_pattern.search(reason) and denial_pattern.search(reason) for reason in reasons):
        fail(label, f'missing stage-specific userns permission refusal: {reasons}')


def unescape(value):
    return re.sub(r'\\([0-7]{3})', lambda match: chr(int(match.group(1), 8)), value)


def host_mounts():
    found = []
    with open('/proc/self/mountinfo', encoding='utf-8') as stream:
        for line in stream:
            fields = line.split()
            mountpoint = unescape(fields[4])
            if mountpoint == str(root) or mountpoint.startswith(str(root) + '/'):
                separator = fields.index('-')
                found.append((mountpoint, fields[separator + 1], fields[separator + 2]))
    return found


def assert_host_clean(label):
    mounts = host_mounts()
    if mounts:
        fail(label, f'checkout mounts remain in host namespace: {mounts}')
    print(f'PASS {label}: no host checkout mount', flush=True)


def command(key, mode, *extra):
    return [binary, 'run', '--root', str(root), '--observer', 'overlay', '--key', key,
            '--', sys.executable, '-u', str(workload), str(root), mode, *map(str, extra)]


def environment(store, zero=False, marker=None):
    env = base_env.copy()
    env['STOOP_STORE'] = str(store)
    if zero:
        env['STOOP_FUSE_ZERO_CACHE'] = '1'
    if marker:
        env['STOOP_PROOF_RUN_ID'] = marker
    return env


def run_case(label, store, expect_record, zero=False):
    log = scratch / f'{label}.log'
    try:
        with log.open('wb') as output:
            result = subprocess.run(command('ci', 'repeat'), cwd=root,
                                    env=environment(store, zero), stdin=subprocess.DEVNULL,
                                    stdout=output, stderr=subprocess.STDOUT, timeout=90)
    finally:
        assert_host_clean(label)
    text = log.read_text(encoding='utf-8', errors='replace')
    print(f'--- {label} exit={result.returncode}\n{text}', end='', flush=True)
    if result.returncode != 0:
        fail(label, f'stoop exited {result.returncode}')
    if expect_record:
        if not re.search(r'^stoop: recorded [0-9]+ inputs for ci$', text, re.MULTILINE):
            fail(label, 'missing recorded proof')
        assert_tier(label, text)
        if not re.search(r'^stoop: fuse INIT offered=0x[0-9a-fA-F]+ accepted=0x[0-9a-fA-F]+$',
                         text, re.MULTILINE):
            fail(label, 'missing FUSE INIT offered and accepted flags')
        expected_validity = f'stoop: fuse validity={"zero" if zero else "cached"}'
        if expected_validity not in text.splitlines():
            fail(label, f'missing cache-mode marker: {expected_validity}')
        if 'WORKLOAD_MOUNT_OK type=fuse.stoop source=stoop' not in text:
            fail(label, 'workload did not see its FUSE mount')
        if text.count('WORKLOAD_FD_OK role=repeat') != 1 or text.count('WORKLOAD_FD_OK role=worker') != 3:
            fail(label, 'descriptor checks did not run in every workload process')
        if tier == 'fuse-userns' and (
                text.count('WORKLOAD_USERNS_OK role=repeat ') != 1
                or text.count('WORKLOAD_USERNS_OK role=worker ') != 3):
            fail(label, 'user namespace checks did not run in every workload process')
    else:
        # A skip replays the recorded log, which holds the workload's markers; they prove a start
        # only when the replay notice is missing.
        if 'stoop: skip ci:' not in text or (
                'WORKLOAD_FD_OK' in text and 'stoop: replaying the log' not in text):
            fail(label, 'expected a skip without starting the workload')
    print(f'PASS {label}: {"recorded" if expect_record else "skipped"}', flush=True)


def compare_inputs(normal_store, zero_store):
    sets = []
    for store in (normal_store, zero_store):
        path = store / 'proofs' / 'ci.json'
        data = json.loads(path.read_text(encoding='utf-8'))
        proofs = data.get('proofs')
        if not isinstance(proofs, list) or not proofs:
            fail('differential', f'no proofs in {path}')
        inputs = proofs[0].get('inputs')
        if not isinstance(inputs, list) or not inputs:
            fail('differential', f'empty input set in {path}')
        if any(not isinstance(item, dict) or not isinstance(item.get('path'), str)
               or not isinstance(item.get('id'), str) for item in inputs):
            fail('differential', f'malformed input in {path}')
        paths = [item['path'] for item in inputs]
        if len(paths) != len(set(paths)):
            fail('differential', f'duplicate input paths in {path}')
        by_path = {item['path']: item for item in inputs}
        expected = {'in.txt': 'f:', 'listed': 'dl:', 'missing.txt': 'a'}
        for name, prefix in expected.items():
            identity = by_path.get(name, {}).get('id', '')
            if not identity.startswith(prefix) or (name == 'missing.txt' and identity != 'a'):
                fail('differential', f'{path} has no expected {name} identity: {identity!r}')
        sets.append({json.dumps(item, sort_keys=True, separators=(',', ':')) for item in inputs})
    if sets[0] != sets[1]:
        fail('differential', f'normal only: {sorted(sets[0] - sets[1])}; '
                             f'zero only: {sorted(sets[1] - sets[0])}')
    print(f'PASS differential: {len(sets[0])} exact recorded inputs match with zero validity', flush=True)


def checkout_manifest():
    entries = []
    for directory, dirs, files in os.walk(root, followlinks=False):
        dirs.sort()
        files.sort()
        for name in dirs + files:
            path = Path(directory) / name
            metadata = path.lstat()
            relative = str(path.relative_to(root))
            if stat.S_ISLNK(metadata.st_mode):
                content = ('link', os.readlink(path))
            elif stat.S_ISDIR(metadata.st_mode):
                content = ('dir',)
            elif stat.S_ISREG(metadata.st_mode):
                content = ('file', hashlib.sha256(path.read_bytes()).hexdigest())
            else:
                fail('checkout manifest', f'unexpected entry {relative}')
            entries.append((relative, stat.S_IMODE(metadata.st_mode), content))
    return entries


def process_table():
    table = {}
    for item in Path('/proc').iterdir():
        if not item.name.isdecimal():
            continue
        try:
            text = (item / 'stat').read_text(encoding='utf-8')
            fields = text[text.rfind(')') + 2:].split()
            table[int(item.name)] = (fields[0], int(fields[1]), int(fields[19]))
        except (FileNotFoundError, ProcessLookupError, PermissionError, IndexError):
            continue
    return table


def marked_pids(marker):
    needle = b'STOOP_PROOF_RUN_ID=' + marker.encode()
    found = set()
    for item in Path('/proc').iterdir():
        if not item.name.isdecimal():
            continue
        try:
            if item.stat().st_uid == os.getuid() and needle in (item / 'environ').read_bytes().split(b'\0'):
                found.add(int(item.name))
        except (FileNotFoundError, ProcessLookupError, PermissionError):
            continue
    return found


def descendants(table, pid):
    found = {pid}
    while True:
        extended = found | {child for child, (_, parent, _) in table.items() if parent in found}
        if extended == found:
            return found
        found = extended


def signal_case(name, sig, before):
    marker = f'stoop-fuse-{scratch.name}-{name}'
    ready = scratch / f'{name}.ready'
    child_ready = scratch / f'{name}.child-ready'
    release = scratch / f'{name}.release'
    log = scratch / f'{name}.log'
    proc = None
    tracked = {}
    try:
        with log.open('wb') as output:
            proc = subprocess.Popen(command(name, 'hold', ready, child_ready, release), cwd=root,
                                    env=environment(scratch / f'{name}-store', marker=marker),
                                    stdin=subprocess.DEVNULL, stdout=output,
                                    stderr=subprocess.STDOUT)
            deadline = time.monotonic() + 60
            while not ready.exists():
                if proc.poll() is not None:
                    fail(name, f'stoop exited {proc.returncode} before workload became ready')
                if time.monotonic() >= deadline:
                    fail(name, 'workload did not become ready')
                time.sleep(0.1)
            text = log.read_text(encoding='utf-8', errors='replace')
            print(f'--- {name} before signal\n{text}', end='', flush=True)
            assert_tier(name, text)
            required = (
                        'WORKLOAD_MOUNT_OK type=fuse.stoop source=stoop',
                        'WORKLOAD_FD_OK role=hold', 'WORKLOAD_FD_OK role=grandchild')
            if any(item not in text.splitlines() for item in required):
                fail(name, 'missing mount or descriptor evidence')
            if tier == 'fuse-userns' and (
                    text.count('WORKLOAD_USERNS_OK role=hold ') != 1
                    or text.count('WORKLOAD_USERNS_OK role=grandchild ') != 1):
                fail(name, 'user namespace checks did not run in every workload process')
            if not re.search(r'^stoop: fuse INIT offered=0x[0-9a-fA-F]+ accepted=0x[0-9a-fA-F]+$',
                             text, re.MULTILINE):
                fail(name, 'missing FUSE INIT flags')
            table = process_table()
            tree = descendants(table, proc.pid)
            marked = marked_pids(marker)
            if len((marked & tree) - {proc.pid}) < 2:
                fail(name, f'expected marked command and setsid grandchild in process tree: {sorted(marked & tree)}')
            tracked = {pid: table[pid][2] for pid in tree if pid in table}
            print(f'{name}: observed marked processes {sorted(marked & tree)}', flush=True)
            if sig is None:
                release.write_text('release\n', encoding='utf-8')
            else:
                os.kill(proc.pid, sig)
            started = time.monotonic()
            deadline = started + 30
            while True:
                exit_code = proc.poll()
                table = process_table()
                live = sorted(pid for pid, start in tracked.items()
                              if pid in table and table[pid][0] != 'Z' and table[pid][2] == start)
                marked = sorted(pid for pid in marked_pids(marker)
                                if pid in table and table[pid][0] != 'Z')
                mounts = host_mounts()
                if exit_code is not None and not live and not marked and not mounts:
                    break
                if time.monotonic() >= deadline:
                    fail(name, f'teardown timed out; live={live}, marked={marked}, mounts={mounts}')
                time.sleep(0.1)
            elapsed_ms = int((time.monotonic() - started) * 1000)
            print(f'PASS {name}: mount and run processes gone, elapsed_ms={elapsed_ms}', flush=True)
            if sig is None and proc.returncode != 0:
                fail(name, f'normal exit returned {proc.returncode}')
            if sig is not None and proc.returncode == 0:
                fail(name, 'interrupted stoop reported success')
            if checkout_manifest() != before:
                fail(name, 'checkout bytes or entries changed')
            print(f'PASS {name}: checkout bytes and entries unchanged', flush=True)
    except Exception:
        if log.exists():
            print(f'--- {name} final log\n{log.read_text(encoding="utf-8", errors="replace")}',
                  file=sys.stderr, flush=True)
        raise
    finally:
        if proc is not None and proc.poll() is None:
            proc.kill()
            proc.wait(timeout=10)
        # Terminate only this run's marked user processes if an assertion failed.
        for pid in marked_pids(marker):
            try:
                os.kill(pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
        assert_host_clean(name)


def unavailable_tiers():
    empty_path = scratch / 'no-helpers'
    empty_path.mkdir()
    env = environment(scratch / 'unavailable-store')
    env['PATH'] = str(empty_path)
    env['STOOP_OVERLAY_TIERS'] = 'fuse-sudo,nfs-sudo'
    args = [binary, 'run', '--root', str(root), '--observer', 'overlay', '--key', 'unavailable',
            '--', '/bin/sh', '-c', 'exit 7']
    result = subprocess.run(args, cwd=root, env=env, stdin=subprocess.DEVNULL,
                            stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                            text=True, timeout=30)
    if (result.returncode != 7 or 'running without a proof' not in result.stdout
            or 'fuse-sudo:' not in result.stdout or 'nfs-sudo:' not in result.stdout):
        fail('unavailable-tiers', f'exit={result.returncode}\n{result.stdout}')
    print('PASS unavailable-tiers: both reasons reported and command exited 7', flush=True)


try:
    store = scratch / 'main-store'
    run_case('initial-record', store, True)
    run_case('unchanged-skip', store, False)
    (root / 'in.txt').write_text('input version two with changed length\n', encoding='utf-8')
    run_case('read-change-rerun', store, True)
    (root / 'unused.txt').write_text('unused version two with changed length\n', encoding='utf-8')
    run_case('unread-change-skip', store, False)
    (root / 'listed' / 'second.txt').write_text('second\n', encoding='utf-8')
    run_case('listed-entry-rerun', store, True)

    normal_store, zero_store = scratch / 'normal-store', scratch / 'zero-store'
    run_case('normal-validity', normal_store, True)
    run_case('zero-validity', zero_store, True, zero=True)
    compare_inputs(normal_store, zero_store)
    unavailable_tiers()

    baseline = checkout_manifest()
    signal_case('normal-exit', None, baseline)
    signal_case('sigterm', signal.SIGTERM, baseline)
    signal_case('sigkill', signal.SIGKILL, baseline)
    print(f'PASS {tier} proof', flush=True)
except (OSError, ValueError, RuntimeError, subprocess.TimeoutExpired) as error:
    print(f'FAIL {tier} proof: {error}', file=sys.stderr, flush=True)
    raise SystemExit(1)
PY
