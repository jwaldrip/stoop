#!/usr/bin/env python3
"""Exercise cross-runner proof reuse and Linux observer edge cases."""
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys

WORKSPACE = Path(os.environ['GITHUB_WORKSPACE']).resolve()
TEMP = Path(os.environ['RUNNER_TEMP']).resolve()
RESULTS = TEMP / 'lifecycle-evidence'
HOME = Path(os.environ['HOME'])
COMMAND = [str(TEMP / 'reuse-seed' / 'reuse-command')]
TRACERS = {'ptrace': 'ptrace-seccomp', 'overlay': 'overlay-nfs'}


def environment(home=None):
    env = {k: v for k, v in os.environ.items()
           if not k.startswith(('STOOP_', 'GIT_', 'CARGO_', 'RUSTUP_'))}
    if home is not None:
        env['HOME'] = str(home)
        env['XDG_CONFIG_HOME'] = str(home / 'xdg')
    home = Path(env['HOME'])
    env['PATH'] = f'{home}/.cargo/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin'
    return env


def execute(argv, *, cwd, env, log, require_success=True):
    completed = subprocess.run(argv, cwd=cwd, env=env, text=True, stdout=subprocess.PIPE,
                               stderr=subprocess.STDOUT, timeout=300)
    text = completed.stdout
    log.parent.mkdir(parents=True, exist_ok=True)
    log.write_text('COMMAND ' + repr(argv) + '\nCWD ' + str(cwd) + '\n' + text)
    print(f'--- {log.name} exit={completed.returncode}\n{text}', flush=True)
    if require_success and completed.returncode:
        raise RuntimeError(f'command failed: {argv!r}, exit {completed.returncode}')
    return completed.returncode, text


def identities(root, env):
    candidates = [Path(env['HOME']) / '.cargo', Path(env['HOME']) / '.npm',
                  Path(env['HOME']) / '.rustup']
    if env.get('RUNNER_TOOL_CACHE'):
        candidates.append(Path(env['RUNNER_TOOL_CACHE']))
    paths = [Path(p) for p in env['PATH'].split(os.pathsep) if p]
    roots = [root.resolve()]
    for candidate in candidates:
        selected = any(p == candidate or candidate in p.parents for p in paths)
        if candidate.name == '.rustup':
            selected |= any('.cargo' in p.parts for p in paths)
        if not selected or not candidate.exists():
            continue
        candidate = candidate.resolve()
        if not any(candidate == p or candidate in p.parents or p in candidate.parents for p in roots):
            roots.append(candidate)
    return [{'path': str(p), 'device': p.stat().st_dev, 'inode': p.stat().st_ino}
            for p in [roots[0], *sorted(roots[1:])]]


def proof(store, key, expected):
    path = store / 'proofs' / f'{key}.json'
    data = json.loads(path.read_text())
    if data.get('key') != key or not data.get('proofs'):
        raise RuntimeError(f'no proof for {key} in {path}')
    p = data['proofs'][0]
    if (p.get('provenance') or {}).get('tracer') != expected:
        raise RuntimeError(f'{key}: unexpected provenance {p.get("provenance")}')
    return p


def run_args(binary, root, store, mode, key, action='run'):
    return [str(binary), action, '--root', str(root), '--store', str(store), '--key', key,
            '--observer', mode, '--', *COMMAND]


def seed(binary):
    env = environment()
    seed_dir = TEMP / 'reuse-seed'
    seed_dir.mkdir(parents=True)
    execute(['cc', '-static', '-O2', '-o', COMMAND[0],
             str(WORKSPACE / 'scripts/probe/reuse_command.c')], cwd=WORKSPACE,
            env=env, log=seed_dir / 'compile-command.log')
    store = WORKSPACE / '.stoop'
    if store.exists():
        raise RuntimeError('checkout already contains a proof store')
    result = {'sha': os.environ.get('GITHUB_SHA'), 'roots': identities(WORKSPACE, env), 'observers': {}}
    for mode in ('ptrace', 'overlay'):
        key = f'reuse-{mode}'
        _, out = execute(run_args(binary, WORKSPACE, store, mode, key), cwd=WORKSPACE,
                         env=env, log=seed_dir / f'{mode}-record.log')
        if 'REUSE_EXECUTED' not in out:
            raise RuntimeError(f'{mode}: recording command did not execute')
        p = proof(store, key, TRACERS[mode])
        if not any(i['path'] == 'scripts/probe/compare.py' for i in p['inputs']):
            raise RuntimeError(f'{mode}: proof lacks the tracked input')
        _, repeat = execute(run_args(binary, WORKSPACE, store, mode, key), cwd=WORKSPACE,
                            env=env, log=seed_dir / f'{mode}-same-runner.log')
        if 'stoop: skip ' not in repeat or 'REUSE_EXECUTED' in repeat:
            raise RuntimeError(f'{mode}: same-runner positive control did not skip')
        result['observers'][mode] = {'provenance': p['provenance'], 'view': p.get('view'),
                                     'record': out, 'same_runner': repeat,
                                     'input_count': len(p['inputs'])}
    shutil.copy2(binary, seed_dir / 'stoop')
    shutil.copytree(store, seed_dir / 'store')
    (seed_dir / 'seed.json').write_text(json.dumps(result, indent=2) + '\n')
    print('REUSE_SEED ' + json.dumps(result), flush=True)


def reuse(binary, root, seed_dir, mode_name):
    env = environment()
    store = root / '.stoop'
    seed_data = json.loads((seed_dir / 'seed.json').read_text())
    results = {'sha': os.environ.get('GITHUB_SHA'), 'scenario': mode_name,
               'seed_roots': seed_data['roots'], 'current_roots': identities(root, env),
               'seed_store': str(WORKSPACE / '.stoop'), 'current_store': str(store), 'observers': {}}
    RESULTS.mkdir(parents=True, exist_ok=True)
    for mode in ('ptrace', 'overlay'):
        key = f'reuse-{mode}'
        before = proof(store, key, TRACERS[mode])
        _, explanation = execute(run_args(binary, root, store, mode, key, 'explain'),
                                 cwd=root, env=env, log=RESULTS / f'{mode}-explain.log',
                                 require_success=False)
        _, output = execute(run_args(binary, root, store, mode, key), cwd=root, env=env,
                            log=RESULTS / f'{mode}-reuse.log')
        if 'stoop: skip ' in output and 'REUSE_EXECUTED' not in output:
            outcome = 'skip'
        elif 'REUSE_EXECUTED' in output:
            outcome = 'run'
        else:
            raise RuntimeError(f'{mode}: neither skip nor executed marker in output')
        latest = proof(store, key, TRACERS[mode])
        results['observers'][mode] = {
            'outcome': outcome, 'explain': explanation, 'output': output,
            'seed_provenance': before['provenance'], 'latest_provenance': latest['provenance'],
            'seed_view': before.get('view'), 'latest_view': latest.get('view'),
            'new_proof_recorded': outcome == 'run' and 'stoop: recorded ' in output,
        }
    (RESULTS / 'reuse.json').write_text(json.dumps(results, indent=2) + '\n')
    print('REUSE_RESULT ' + json.dumps(results), flush=True)


def oid(binary):
    root = TEMP / 'oid-fixture'
    root.mkdir()
    home = TEMP / 'oid-home'
    home.mkdir()
    env = environment(home)
    env.pop('GITHUB_ACTIONS', None)
    env.pop('CI', None)
    (root / 'tracked.txt').write_text('tracked blob identity\n')
    for command in (['git', 'init', '-q'], ['git', 'add', 'tracked.txt'],
                    ['git', '-c', 'user.name=Probe', '-c', 'user.email=probe@example.invalid',
                     '-c', 'commit.gpgsign=false', 'commit', '-qm', 'fixture']):
        execute(command, cwd=root, env=env, log=RESULTS / ('oid-setup-' + command[1] + '.log'))
    expected = subprocess.check_output(['git', 'rev-parse', 'HEAD:tracked.txt'], cwd=root,
                                       env=env, text=True).strip()
    result = {'expected_git_oid': expected, 'observers': {}}
    for mode in ('ptrace', 'overlay'):
        key = f'oid-{mode}'
        store = TEMP / ('oid-store-' + mode)
        argv = [str(binary), 'run', '--root', str(root), '--store', str(store), '--key', key,
                '--observer', mode, '--', 'cat', 'tracked.txt']
        _, output = execute(argv, cwd=root, env=env, log=RESULTS / f'oid-{mode}.log')
        if 'tracked blob identity' not in output:
            raise RuntimeError(f'{mode}: tracked content did not reach stdout')
        p = proof(store, key, TRACERS[mode])
        matches = [i for i in p['inputs'] if i['path'] == 'tracked.txt']
        if len(matches) != 1:
            raise RuntimeError(f'{mode}: no unique tracked input in proof')
        item = matches[0]
        result['observers'][mode] = {'provenance': p['provenance'], 'input': item,
                                     'inputs': len(p['inputs']),
                                     'inputs_with_oid': sum(bool(i.get('oid')) for i in p['inputs'])}
        if mode == 'ptrace' and item.get('oid') != f'sha1:{expected}':
            raise RuntimeError(f'ptrace positive control did not record the expected OID: {item}')
        shutil.copytree(store, RESULTS / ('oid-store-' + mode))
    (RESULTS / 'oid.json').write_text(json.dumps(result, indent=2) + '\n')
    print('OID_RESULT ' + json.dumps(result), flush=True)


def stock(binary):
    env = environment()
    query = subprocess.run(['dpkg-query', '-W', '-f=${db:Status-Status}', 'nfs-common'],
                           text=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    package = query.stdout.strip()
    store = TEMP / 'stock-nfs-store'
    argv = [str(binary), 'run', '--root', str(WORKSPACE), '--store', str(store), '--key', 'stock',
            '--observer', 'overlay', '--', '/bin/sh', '-c', 'echo STOCK_EXECUTED']
    _, output = execute(argv, cwd=WORKSPACE, env=env, log=RESULTS / 'stock-normal.log')
    if 'STOCK_EXECUTED' not in output:
        raise RuntimeError('stock runner command did not execute')
    proof_path = store / 'proofs' / 'stock.json'
    tracer = proof(store, 'stock', 'overlay-nfs')['provenance']['tracer'] if proof_path.exists() else None
    raw = [line for line in output.splitlines() if 'mounted NFS with mount(2)' in line]
    diagnostic = ''
    if not raw or tracer != 'overlay-nfs':
        library = TEMP / 'trace-mount.so'
        execute(['cc', '-shared', '-fPIC', '-O2', '-o', str(library),
                 str(WORKSPACE / 'scripts/probe/trace_mount.c'), '-ldl'], cwd=WORKSPACE,
                env=env, log=RESULTS / 'stock-trace-build.log')
        traced = ['sudo', '-n', 'env', f'LD_PRELOAD={library}', f'HOME={env["HOME"]}',
                  f'PATH={env["PATH"]}', str(binary), 'run', '--root', str(WORKSPACE),
                  '--store', str(TEMP / 'stock-trace-store'), '--key', 'stock-diagnostic',
                  '--observer', 'overlay', '--', '/usr/bin/true']
        _, diagnostic = execute(traced, cwd=WORKSPACE, env=env, log=RESULTS / 'stock-raw-mount.log')
        raw = [line for line in diagnostic.splitlines() if line.startswith('RAW_NFS_MOUNT ')]
        if not raw:
            raise RuntimeError('raw mount diagnostic did not intercept an NFS mount')
    result = {'nfs_common_query_exit': query.returncode, 'nfs_common_status': package,
              'mount_nfs': shutil.which('mount.nfs', path=env['PATH']),
              'normal_tracer': tracer, 'normal_output': output, 'raw_mount_calls': raw,
              'diagnostic_output': diagnostic}
    (RESULTS / 'stock.json').write_text(json.dumps(result, indent=2) + '\n')
    print('STOCK_RESULT ' + json.dumps(result), flush=True)


def output_summary():
    store = TEMP / 'file-command-store' / 'proofs'
    proofs = []
    for path in sorted(store.glob('*.json')):
        contents = json.loads(path.read_text())
        for p in contents.get('proofs', []):
            proofs.append({'key': contents.get('key'), 'provenance': p.get('provenance'),
                           'env_names': sorted(p.get('env', {}).keys())})
    def lines(name):
        path = TEMP / (name + '-executions')
        return path.read_text().splitlines() if path.exists() else []
    result = {'direct': {'first_output': os.environ.get('DIRECT_FIRST', ''),
                         'second_output': os.environ.get('DIRECT_SECOND', ''),
                         'executions': lines('direct')},
              'dynamic': {'first_output': os.environ.get('DYNAMIC_FIRST', ''),
                          'second_output': os.environ.get('DYNAMIC_SECOND', ''),
                          'executions': lines('dynamic')},
              'ptrace': {'first_output': os.environ.get('PTRACE_FIRST', ''),
                         'second_output': os.environ.get('PTRACE_SECOND', ''),
                         'executions': lines('ptrace')}, 'proofs': proofs}
    if any(result[name]['first_output'] != 'seen' for name in ('direct', 'dynamic', 'ptrace')):
        raise RuntimeError('a first output was not received by GitHub Actions')
    if len([p for p in proofs if (p.get('provenance') or {}).get('tracer') == 'overlay-nfs']) < 2:
        raise RuntimeError('file-command scenario lacks two overlay proofs')
    RESULTS.mkdir(parents=True, exist_ok=True)
    (RESULTS / 'file-commands.json').write_text(json.dumps(result, indent=2) + '\n')
    print('FILE_COMMAND_RESULT ' + json.dumps(result), flush=True)


if __name__ == '__main__':
    RESULTS.mkdir(parents=True, exist_ok=True)
    operation = sys.argv[1]
    if operation == 'seed':
        seed(Path(sys.argv[2]).resolve())
    elif operation == 'reuse':
        reuse(Path(sys.argv[2]).resolve(), Path(sys.argv[3]).resolve(),
              Path(sys.argv[4]).resolve(), sys.argv[5])
    elif operation == 'oid':
        oid(Path(sys.argv[2]).resolve())
    elif operation == 'stock':
        stock(Path(sys.argv[2]).resolve())
    elif operation == 'output-summary':
        output_summary()
    else:
        raise SystemExit(f'unknown probe operation: {operation}')
