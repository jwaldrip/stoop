#!/usr/bin/env python3
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tarfile

BASE = Path(os.environ['RUNNER_TEMP']) / 's3-windows-gate'
BIN = Path(os.environ['GITHUB_WORKSPACE']) / 'target' / 'debug' / ('stoop.exe' if os.name == 'nt' else 'stoop')

CASE = r'''import os
from pathlib import Path
import shutil
import subprocess
import sys

case, tool = sys.argv[1:]
print('S3PROBE case', case, tool, 'cwd', os.getcwd(), flush=True)
if case == 'created':
    for name in ('x', 'y'):
        Path(name).mkdir()
        Path(name, 'input.txt').write_text(name + ' input\n')
if case in ('read', 'held'):
    held = open('x/input.txt', 'rb')
    print('S3PROBE child_read', held.read(), flush=True)
    if case == 'read':
        held.close()
if tool == 'msys':
    cmd = [shutil.which('sh'), '-c', 'mv y yold && mv x y' if case in ('matrix', 'created') else 'mv x z']
elif tool == 'cmd':
    cmd = [os.environ['COMSPEC'], '/d', '/c', 'ren x z']
else:
    cmd = [shutil.which('pwsh'), '-NoLogo', '-NoProfile', '-Command', 'Rename-Item -LiteralPath x -NewName z -ErrorAction Stop']
print('S3PROBE case_command', repr(cmd), flush=True)
result = subprocess.run(cmd)
print('S3PROBE case_exit', result.returncode, flush=True)
sys.exit(result.returncode)
'''

NESTED = r'''import os
from pathlib import Path
import subprocess
import sys
print('S3PROBE nested cwd=' + os.getcwd(), flush=True)
command = [os.environ['MATRIX_BINARY'], 'run', '--root', '.', '--store', os.environ['MATRIX_INNER_STORE'], '--key', 'nested', '--observer', 'overlay', '--', sys.executable, '-c', "from pathlib import Path; text=Path('input.txt').read_text(); Path('inner-output.txt').write_text(text); print('INNER_EXECUTED ' + text.strip())"]
print('S3PROBE nested command=' + repr(command), flush=True)
result = subprocess.run(command)
print('S3PROBE nested exit=' + str(result.returncode), flush=True)
sys.exit(result.returncode)
'''


def command(args, cwd=None, env=None):
    print('S3PROBE command', repr([str(x) for x in args]), 'cwd', cwd, flush=True)
    try:
        p = subprocess.run([str(x) for x in args], cwd=cwd, env=env, stdout=subprocess.PIPE,
                           stderr=subprocess.STDOUT, text=True, errors='replace', timeout=180)
        print('S3PROBE exit', p.returncode, flush=True)
        print(p.stdout, end='' if p.stdout.endswith('\n') else '\n', flush=True)
        return p.returncode, p.stdout
    except (OSError, subprocess.TimeoutExpired) as error:
        print('S3PROBE EXECUTION_ERROR', repr(error), flush=True)
        return None, str(error)


def prepare():
    BASE.mkdir(parents=True, exist_ok=True)
    nested = BASE / 'nested'
    nested.mkdir()
    (nested / 'input.txt').write_text('nested input\n')
    (nested / '.probe-nested.py').write_text(NESTED)
    print('S3PROBE prepared nested', nested, 'binary', BIN, flush=True)


def probe_rename():
    if os.name != 'nt':
        return
    cases = [('matrix', 'msys'), ('created', 'msys'), ('empty', 'msys'),
             ('unread', 'msys'), ('read', 'msys'), ('held', 'msys'),
             ('unread', 'cmd'), ('read', 'cmd'), ('unread', 'pwsh'), ('read', 'pwsh')]
    logs = BASE / 'rename-logs'
    logs.mkdir()
    for case, tool in cases:
        for observer in ('native', 'overlay'):
            name = case + '-' + tool + '-' + observer
            root = BASE / 'rename' / name
            root.mkdir(parents=True)
            (root / '.probe-case.py').write_text(CASE)
            if case != 'created':
                for dirname in (('x', 'y') if case == 'matrix' else ('x',)):
                    (root / dirname).mkdir()
                    if case != 'empty':
                        (root / dirname / 'input.txt').write_text(dirname + ' input\n')
            argv = [sys.executable, '.probe-case.py', case, tool]
            if observer == 'overlay':
                argv = [BIN, 'run', '--root', root, '--store', BASE / 'stores' / name,
                        '--key', name, '--observer', 'overlay', '--', *argv]
            env = os.environ.copy()
            env.update(STOOP_DEBUG='1', STOOP_PROBE_DIAG='1', STOOP_SHIMS='off', STOOP_REPORT='off')
            if case == 'matrix' and observer == 'overlay':
                env['STOOP_SMB_TRACE'] = '1'
            print('\nS3PROBE RENAME_BEGIN', name, flush=True)
            try:
                proc = subprocess.run([str(x) for x in argv], cwd=root, env=env,
                                      stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                                      text=True, errors='replace', timeout=180)
                output, code = proc.stdout, proc.returncode
            except (OSError, subprocess.TimeoutExpired) as error:
                output, code = 'S3PROBE EXECUTION_ERROR ' + repr(error), None
            (logs / (name + '.log')).write_text(output, encoding='utf-8')
            print('S3PROBE RENAME_END', name, 'exit', code, flush=True)
            for line in output.splitlines():
                if ('S3PROBE' in line or 'stoop: SMB set info' in line or 'stoop: Windows Host rename' in line
                    or 'stoop: not ' in line or 'stoop: recorded ' in line or 'cannot move' in line):
                    print(line, flush=True)


def minimal_environment():
    env = {key: os.environ[key] for key in ('SystemRoot', 'SYSTEMROOT', 'WINDIR', 'COMSPEC', 'SYSTEMDRIVE') if key in os.environ}
    system = env.get('SystemRoot') or env.get('SYSTEMROOT') or env.get('WINDIR', r'C:\Windows')
    env['PATH'] = os.pathsep.join((str(Path(system) / 'System32'), system))
    env.update(STOOP_SHIMS='off', STOOP_REPORT='off', STOOP_DEBUG='1', STOOP_PROBE_DIAG='1')
    return env


def probe_git():
    if os.name != 'nt':
        return
    seed = BASE / 'git-seed'
    seed.mkdir()
    (seed / 'input.txt').write_text('reuse input\n')
    for args in (['git', 'init', '-q'], ['git', 'add', 'input.txt'],
                 ['git', '-c', 'user.name=Probe', '-c', 'user.email=probe@example.invalid',
                  '-c', 'commit.gpgsign=false', 'commit', '-qm', 'fixture']):
        code, _ = command(args, cwd=seed)
        if code != 0:
            print('S3PROBE git fixture failed', flush=True)
            return
    archive = BASE / 'git-seed.tar.gz'
    with tarfile.open(archive, 'w:gz') as tar:
        tar.add(seed, arcname='checkout')
    fresh = BASE / 'git-fresh'
    fresh.mkdir()
    with tarfile.open(archive, 'r:gz') as tar:
        tar.extractall(fresh, filter='fully_trusted')
    root = fresh / 'checkout'
    print('S3PROBE B root', root, 'realpath', os.path.realpath(root), flush=True)
    command(['whoami', '/user'])
    command(['icacls', root])
    command(['pwsh', '-NoProfile', '-Command', '(Get-Acl -LiteralPath $args[0]) | Format-List Owner,Group,AccessToString', str(root)])
    manual = '''import os,subprocess,sys\nargs=sys.argv[1:]\nprint('S3PROBE manual_cwd',os.getcwd(),'PATH',os.environ.get('PATH'),flush=True)\ntry:\n p=subprocess.run(args,stdout=subprocess.PIPE,stderr=subprocess.PIPE)\n print('S3PROBE manual_exit',p.returncode,'stderr',p.stderr.decode(errors='replace'),'stdout',repr(p.stdout),flush=True)\nexcept OSError as e: print('S3PROBE manual_spawn_error',repr(e),flush=True)\n'''
    options = ['--no-pager', '--no-optional-locks', '-c', 'core.fsmonitor=false', '-c', 'core.hooksPath=/dev/null',
               '-c', 'maintenance.auto=false', '-c', 'protocol.allow=never']
    for name, env in [('full', os.environ.copy()), ('minimal', minimal_environment())]:
        for safe in (False, True):
            args = ['git', '-C', str(root), *options]
            if safe:
                args += ['-c', 'safe.directory=' + str(root)]
            args += ['ls-files', '--stage', '-z']
            print('S3PROBE B manual', name, 'safe_directory', safe, flush=True)
            command([sys.executable, '-c', manual, *args], cwd=root, env=env)
        env.update(STOOP_SHIMS='off', STOOP_REPORT='off', STOOP_DEBUG='1', STOOP_PROBE_DIAG='1')
        args = [BIN, 'run', '--root', root, '--store', BASE / ('git-store-' + name), '--key', 'reuse-overlay',
                '--observer', 'overlay', '--', os.environ['COMSPEC'], '/d', '/c', 'type input.txt']
        print('S3PROBE B stoop', name, flush=True)
        command(args, cwd=root, env=env)


def dump_proof():
    store = BASE / 'nested-store' / 'proofs'
    files = sorted(store.glob('*.json')) if store.exists() else []
    print('S3PROBE proof_files', [str(p) for p in files], flush=True)
    for path in files:
        try:
            data = json.loads(path.read_text(encoding='utf-8'))
            for index, proof in enumerate(data.get('proofs', [])):
                relevance = proof.get('env_relevance') or {}
                print('S3PROBE proof', path.name, 'index', index,
                      'env_names', sorted(proof.get('env', {}).keys()),
                      'reasons', relevance.get('reasons'),
                      'ignored', relevance.get('ignored'),
                      'full_environment', relevance.get('full_environment'),
                      'complete', relevance.get('complete'),
                      'write_targets', relevance.get('write_targets'),
                      'inputs', [i.get('path') for i in proof.get('inputs', [])], flush=True)
        except (OSError, ValueError) as error:
            print('S3PROBE proof_read_error', repr(error), flush=True)


def probe_drive():
    if os.name != 'nt':
        return
    env = os.environ.copy()
    env.update(STOOP_SHIMS='off', STOOP_REPORT='off', STOOP_DEBUG='1', STOOP_PROBE_DIAG='1')
    local = BASE / 'substed-root'
    local.mkdir()
    (local / 'root-input.txt').write_text('drive-root input\n')
    unused = next((x for x in 'TSRQ' if not Path(x + ':\\').exists()), None)
    if unused:
        code, _ = command(['subst', unused + ':', local])
        if code == 0:
            root = unused + ':\\'
            print('S3PROBE D subst_root', root, 'realpath', os.path.realpath(root), flush=True)
            command(['git', 'init', '-q', root])
            command(['git', '-C', root, 'add', 'root-input.txt'])
            command([BIN, 'run', '--root', root, '--store', BASE / 'subst-store', '--key', 'subst',
                     '--observer', 'overlay', '--', os.environ['COMSPEC'], '/d', '/c', 'type root-input.txt'], cwd=root, env=env)
    else:
        print('S3PROBE D no unused subst letter', flush=True)
    root = Path(os.environ.get('RUNNER_TEMP', r'D:\a\_temp').split(':')[0] + ':\\')
    print('S3PROBE D real_root', root, 'realpath', os.path.realpath(root), flush=True)
    if (root / '.git').exists():
        print('S3PROBE D existing root repository, leaving untouched', flush=True)
        return
    (root / 's3-probe-drive-root.txt').write_text('physical drive root\n')
    code, _ = command(['git', 'init', '-q', root])
    if code != 0:
        return
    command(['git', '-C', root, 'add', 's3-probe-drive-root.txt'])
    store = Path(os.environ['LOCALAPPDATA']) / 'stoop-s3-probe-drive-root'
    command([BIN, 'run', '--root', root, '--store', store, '--key', 'real-drive-root', '--observer', 'overlay',
             '--', os.environ['COMSPEC'], '/d', '/c', 'type s3-probe-drive-root.txt'], cwd=root, env=env)


if __name__ == '__main__':
    {'prepare': prepare, 'rename': probe_rename, 'git': probe_git, 'dump': dump_proof, 'drive': probe_drive}[sys.argv[1]]()
