#!/usr/bin/env python3
"""Measure real commands and retain the proofs and logs used for comparison."""
import ast
import json
import math
import os
from pathlib import Path
import platform
import re
import shutil
import statistics
import subprocess
import sys
import time

ROOT = Path(os.environ['GITHUB_WORKSPACE']).resolve()
TEMP = Path(os.environ['RUNNER_TEMP']).resolve()
EVIDENCE = TEMP / 'overlay-probe-evidence'
WORK = ROOT / '.probe-overlay-fixtures'
STOOP = Path(sys.argv[1]).resolve() if len(sys.argv) > 1 else None
ENV = {k: v for k, v in os.environ.items() if not k.startswith('STOOP_')}
ENV['CARGO_NET_OFFLINE'] = 'true'
ENV['CARGO_TERM_COLOR'] = 'never'
ENV['CARGO_TARGET_DIR'] = str(ROOT / 'target')
ENV['PYTEST_DISABLE_PLUGIN_AUTOLOAD'] = '1'
ENV['PYTHONDONTWRITEBYTECODE'] = '1'
ENV.pop('PYTEST_ADDOPTS', None)
ENV.pop('PYTEST_PLUGINS', None)
HOME = Path(ENV['HOME'])
ENV['PATH'] = f"{HOME}/.cargo/bin:{HOME}/.npm/bin:" + ENV['PATH']
TRACER = {'ptrace': 'ptrace-seccomp', 'overlay': 'overlay-nfs'}


def walk():
    root = Path(sys.argv[2])
    count = total = 0
    for directory, dirs, files in os.walk(root):
        dirs.sort()
        for name in sorted(files):
            path = Path(directory) / name
            size = path.stat().st_size
            with path.open('rb') as f:
                data = f.read()
            if len(data) != size:
                raise RuntimeError(f'file changed during walk: {path}')
            count += 1
            total += len(data)
    if count != 20000:
        raise RuntimeError(f'walk visited {count}, expected 20000')
    print(f'WALK_OK files={count} bytes={total}')


def command(argv, cwd, logfile, *, env=ENV, timeout=5400):
    logfile.parent.mkdir(parents=True, exist_ok=True)
    started = time.perf_counter()
    with logfile.open('wb') as out:
        out.write(('COMMAND ' + repr(argv) + '\nCWD ' + str(cwd) + '\n').encode())
        out.flush()
        try:
            result = subprocess.run(argv, cwd=cwd, env=env, stdout=out,
                                    stderr=subprocess.STDOUT, timeout=timeout)
            rc = result.returncode
        except subprocess.TimeoutExpired:
            rc = -1
            out.write(b'\nPROCESS TIMED OUT\n')
    elapsed = time.perf_counter() - started
    text = logfile.read_text(errors='replace')
    if rc:
        raise RuntimeError(f'exit {rc}, log {logfile}:\n' + '\n'.join(text.splitlines()[-30:]))
    return elapsed, text


def observed_roots():
    # Match overlay_view's actual selection and overlap rules, not an assumed cache list.
    candidates = [HOME / '.cargo', HOME / '.npm', HOME / '.rustup']
    if ENV.get('RUNNER_TOOL_CACHE'):
        candidates.append(Path(ENV['RUNNER_TOOL_CACHE']))
    path_dirs = [Path(p) for p in ENV['PATH'].split(os.pathsep) if p]
    roots = [ROOT]
    for candidate in candidates:
        selected = any(p == candidate or candidate in p.parents for p in path_dirs)
        if candidate.name == '.rustup':
            selected |= any('.cargo' in p.parts for p in path_dirs)
        if not selected or not candidate.exists():
            continue
        candidate = candidate.resolve()
        if any(candidate == root or root in candidate.parents or candidate in root.parents
               for root in roots):
            continue
        roots.append(candidate)
    return [roots[0], *sorted(roots[1:])]


def in_roots(path, roots):
    return any(path == root or root in path.parents for root in roots)


def proof_inputs(proof, roots):
    result = set()
    for entry in proof['inputs']:
        path = Path(entry['path'])
        if not path.is_absolute():
            path = ROOT / path
        path = Path(os.path.normpath(path))
        if in_roots(path, roots):
            result.add(str(path))
    return result


def run_observed(label, mode, argv, cwd, *, require_inputs=True):
    key = f'{label}-{mode}'
    store = EVIDENCE / 'stores' / mode
    args = [str(STOOP), 'run', '--root', str(ROOT), '--store', str(store),
            '--key', key, '--observer', mode, '--allow-network', '--', *argv]
    seconds, text = command(args, cwd, EVIDENCE / 'logs' / f'{key}.log')
    proof_path = store / 'proofs' / f'{key}.json'
    if not proof_path.is_file():
        raise RuntimeError(f'{label} {mode}: no proof at {proof_path}\n' + '\n'.join(text.splitlines()[-30:]))
    contents = json.loads(proof_path.read_text())
    proofs = contents.get('proofs', [])
    if contents.get('key') != key or len(proofs) != 1:
        raise RuntimeError(f'{label} {mode}: unexpected proof collection')
    proof = proofs[0]
    provenance = proof.get('provenance') or {}
    if provenance.get('tracer') != TRACER[mode] or proof.get('argv') != argv:
        raise RuntimeError(f'{label} {mode}: unexpected proof identity: {provenance}, argv={proof.get("argv")}')
    if mode == 'overlay' and not proof.get('view'):
        raise RuntimeError(f'{label}: overlay proof has no view')
    if require_inputs and not proof.get('inputs'):
        raise RuntimeError(f'{label} {mode}: empty proof inputs')
    return seconds, text, proof


def prepare():
    WORK.mkdir()  # Refuse to reuse another run's generated state.
    (HOME / '.npm' / 'bin').mkdir(parents=True, exist_ok=True)
    npm = WORK / 'npm'
    (npm / 'src').mkdir(parents=True)
    (npm / 'tests').mkdir()
    (npm / 'package.json').write_text(json.dumps({
        'name': 'stoop-probe-jest', 'version': '1.0.0', 'private': True,
        'scripts': {'test': 'jest'}, 'devDependencies': {'jest': '29.7.0'}
    }, indent=2) + '\n')
    (npm / 'src' / 'sum.js').write_text('module.exports = (a, b) => a + b;\n')
    (npm / 'tests' / 'sum.test.js').write_text(
        "const sum = require('../src/sum');\ntest('adds inputs', () => expect(sum(19, 23)).toBe(42));\n")
    setup_env = ENV.copy()
    setup_env.pop('CARGO_NET_OFFLINE', None)
    command(['npm', 'install', '--package-lock-only', '--ignore-scripts', '--no-audit', '--no-fund'],
            npm, EVIDENCE / 'logs' / 'setup-npm-lock.log', env=setup_env)
    command(['npm', 'ci', '--no-audit', '--no-fund'], npm,
            EVIDENCE / 'logs' / 'setup-npm-cache.log', env=setup_env)
    shutil.rmtree(npm / 'node_modules')

    # Use the exact project generator and pinned pytest from the repository's trial.
    trial_path = ROOT / '.github/pytest-trial/driver.py'
    trial_ast = ast.parse(trial_path.read_text(), filename=str(trial_path))
    names = {'save', 'unit_path', 'project'}
    definitions = [node for node in trial_ast.body
                   if isinstance(node, ast.FunctionDef) and node.name in names]
    if {node.name for node in definitions} != names:
        raise RuntimeError('pytest trial generator definitions changed')
    trial = {'WORK': WORK, 'TESTS': 12, 'json': json}
    exec(compile(ast.Module(body=definitions, type_ignores=[]), str(trial_path), 'exec'), trial)
    pytest_root, _ = trial['project']('pytest', unit_env=False, units_enabled=False)

    make = WORK / 'make'
    (make / 'include').mkdir(parents=True)
    (make / 'include' / 'answer.h').write_text('#define ANSWER 42\n')
    (make / 'main.c').write_text('#include <stdio.h>\n#include "answer.h"\nint main(void) { printf("answer=%d\\n", ANSWER); return 0; }\n')
    (make / 'Makefile').write_text(
        'CC ?= cc\nCFLAGS += -Iinclude -MMD -MP\n'
        'all: build/demo\n'
        'build/demo: build/main.o\n\t$(CC) $^ -o $@\n'
        'build/main.o: main.c | build\n\t$(CC) $(CFLAGS) -c $< -o $@\n'
        'build:\n\tmkdir -p $@\n-include build/main.d\n')

    tree = WORK / 'walk'
    for i in range(200):
        directory = tree / f'd{i:03}'
        directory.mkdir(parents=True)
        for j in range(100):
            (directory / f'f{j:03}').write_bytes(f'{i:03}:{j:03}\n'.encode())
    return npm, pytest_root, make, tree


def clean_workload(name, paths):
    if name == 'cargo':
        command(['cargo', 'clean', '-p', 'stoop'], ROOT, EVIDENCE / 'logs' / 'cargo-clean.log')
    elif name == 'npm':
        shutil.rmtree(paths['npm'] / 'node_modules', ignore_errors=True)
    elif name == 'pytest':
        shutil.rmtree(paths['pytest'] / '.pytest_cache', ignore_errors=True)
    elif name == 'make':
        shutil.rmtree(paths['make'] / 'build', ignore_errors=True)


def check_workload(name, text):
    checks = {
        'cargo': r'Compiling stoop v',
        'npm': r'PASS\s+tests/sum\.test\.js',
        'pytest': r'36 passed',
        'make': r'answer=42',
        'walk': r'WALK_OK files=20000 bytes=160000',
    }
    if not re.search(checks[name], text):
        raise RuntimeError(f'{name}: workload completion marker {checks[name]!r} missing')


def main():
    EVIDENCE.mkdir(parents=True, exist_ok=True)
    result = {'sha': os.environ.get('GITHUB_SHA'), 'runner': platform.platform(),
              'machine': platform.machine(), 'measurements': {}, 'failures': []}
    try:
        npm, pytest_root, make, tree = prepare()
        roots = observed_roots()
        result['observed_roots'] = [str(p) for p in roots]
        print('OBSERVED_ROOTS ' + json.dumps(result['observed_roots']), flush=True)
        paths = {'npm': npm, 'pytest': pytest_root, 'make': make}
        workloads = {
            'cargo': (['cargo', 'build', '--locked', '--offline', '--bin', 'stoop'], ROOT, ROOT / 'src/main.rs'),
            'npm': (['bash', '-c', 'npm ci --offline --no-audit --no-fund && npm test -- --runInBand'], npm, npm / 'src/sum.js'),
            'pytest': ([sys.executable, '-m', 'pytest', '-q', '-s', 'tests'], pytest_root, pytest_root / 'src/common.py'),
            'make': (['bash', '-c', 'make && ./build/demo'], make, make / 'include/answer.h'),
            'walk': ([sys.executable, str(Path(__file__).resolve()), '--walk', str(tree)], ROOT, None),
        }
        for name, (argv, cwd, canary) in workloads.items():
            modes = ('native', 'overlay') if name == 'walk' else ('native', 'ptrace', 'overlay')
            row = {'seconds': {}, 'proofs': {}}
            result['measurements'][name] = row
            proofs = {}
            for mode in modes:
                try:
                    clean_workload(name, paths)
                    if mode == 'native':
                        seconds, text = command(argv, cwd, EVIDENCE / 'logs' / f'{name}-native.log')
                    else:
                        seconds, text, proof = run_observed(name, mode, argv, cwd)
                        proofs[mode] = proof
                        in_view = proof_inputs(proof, roots)
                        row['proofs'][mode] = {'tracer': proof['provenance']['tracer'],
                                               'total_inputs': len(proof['inputs']),
                                               'observed_root_inputs': len(in_view)}
                        if mode == 'ptrace' and canary and str(canary) not in in_view:
                            raise RuntimeError(f'{name}: ptrace proof is missing workload canary {canary}')
                    check_workload(name, text)
                    row['seconds'][mode] = round(seconds, 6)
                    print(f'MEASURE {name} {mode} seconds={seconds:.6f} proof={row["proofs"].get(mode, {})}', flush=True)
                except Exception as error:
                    failure = f'{name} {mode}: {error}'
                    result['failures'].append(failure)
                    print('FAIL ' + failure, flush=True)
            if 'ptrace' in proofs and 'overlay' in proofs:
                a = proof_inputs(proofs['ptrace'], roots)
                b = proof_inputs(proofs['overlay'], roots)
                missed, extra = sorted(a - b), sorted(b - a)
                row['differential'] = {'ptrace_count': len(a), 'overlay_count': len(b),
                                       'missed_count': len(missed), 'extra_count': len(extra),
                                       'missed': missed, 'extra': extra}
                print(f'DIFF {name} ptrace={len(a)} overlay={len(b)} missed={len(missed)} extra={len(extra)}', flush=True)
                for item in missed[:30]:
                    print('  MISSED ' + item, flush=True)
                for item in extra[:30]:
                    print('  EXTRA ' + item, flush=True)

        startup = {}
        result['measurements']['startup'] = startup
        for mode in ('ptrace', 'overlay'):
            samples = []
            for index in range(20):
                try:
                    seconds, _, _ = run_observed(f'startup-{index:02}', mode, ['/usr/bin/true'], ROOT,
                                                 require_inputs=False)
                    samples.append(seconds)
                except Exception as error:
                    failure = f'startup {mode} iteration {index}: {error}'
                    result['failures'].append(failure)
                    print('FAIL ' + failure, flush=True)
                    break
            if len(samples) == 20:
                ordered = sorted(samples)
                startup[mode] = {'samples_s': samples, 'median_s': statistics.median(samples),
                                 'p95_s': ordered[math.ceil(0.95 * len(ordered)) - 1]}
                print(f'STARTUP {mode} n=20 median_s={startup[mode]["median_s"]:.6f} '
                      f'p95_s={startup[mode]["p95_s"]:.6f}', flush=True)
    except Exception as error:
        result['failures'].append('setup: ' + str(error))
        print('FAIL setup: ' + str(error), flush=True)
    finally:
        (EVIDENCE / 'results.json').write_text(json.dumps(result, indent=2, sort_keys=True) + '\n')
    print(f'PROBE_RESULT failures={len(result["failures"])} evidence={EVIDENCE}', flush=True)
    if result['failures']:
        sys.exit(1)


if __name__ == '__main__':
    if len(sys.argv) > 1 and sys.argv[1] == '--walk':
        walk()
    else:
        main()
