import test from 'node:test';
import assert from 'node:assert/strict';
import {spawnSync} from 'node:child_process';
import {access, chmod, mkdir, mkdtemp, readFile, rm, writeFile} from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import {fileURLToPath} from 'node:url';
import {shellExitStatus} from '../src/lib/shim-core.js';

const actionDir = fileURLToPath(new URL('..', import.meta.url));
const shim = path.join(actionDir, 'src', 'shim.js');
const posix = path.join(actionDir, 'fallback', 'stoop');
const probe = path.join(actionDir, 'fixtures', 'argv-probe.cjs');
const windows = process.platform === 'win32';
const shims = [
  ['node', (args, options) => spawnSync(process.execPath, [shim, ...args], options)],
  ...(!windows ? [['posix', (args, options) => spawnSync(posix, args, options)]] : []),
];
let root;

test.before(async () => { root = await mkdtemp(path.join(os.tmpdir(), 'stoop-shim-test-')); });
test.after(async () => { await rm(root, {recursive: true, force: true}); });

function run(kind, args, env = {}) {
  const result = kind(args, {encoding: 'utf8', timeout: 5000, stdio: ['ignore', 'pipe', 'pipe'],
    env: {...process.env, STOOP_NO_RECORD: '1', STOOP_OFF: '', ...env}});
  assert.ifError(result.error);
  return result;
}

for (const [name, execute] of shims) {
  for (const verb of ['ci', 'check']) {
    test(`${name}: reserved ${verb} subcommands fail without running a ${verb} executable`, async () => {
      const bin = path.join(root, `${name}-${verb}-bin`);
      const marker = path.join(root, `${name}-${verb}-ran`);
      await mkdir(bin);
      if (!windows) {
        const file = path.join(bin, verb);
        await writeFile(file, `#!/bin/sh\nprintf ran > '${marker}'\n`);
        await chmod(file, 0o755);
      }
      const env = {PATH: `${bin}${path.delimiter}${process.env.PATH || ''}`};
      for (const args of [[verb, 'setup', '--check'], [verb], [verb, 'unknown'], [verb, 'run', 'test']]) {
        const result = run(execute, args, env);
        assert.equal(result.status, 1);
        assert.ok(result.stderr.includes(`stoop: cannot run ${verb}: stoop is not installed`));
        assert.equal(result.stdout, '');
        await assert.rejects(access(marker), {code: 'ENOENT'});
      }
      if (!windows) {
        const result = run(execute, ['run', '--', verb], env);
        assert.equal(result.status, 0, result.stderr);
        assert.equal(await readFile(marker, 'utf8'), 'ran');
      }
    });
  }

  test(`${name}: store verify and attest cannot succeed in fallback`, () => {
    for (const command of ['verify', 'attest']) assert.equal(run(execute, ['store', command]).status, 1, command);
    for (const command of ['ls', 'prune']) assert.equal(run(execute, ['store', command]).status, 0, command);
    assert.equal(run(execute, ['summary']).status, 0);
    const explain = run(execute, ['explain', process.execPath]);
    assert.equal(explain.status, 1);
    assert.match(explain.stdout, /stoop: would run:/);
  });

  test(`${name}: only double-dash words are skipped as options`, async () => {
    const canary = path.join(root, `${name}-wrong-command`);
    const result = run(execute, ['run', '-v', process.execPath, '-e', `require('fs').writeFileSync(${JSON.stringify(canary)},'wrong')`]);
    assert.equal(result.status, 127, 'a single-dash word is the command');
    await assert.rejects(access(canary), {code: 'ENOENT'});
    const accepted = run(execute, ['run', '--key', 'my key', '--future-option', '--', process.execPath, probe, 'one', '-v']);
    assert.equal(accepted.status, 0, accepted.stderr);
    assert.deepEqual(JSON.parse(accepted.stdout).argv, ['one', '-v']);
  });

  test(`${name}: all value options and unknown double-dash options are skipped`, () => {
    const names = ['--key', '--root', '--store', '--restore', '--outputs-store', '--grace', '--env',
      '--ignore', '--ignore-env', '--env-mention-ignore', '--max-age', '--observer', '--probe', '--sync', '--status-fd'];
    const options = names.flatMap((option) => [option, 'ignored value']);
    const result = run(execute, ['run', ...options, '--allow-network', '--future-option', '--',
      process.execPath, probe, 'reached']);
    assert.equal(result.status, 0, result.stderr);
    assert.deepEqual(JSON.parse(result.stdout).argv, ['reached']);
  });

  test(`${name}: sh forwards its script arguments`, async () => {
    const script = path.join(root, `${name}-script.sh`);
    await writeFile(script, '#!/bin/sh\nprintf \"%s\\\\n\" \"$1\"\n');
    const result = run(execute, ['sh', '--key', 'example', '--', script, 'a b']);
    assert.equal(result.status, 0, result.stderr);
    assert.equal(result.stdout, 'a b\n');
  });

  test(`${name}: sh treats option-shaped script names as operands`, async () => {
    for (const script of ['-x', '-c']) {
      await writeFile(path.join(root, script), '#!/bin/sh\nprintf \"<%s>\\\\n\" \"$@\"\n');
      const result = execute(['sh', script, 'one', 'two words'], {
        cwd: root, encoding: 'utf8', timeout: 5000, stdio: ['ignore', 'pipe', 'pipe'],
        env: {...process.env, STOOP_NO_RECORD: '1', STOOP_OFF: ''},
      });
      assert.ifError(result.error);
      assert.equal(result.status, 0, result.stderr);
      assert.equal(result.stdout, '<one>\n<two words>\n');
    }
  });

  test(`${name}: command exit and marker honor recording switches`, async () => {
    const temp = path.join(root, name);
    const marker = path.join(temp, 'stoop', 'shim-failed');
    const invoke = (overrides) => run(execute, ['run', '--', process.execPath, '-e', 'process.exit(7)'],
      {RUNNER_TEMP: temp, STOOP_NO_RECORD: '', STOOP_OFF: '', ...overrides});
    assert.equal(invoke({STOOP_NO_RECORD: '\u0085FALSE\u0085'}).status, 7);
    assert.equal(await readFile(marker, 'utf8'), '');
    await rm(marker);
    assert.equal(invoke({STOOP_NO_RECORD: '1'}).status, 7);
    await assert.rejects(access(marker), {code: 'ENOENT'});
    assert.equal(invoke({STOOP_OFF: '1'}).status, 7);
    await assert.rejects(access(marker), {code: 'ENOENT'});
    assert.equal(run(execute, ['run', '--', process.execPath, '-e', 'process.exit(0)'],
      {RUNNER_TEMP: temp, STOOP_NO_RECORD: '', STOOP_OFF: ''}).status, 0);
    await assert.rejects(access(marker), {code: 'ENOENT'}, 'successful commands must not write a failure marker');
    assert.equal(run(execute, ['run']).status, 2);
    assert.equal(run(execute, ['sh']).status, 2);
    assert.equal(run(execute, []).status, 0);
  });
}

test('Node shim forwards arguments and full status to native commands', () => {
  const args = ['', 'value with spaces', 'a&b', '"quote"', "it's", '%PATH%', '!x!', '^', 'tail\\'];
  const result = run(shims[0][1], ['run', '--', process.execPath, probe, ...args]);
  assert.equal(result.status, 0, result.stderr);
  assert.deepEqual(JSON.parse(result.stdout).argv, args);
  const failed = run(shims[0][1], ['run', '--', process.execPath, '-e', 'process.exit(256)']);
  assert.equal(failed.status, windows ? 256 : 0);
});

test('Windows bash keeps nonzero statuses that would truncate to zero', () => {
  const messages = [];
  const original = console.error;
  console.error = (message) => messages.push(message);
  try {
    for (const [status, bash, platform, expected] of [
      [0, true, 'win32', 0], [7, true, 'win32', 7], [256, true, 'win32', 1],
      [257, true, 'win32', 257], [512, true, 'win32', 1], [256, false, 'win32', 256],
      [256, true, 'linux', 256], [256, true, 'darwin', 256],
    ]) {
      assert.equal(shellExitStatus(status, bash, platform), expected, `status ${status}, bash ${bash}, ${platform}`);
    }
  } finally {
    console.error = original;
  }
  assert.deepEqual(messages, [
    'stoop: the command exited 256, which bash would report as 0; exiting 1',
    'stoop: the command exited 512, which bash would report as 0; exiting 1',
  ]);
});

test('Node shim restores startup variables only for the child', async () => {
  const hook = path.join(root, 'load-hook.cjs');
  const count = path.join(root, 'load-count');
  await writeFile(hook, `require('fs').appendFileSync(${JSON.stringify(count)}, 'x')`);
  const hookOption = hook.split(path.sep).join('/');
  const result = run(shims[0][1], ['run', '--', process.execPath, probe],
    {STOOP_SHIM_NODE_OPTIONS: `--require="${hookOption}"`, STOOP_SHIM_BASH: '1', NODE_OPTIONS: ''});
  assert.equal(result.status, 0, result.stderr);
  assert.equal(await readFile(count, 'utf8'), 'x', 'hook must run only in the child');
  assert.equal(JSON.parse(result.stdout).helper, null);
  assert.equal(JSON.parse(result.stdout).bashHelper, null, 'the Bash status switch must not reach the command');
});

test('Windows batch children receive exact arguments and reject line breaks', {skip: !windows}, async () => {
  const forward = path.join(actionDir, 'fixtures', 'forward-argv.cmd');
  const canary = path.join(root, 'batch-injection');
  const args = ['', 'a b', '"quoted"', '%PATH%', '!x!', '^', '&|<>', 'trailing\\'];
  const env = {STOOP_TEST_NODE: process.execPath, STOOP_TEST_PROBE: probe};
  const result = run(shims[0][1], ['run', '--', forward, ...args], env);
  assert.equal(result.status, 0, result.stderr);
  assert.deepEqual(JSON.parse(result.stdout).argv, args);
  const refused = run(shims[0][1], ['run', '--', forward, `ok\r\necho injected>${canary}`], env);
  assert.equal(refused.status, 127);
  await assert.rejects(access(canary), {code: 'ENOENT'});
});
