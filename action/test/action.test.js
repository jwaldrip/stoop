import test from 'node:test';
import assert from 'node:assert/strict';
import {execFile as execFileCallback} from 'node:child_process';
import {access, chmod, lstat, mkdir, mkdtemp, readdir, readFile, rm, symlink, truncate, writeFile} from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import {promisify} from 'node:util';
import {fileURLToPath} from 'node:url';
import {setup} from '../src/main.js';
import {finish} from '../src/post.js';
import {pax, tarArchive} from '../fixtures/tar-fixture.mjs';
import {archiveFor} from '../fixtures/cache-plant/index.mjs';
import {CacheUnavailable} from '../src/lib/cache-backend.js';
import {unpack} from '../src/lib/unpack.js';
import {resolveRole} from '../src/lib/role.js';
import {fingerprint} from '../src/lib/store.js';
import {runBinary} from '../src/lib/install.js';
import {bundleDirectory, bundleKey} from '../src/lib/outputs-relay.js';
import {runShim} from '../src/lib/shim-core.js';

const execFile = promisify(execFileCallback);
const actionDir = fileURLToPath(new URL('..', import.meta.url));
const stub = path.join(actionDir, 'fixtures', 'stoop-stub.cjs');
let root, launcher;

function coreFixture() {
  const core = {warnings: [], notices: [], vars: {}, paths: [], state: {}};
  core.warning = (message) => core.warnings.push(message);
  core.notice = (message) => core.notices.push(message);
  core.exportVariable = (name, value) => { core.vars[name] = value; };
  core.addPath = (dir) => core.paths.push(dir);
  core.saveState = (name, value) => { core.state[name] = value; };
  core.getState = (name) => core.state[name] ?? '';
  return core;
}
function cacheFixture(restore) {
  return {
    restores: [], saves: [],
    async resolve(keys, paths) {
      this.restores.push({paths, keys});
      return restore ? restore(paths, keys) : null;
    },
    async download(location, file, limits) {
      if (typeof location === 'function') return location(file, limits);
      await writeFile(file, location);
    },
    async save(paths, key) {
      this.saves.push({paths, key});
      return 1;
    },
  };
}
async function context(overrides = {}, tempRoot = root) {
  const temp = await mkdtemp(path.join(tempRoot, 'run-'));
  const workspace = path.join(temp, 'workspace');
  await mkdir(workspace);
  const env = {...process.env};
  for (const key of Object.keys(env)) {
    if (/^(STOOP_|STUB_|ACTIONS_|GITHUB_|RUNNER_|INPUT_|STATE_)/.test(key)) delete env[key];
  }
  Object.assign(env, {RUNNER_TEMP: temp, RUNNER_OS: process.platform === 'win32' ? 'Windows' : 'Linux',
    RUNNER_ARCH: 'X64', GITHUB_EVENT_NAME: 'push', GITHUB_REF: 'refs/heads/main',
    GITHUB_RUN_ATTEMPT: '1', GITHUB_RUN_ID: '123', GITHUB_JOB: 'test', GITHUB_WORKSPACE: workspace, ...overrides});
  return {env, coreApi: coreFixture(), cacheApi: cacheFixture(), actionDir, inputMode: '', inputScope: 'test', binary: launcher,
    payload: {repository: {default_branch: 'main'}}};
}
async function capture(f) {
  const original = console.log;
  const lines = [];
  console.log = (...args) => lines.push(args.join(' '));
  try { await f(); } finally { console.log = original; }
  return lines;
}

function deferred() {
  let resolve;
  const promise = new Promise((done) => { resolve = done; });
  return {promise, resolve};
}

function controlledRestoreDeadline(t) {
  const timeoutMs = 1234567;
  const realSetTimeout = globalThis.setTimeout;
  const realClearTimeout = globalThis.clearTimeout;
  const handle = {};
  let callback;
  t.mock.method(globalThis, 'setTimeout', (fn, ms, ...args) => {
    if (ms !== timeoutMs) return realSetTimeout(fn, ms, ...args);
    assert.equal(callback, undefined, 'one restore deadline is scheduled');
    callback = () => fn(...args);
    return handle;
  });
  t.mock.method(globalThis, 'clearTimeout', (timer) => {
    if (timer === handle) callback = undefined;
    else realClearTimeout(timer);
  });
  return {
    timeoutMs,
    get pending() { return callback !== undefined; },
    expire() {
      assert.equal(typeof callback, 'function', 'restore deadline is pending');
      const fire = callback;
      callback = undefined;
      fire();
    },
  };
}

async function reachedBeforeSetup(stage, setupPromise, label) {
  await Promise.race([
    stage,
    setupPromise.then(() => { throw new Error(`${label} was not reached before setup completed`); }),
  ]);
}

test.before(async () => {
  root = await mkdtemp(path.join(os.tmpdir(), 'stoop-action-tests-'));
  launcher = path.join(root, process.platform === 'win32' ? 'stub.cmd' : 'stub');
  const source = process.platform === 'win32'
    ? `@echo off\r\n"${process.execPath}" "${stub}" %*\r\nexit /b %errorlevel%\r\n`
    : `#!/bin/sh\nexec '${process.execPath}' '${stub}' "$@"\n`;
  await writeFile(launcher, source);
  await chmod(launcher, 0o755);
});
test.after(async () => { await rm(root, {recursive: true, force: true}); });

test('setup secures the job directory before installation', {skip: process.platform === 'win32'}, async () => {
  for (const existing of [false, true]) {
    const ctx = await context();
    const base = path.join(ctx.env.RUNNER_TEMP, 'stoop');
    if (existing) {
      await mkdir(base, {mode: 0o755});
      await chmod(base, 0o755);
    }
    await setup(ctx);
    assert.equal((await lstat(base)).mode & 0o777, 0o700);
  }
});

test('setup refuses a symlinked job directory', {skip: process.platform === 'win32'}, async () => {
  const ctx = await context();
  const target = path.join(ctx.env.RUNNER_TEMP, 'other');
  await mkdir(target);
  await symlink(target, path.join(ctx.env.RUNNER_TEMP, 'stoop'));
  await assert.rejects(setup(ctx), /not owned by the runner/);
});

test('Windows cmd binaries handle spaces and shell metacharacters in paths', {skip: process.platform !== 'win32'}, async () => {
  const ctx = await context();
  const directory = path.join(ctx.env.RUNNER_TEMP, 'launcher with spaces & marks');
  await mkdir(directory);
  ctx.binary = path.join(directory, 'stoop stub.cmd');
  await writeFile(ctx.binary, `@echo off\r\n"${process.execPath}" "${stub}" %*\r\nexit /b %errorlevel%\r\n`);
  const state = await setup(ctx);
  assert.equal(state.shim, false);
  assert.equal(state.version, '0.4.0-test');
  const staged = path.join(directory, 'store with spaces & marks');
  await mkdir(staged);
  await writeFile(path.join(staged, 'proof'), 'cached');
  const probe = path.join(directory, 'verify.json');
  const env = {...ctx.env, STUB_VERIFY_PROBE: probe, STUB_FINAL_STORE: state.store};
  await runBinary(state.file, ['store', 'verify', '--store', staged], {env, timeout: 30000, windowsHide: true});
  const observed = JSON.parse(await readFile(probe, 'utf8'));
  assert.equal(observed.stagedStore, staged);
  assert.equal(observed.stagedContents, 'cached');
});

test('Windows shim preserves failure status and honors the no-record switch', {skip: process.platform !== 'win32'}, async () => {
  const ctx = await context();
  ctx.binary = '';
  const state = await setup(ctx);
  const command = path.join(ctx.env.RUNNER_TEMP, 'stoop', 'bin', 'stoop.cmd');
  const marker = path.join(ctx.env.RUNNER_TEMP, 'stoop', 'shim-failed');
  assert.equal(state.shim, true);
  for (const [noRecord, expected] of [['', true], ['1', false]]) {
    await rm(marker, {force: true});
    const env = {...ctx.env, STOOP_NO_RECORD: noRecord};
    await assert.rejects(runBinary(command, ['run', '--', 'cmd.exe', '/d', '/c', 'exit', '7'],
      {env, timeout: 30000, windowsHide: true}), (error) => error.code === 7);
    assert.equal(await access(marker).then(() => true, () => false), expected);
  }
});


test('setup exports explicit matrix and identity names without rounding or leaking values', async () => {
  const ctx = await context({STOOP_MATRIX: '"old"', STOOP_IDENTITY_ENV: 'OLD'});
  ctx.inputMatrix = ' { "leg" : { "id" : "4/5" }, "large" : 9007199254740993 } ';
  ctx.inputIdentityEnv = ' ZETA\nALPHA\nZETA\n';
  const lines = await capture(() => setup(ctx));
  assert.equal(ctx.coreApi.vars.STOOP_MATRIX, '{"leg":{"id":"4/5"},"large":9007199254740993}');
  assert.equal(ctx.env.STOOP_MATRIX, ctx.coreApi.vars.STOOP_MATRIX);
  assert.equal(ctx.coreApi.vars.STOOP_IDENTITY_ENV, 'ALPHA\nZETA');
  assert.equal(ctx.env.STOOP_IDENTITY_ENV, 'ALPHA\nZETA');
  assert.ok(!lines.join('\n').includes('9007199254740993'));

  const shard = await context();
  shard.inputMatrix = '"shard 1 of 5"';
  await setup(shard);
  assert.equal(shard.coreApi.vars.STOOP_MATRIX, '"shard 1 of 5"');
});

test('setup leaves existing identity environment alone when inputs are absent', async () => {
  const ctx = await context({STOOP_MATRIX: '{"existing":1}', STOOP_IDENTITY_ENV: 'EXISTING'});
  ctx.inputMatrix = '';
  ctx.inputIdentityEnv = '';
  await setup(ctx);
  assert.equal(ctx.env.STOOP_MATRIX, '{"existing":1}');
  assert.equal(ctx.env.STOOP_IDENTITY_ENV, 'EXISTING');
  assert.equal(ctx.coreApi.vars.STOOP_MATRIX, undefined);
  assert.equal(ctx.coreApi.vars.STOOP_IDENTITY_ENV, undefined);
});

test('invalid or empty explicit identities force plain execution without logging input', async () => {
  for (const [field, input] of [
    ['inputMatrix', '{"private":'], ['inputMatrix', 'null'], ['inputMatrix', '{}'],
    ['inputMatrix', '[]'], ['inputMatrix', '""'], ['inputMatrix', '"  "'], ['inputMatrix', '1e400'], ['inputMatrix', '   '],
    ['inputIdentityEnv', '  \n '],
    ['inputIdentityEnv', 'BAD-NAME'], ['inputIdentityEnv', 'GITHUB_JOB'],
    ['inputIdentityEnv', 'ACTIONS_RUNTIME_URL'], ['inputIdentityEnv', 'CI_RUN_ID'],
    ['inputIdentityEnv', 'stoop_matrix'], ['inputIdentityEnv', 'CI'],
  ]) {
    const ctx = await context({STOOP_MATRIX: '"existing"', STOOP_IDENTITY_ENV: 'EXISTING'});
    ctx[field] = input;
    const lines = await capture(() => setup(ctx));
    assert.equal(ctx.coreApi.vars.STOOP_OFF, '1');
    assert.equal(ctx.coreApi.vars.STOOP_MATRIX, undefined);
    assert.equal(ctx.coreApi.vars.STOOP_IDENTITY_ENV, undefined);
    assert.equal(ctx.env.STOOP_MATRIX, '"existing"');
    assert.ok(ctx.coreApi.warnings.some((warning) => warning.includes('identity')));
    assert.ok(![...lines, ...ctx.coreApi.warnings].join('\n').includes(input.trim() || '\0'));
  }
});

test('both shims forward an always command with an explicit key', {skip: process.platform === 'win32'}, async () => {
  const ctx = await context();
  const fallback = path.join(actionDir, 'fallback', 'stoop');
  const marker = path.join(ctx.env.RUNNER_TEMP, 'always-command');
  const code = "require('node:fs').appendFileSync(process.argv[1], 'x')";
  const args = ['run', '--always', '--key', 'k', '--', process.execPath, '-e', code, marker];
  assert.equal(runShim(args, ctx.env), 0);
  await execFile(fallback, args, {env: ctx.env});
  assert.equal(await readFile(marker, 'utf8'), 'xx');
});
 
test('both shims consume identity-env values and leave CI planning to run all work', {skip: process.platform === 'win32'}, async () => {
  const ctx = await context();
  const fallback = path.join(actionDir, 'fallback', 'stoop');
  const marker = path.join(ctx.env.RUNNER_TEMP, 'shim-command');
  const code = `require('node:fs').writeFileSync(${JSON.stringify(marker)}, 'ran')`;
  assert.equal(runShim(['run', '--identity-env', 'SHARD', '--', process.execPath, '-e', code], ctx.env), 0);
  assert.equal(await readFile(marker, 'utf8'), 'ran');
  await rm(marker);
  await execFile(fallback, ['run', '--identity-env', 'SHARD', '--', process.execPath, '-e', code], {env: ctx.env});
  assert.equal(await readFile(marker, 'utf8'), 'ran');
  await rm(marker);
  assert.equal(runShim(['run', '--', process.execPath, '-e', code], ctx.env), 0);
  assert.equal(await readFile(marker, 'utf8'), 'ran');
  await rm(marker);
  await execFile(fallback, ['run', '--', process.execPath, '-e', code], {env: ctx.env});
  assert.equal(await readFile(marker, 'utf8'), 'ran');
  assert.equal(runShim(['plan', '--ci'], ctx.env), 0);
  const plan = await execFile(fallback, ['plan', '--ci'], {env: ctx.env});
  assert.equal(plan.stdout, '');
  assert.match(plan.stderr, /running all work/);
});

test('exports the required environment for each mode and role', async () => {
  for (const mode of ['on', 'off', 'shadow', 'test=shadow', 'on,other=shadow']) {
    for (const [event, cacheMode, expectedRole] of [['push', undefined, 'record'], ['pull_request', undefined, 'record'],
      ['pull_request', 'read', 'check'], ['push', 'none', 'check'], ['schedule', undefined, 'record']]) {
      const ctx = await context({GITHUB_EVENT_NAME: event, ACTIONS_CACHE_MODE: cacheMode});
      ctx.inputMode = mode;
      const state = await setup(ctx);
      assert.equal(state.role, expectedRole);
      assert.equal(ctx.coreApi.vars.STOOP_STORE, path.join(ctx.env.RUNNER_TEMP, 'stoop', 'store'));
      assert.equal(ctx.coreApi.vars.STOOP_LEARN_VOLATILE, '0');
      assert.equal(ctx.coreApi.vars.STOOP_NO_RECORD, expectedRole === 'check' ? '1' : undefined);
      const off = mode !== 'on';
      assert.equal(state.mode, off ? 'off' : 'on');
      assert.equal(ctx.coreApi.vars.STOOP_SHADOW, undefined);
      assert.equal(ctx.coreApi.vars.STOOP_OFF, off ? '1' : undefined);
      assert.equal(ctx.coreApi.vars.STOOP_FULL, undefined);
      assert.equal(ctx.coreApi.vars.STOOP_DROP_ON_FAILURE, undefined);
      assert.equal(ctx.coreApi.vars.STOOP_STORE_STATE, off || cacheMode === 'none' ? 'none' : 'cold');
      assert.equal(ctx.coreApi.warnings.some((warning) => warning.includes('invalid mode')), mode.includes('shadow'));
      if (off) assert.equal(state.shim, true);
      assert.deepEqual(ctx.coreApi.paths, [path.join(ctx.env.RUNNER_TEMP, 'stoop', 'bin')]);
    }
  }
});

test('removed modes run the command through the off shim', {skip: process.platform === 'win32'}, async () => {
  for (const mode of ['shadow', 'test=shadow', 'on,other=shadow']) {
    const ctx = await context();
    ctx.inputMode = mode;
    const state = await setup(ctx);
    const marker = path.join(ctx.env.RUNNER_TEMP, 'ran');
    await execFile(state.file, ['run', '--', process.execPath, '-e',
      "require('node:fs').writeFileSync(process.argv[1], 'ran')", marker], {env: ctx.env});
    assert.equal(await readFile(marker, 'utf8'), 'ran', mode);
    assert.equal(state.mode, 'off', mode);
    assert.equal(ctx.cacheApi.restores.length, 0, mode);
    assert.ok(ctx.coreApi.warnings.some((warning) => warning.includes('invalid mode')), mode);
  }
});

test('the outputs relay is started and exported only for a job that can read the cache', {skip: process.platform === 'win32' && 'the relay is not started on Windows'}, async () => {
  const started = [];
  const start = async (options) => {
    started.push(options);
    const dir = path.join(options.base, 'relay');
    return {pid: 2 ** 22 + started.length, socket: path.join(dir, 'relay.sock'), dir};
  };
  for (const [overrides, mode, served] of [[{}, 'on', true], [{}, 'shadow', false], [{ACTIONS_CACHE_MODE: 'read'}, 'on', true],
    [{ACTIONS_CACHE_MODE: 'write-only'}, 'on', false], [{ACTIONS_CACHE_MODE: 'none'}, 'on', false],
    [{}, 'off', false], [{RUNNER_OS: 'Windows'}, 'on', false]]) {
    started.length = 0;
    const ctx = await context(overrides);
    Object.assign(ctx, {inputMode: mode, outputsRelay: true, startRelay: start});
    const state = await setup(ctx);
    const label = `${JSON.stringify(overrides)} ${mode}`;
    assert.equal(started.length, served ? 1 : 0, label);
    assert.equal(state.relay?.socket, served ? path.join(ctx.env.RUNNER_TEMP, 'stoop', 'relay', 'relay.sock') : undefined, label);
    assert.equal(ctx.coreApi.vars.STOOP_OUTPUTS_RELAY, state.relay?.socket, label);
    if (served) {
      assert.equal(started[0].workspace, ctx.env.GITHUB_WORKSPACE);
      assert.equal(started[0].script, path.join(actionDir, 'dist', 'relay.cjs'));
      assert.equal(JSON.parse(ctx.coreApi.state.stoop).relay.socket, state.relay.socket, 'the post step is told where it is');
    }
  }
  // Without the opt-in, nothing starts: the unit tests above and every caller that does not ask are unchanged.
  started.length = 0;
  const quiet = await context();
  quiet.startRelay = start;
  await setup(quiet);
  assert.equal(started.length, 0);
  assert.equal(quiet.coreApi.vars.STOOP_OUTPUTS_RELAY, undefined);
});

test('a relay that cannot start, or a runner without a cache service, leaves the job running without one', {skip: process.platform === 'win32' && 'the relay is not started on Windows'}, async () => {
  const ctx = await context();
  Object.assign(ctx, {outputsRelay: true, startRelay: async () => ({reason: 'the socket path is too long'})});
  let state;
  const lines = await capture(async () => { state = await setup(ctx); });
  assert.equal(state.relay, undefined);
  assert.equal(ctx.coreApi.vars.STOOP_OUTPUTS_RELAY, undefined);
  assert.ok(lines.some((line) => line.includes('no outputs relay (the socket path is too long)')), lines.join('\n'));
  assert.deepEqual(ctx.coreApi.warnings, []);
  const none = await context();
  let called = false;
  none.cacheApi.available = () => false;
  Object.assign(none, {outputsRelay: true, startRelay: async () => { called = true; return {reason: 'x'}; }});
  await setup(none);
  assert.equal(called, false);
});

test('the post step stops the relay it was told about and removes its directory, whatever else it does', async () => {
  const {spawn} = await import('node:child_process');
  const ctx = await context();
  const dir = await mkdtemp(path.join(ctx.env.RUNNER_TEMP, 'relay-'));
  const sleeper = spawn(process.execPath, ['-e', 'setInterval(() => {}, 1000)'], {detached: true, stdio: 'ignore'});
  sleeper.unref();
  const gone = new Promise((resolve) => sleeper.once('exit', resolve));
  await finish({env: ctx.env, coreApi: ctx.coreApi, cacheApi: ctx.cacheApi,
    state: {mode: 'off', relay: {pid: sleeper.pid, socket: path.join(dir, 'relay.sock'), dir}}});
  await gone;
  await assert.rejects(access(dir));
  assert.throws(() => process.kill(sleeper.pid, 0));
});

test('protected tree planning is exported only by explicit opt-in', async () => {
  for (const [input, expected] of [['', undefined], ['0', undefined], ['1', '1']]) {
    const ctx = await context();
    ctx.inputPlanProtectedFromGit = input;
    await setup(ctx);
    assert.equal(ctx.coreApi.vars.STOOP_PLAN_PROTECTED_FROM_GIT, expected);
  }
});

test('scope overrides and lookup timeout are applied; dtrace is ignored', async () => {
  for (const [scope, mode] of [['e1-a', 'off'], ['e1-b', 'on']]) {
    const ctx = await context({GITHUB_JOB: 'same-job'});
    ctx.inputScope = scope;
    ctx.inputMode = 'on, e1-a=off';
    const state = await setup(ctx);
    assert.equal(state.mode, mode);
    assert.equal(ctx.coreApi.vars.STOOP_SCOPE, scope);
    assert.equal(ctx.coreApi.vars.STOOP_OFF, mode === 'off' ? '1' : undefined);
  }
  for (const [osName, dtrace] of [['macOS', 'list'], ['macOS', 'raw'], ['Linux', 'off'], ['Linux', 'raw'], ['Windows', 'unknown']]) {
    const ctx = await context({RUNNER_OS: osName});
    ctx.inputLookupTimeout = '30';
    ctx.inputDtrace = dtrace;
    const state = await setup(ctx);
    assert.equal(state.mode, 'on');
    assert.equal(ctx.coreApi.vars.STOOP_LOOKUP_TIMEOUT, '30s');
    assert.equal(ctx.coreApi.vars.STOOP_DTRACE_DIAGNOSTIC, undefined);
    assert.deepEqual(ctx.coreApi.notices, dtrace === 'off' ? [] : ['stoop: the dtrace input is ignored']);
  }
  for (const [field, value] of [['inputLookupTimeout', '0'], ['inputLookupTimeout', '301'],
    ['inputLookupTimeout', '1.5'], ['inputLookupTimeout', '1s']]) {
    const ctx = await context({RUNNER_OS: 'Linux'});
    ctx[field] = value;
    const state = await setup(ctx);
    assert.equal(state.mode, 'off', `${field}=${value}`);
    assert.ok(ctx.coreApi.warnings.length, `${field}=${value} warns`);
  }
});

test('recorded scope restores across jobs and isolates other scopes', async () => {
  const record = await context({GITHUB_JOB: 'record'});
  record.inputScope = 'e1-a';
  const recorded = await setup(record);
  await mkdir(recorded.store, {recursive: true});
  await writeFile(path.join(recorded.store, 'proof'), 'recorded');
  await finish({...record, state: recorded});
  assert.equal(record.cacheApi.saves[0].key, `stoop-0.4.0-test-${record.env.RUNNER_OS}-X64-e1-a.123-1`);

  for (const [scope, expected] of [['e1-a', 'verified'], ['e1-b', 'cold']]) {
    const check = await context({GITHUB_EVENT_NAME: 'merge_group', ACTIONS_CACHE_MODE: 'read', GITHUB_JOB: 'another-job'});
    check.inputScope = scope;
    const store = path.join(check.env.RUNNER_TEMP, 'stoop', 'store');
    const prefix = path.relative(check.env.GITHUB_WORKSPACE, store).split(path.sep).join('/');
    check.cacheApi = cacheFixture(async (_paths, keys) => keys.prefix === recorded.prefix
      ? {key: record.cacheApi.saves[0].key, location: tarArchive([{name: `${prefix}/proof`, data: 'recorded'}])}
      : null);
    const checked = await setup(check);
    assert.equal(checked.role, 'check');
    assert.equal(checked.storeState, expected, scope);
  }
});

test('the record post step prunes local outputs, the check post does not', async () => {
  for (const [event, cacheMode, expected] of [['push', undefined, true], ['pull_request', undefined, true], ['pull_request', 'read', false]]) {
    const ctx = await context({GITHUB_EVENT_NAME: event, ACTIONS_CACHE_MODE: cacheMode});
    ctx.env.STUB_LOG = path.join(ctx.env.RUNNER_TEMP, 'commands.log');
    const state = await setup(ctx);
    await finish({...ctx, state});
    const commands = (await readFile(ctx.env.STUB_LOG, 'utf8')).trim().split('\n').map(JSON.parse);
    assert.equal(commands.some((args) => args[0] === 'prune' && args[1] === '--outputs'), expected);
  }
});

test('binary version labels the key and status after sanitization', async () => {
  const ctx = await context({STUB_VERSION: 'stoop 0.4.0+commit/abc'});
  let state;
  const lines = await capture(async () => { state = await setup(ctx); });
  assert.equal(state.shim, false);
  assert.equal(state.version, '0.4.0_commit_abc');
  assert.match(state.key, /^stoop-0\.4\.0_commit_abc-/);
  assert.match(lines[0], /^stoop: 0\.4\.0_commit_abc \(/);
  assert.equal(ctx.cacheApi.restores[0].keys.key, state.key);
});

test('unrunnable or malformed binary installs the shim', async () => {
  for (const override of [{STUB_VERSION_FAIL: '1'}, {STUB_VERSION: 'not stoop'}, {STUB_VERSION: 'other 0.4'}]) {
    const ctx = await context(override);
    const state = await setup(ctx);
    assert.equal(state.shim, true);
    assert.ok(ctx.coreApi.warnings.some((warning) => warning.includes('not installed')));
  }
});

test('null version without binary warns to pin a release', async () => {
  const ctx = await context();
  ctx.binary = '';
  const state = await setup(ctx);
  assert.equal(state.shim, true);
  assert.equal(ctx.coreApi.vars.STOOP_DROP_ON_FAILURE, undefined);
  assert.ok(ctx.coreApi.warnings.some((warning) => warning.includes('pin a release')));
});

test('record restores a hit; check verifies or discards a hit', async () => {
  for (const [cacheMode, verifyCode, expected, remains] of [
    [undefined, '1', 'restored', true], ['read', '0', 'verified', true],
    ['read', '1', 'untrusted', false],
  ]) {
    const event = cacheMode === 'read' ? 'pull_request' : 'push';
    const ctx = await context({GITHUB_EVENT_NAME: event, ACTIONS_CACHE_MODE: cacheMode, STUB_VERIFY_CODE: verifyCode});
    ctx.env.STUB_FINAL_STORE = path.join(ctx.env.RUNNER_TEMP, 'stoop', 'store');
    ctx.env.STUB_VERIFY_PROBE = path.join(ctx.env.RUNNER_TEMP, 'verify.json');
    const prefix = path.relative(ctx.env.GITHUB_WORKSPACE, ctx.env.STUB_FINAL_STORE).split(path.sep).join('/');
    const archive = tarArchive([{name: prefix + '/', type: '5'}, {name: prefix + '/proof', data: 'cached'}]);
    ctx.cacheApi = cacheFixture(async (_paths, keys) => ({key: keys.key, location: archive}));
    const state = await setup(ctx);
    if (cacheMode === 'read') {
      const probe = JSON.parse(await readFile(ctx.env.STUB_VERIFY_PROBE, 'utf8'));
      assert.equal(probe.finalExists, false);
      assert.equal(probe.stagedContents, 'cached');
      assert.notEqual(probe.stagedStore, state.store);
    }
    assert.equal(state.storeState, expected);
    assert.equal(ctx.coreApi.vars.STOOP_STORE_STATE, expected);
    const proof = await readFile(path.join(state.store, 'proof'), 'utf8').catch(() => null);
    assert.equal(proof === 'cached', remains);
  }
});

test('download failure removes partial contents and leaves the job cold', async () => {
  const ctx = await context();
  ctx.cacheApi = cacheFixture(async (_paths, keys) => ({key: keys.key, location: async (file) => {
    await writeFile(file, 'partial');
    throw new Error('cache unavailable');
  }}));
  const state = await setup(ctx);
  assert.equal(state.storeState, 'cold');
  await assert.rejects(readFile(path.join(state.store, 'partial')));
  assert.ok(ctx.coreApi.warnings.some((line) => line.includes('cache restore failed')));
});

test('post saves changed record stores only when cache writes are allowed', async () => {
  for (const [event, cacheMode, changed, expected] of [
    ['push', 'write', true, 1], ['push', undefined, true, 1],
    ['pull_request', 'write', true, 1], ['pull_request', 'read', true, 0], ['push', 'read', true, 0],
    ['push', 'write', false, 0], ['push', 'none', true, 0],
  ]) {
    const ctx = await context({GITHUB_EVENT_NAME: event, ACTIONS_CACHE_MODE: cacheMode});
    const state = await setup(ctx);
    if (changed) {
      await mkdir(state.store, {recursive: true});
      await writeFile(path.join(state.store, 'proof'), 'changed');
    }
    await finish({...ctx, state});
    assert.equal(ctx.cacheApi.saves.length, expected, `${event} ${cacheMode} changed=${changed}`);
  }
});

test('post replaces an oversized store with a cached cold store even when unchanged', async () => {
  for (const [cacheMode, pruneFails] of [['write', false], [undefined, false], ['write', true]]) {
    const ctx = await context({ACTIONS_CACHE_MODE: cacheMode, ACTIONS_ID_TOKEN_REQUEST_URL: 'https://oidc.example',
      STUB_LOCAL_PRUNE_FAIL: pruneFails ? '1' : ''});
    ctx.env.STUB_LOG = path.join(ctx.env.RUNNER_TEMP, 'commands.log');
    const state = await setup(ctx);
    await mkdir(path.join(state.store, 'nested'), {recursive: true});
    const large = path.join(state.store, 'nested', 'unknown');
    await writeFile(large, '');
    await truncate(large, 256 * 1024 * 1024);
    await writeFile(path.join(state.store, 'proof'), 'x');
    state.fingerprint = await fingerprint(state.store);
    ctx.cacheApi.save = async function(paths, key) {
      assert.deepEqual(await readdir(state.store), ['.gitignore']);
      assert.equal(await readFile(path.join(state.store, '.gitignore'), 'utf8'), '*\n');
      this.saves.push({paths, key});
      return 1;
    };
    await finish({...ctx, state});
    assert.deepEqual(await readdir(state.store), ['.gitignore']);
    assert.equal(ctx.cacheApi.saves.length, 1);
    assert.ok(ctx.coreApi.warnings.some((warning) => warning.includes('store exceeds 256M')));
    if (pruneFails) assert.ok(ctx.coreApi.warnings.some((warning) => warning.includes('stoop prune failed')));
    const commands = (await readFile(ctx.env.STUB_LOG, 'utf8')).trim().split('\n').map(JSON.parse);
    assert.ok(commands.some((args) => JSON.stringify(args) === JSON.stringify(['prune', '--local', '--max-age', '7d', '--max-size', '256M'])));
    assert.ok(!commands.some((args) => args[0] === 'store' && args[1] === 'attest'));
  }
});

test('post retains a store exactly at the limit but counts excluded local metrics', async () => {
  for (const metrics of [false, true]) {
    const ctx = await context();
    const state = await setup(ctx);
    const directory = path.join(state.store, metrics ? 'metrics' : 'proofs');
    await mkdir(directory, {recursive: true});
    const large = path.join(directory, 'large');
    await writeFile(large, '');
    await truncate(large, 256 * 1024 * 1024);
    if (metrics) await writeFile(path.join(state.store, 'proof'), 'x');
    await finish({...ctx, state});
    assert.equal(ctx.cacheApi.saves.length, 1);
    if (metrics) {
      assert.deepEqual(await readdir(state.store), ['.gitignore']);
    } else {
      assert.equal((await lstat(large)).size, 256 * 1024 * 1024);
      assert.ok(!ctx.coreApi.warnings.some((warning) => warning.includes('store exceeds')));
    }
  }
});

test('post replaces a store if the new attestation puts it over the limit', async () => {
  const ctx = await context({ACTIONS_ID_TOKEN_REQUEST_URL: 'https://oidc.example', STUB_ATTEST_SIZE: String(256 * 1024 * 1024)});
  const state = await setup(ctx);
  await mkdir(state.store, {recursive: true});
  await writeFile(path.join(state.store, 'proof'), 'x');
  await finish({...ctx, state});
  assert.equal(ctx.cacheApi.saves.length, 1);
  assert.deepEqual(await readdir(state.store), ['.gitignore']);
  assert.ok(ctx.coreApi.warnings.some((warning) => warning.includes('store exceeds 256M')));
});

test('post refuses to cache a store whose size cannot be bounded safely', {skip: process.platform === 'win32'}, async () => {
  const ctx = await context();
  const state = await setup(ctx);
  await mkdir(state.store, {recursive: true});
  await writeFile(path.join(state.store, 'proof'), 'changed');
  await symlink('proof', path.join(state.store, 'link'));
  await finish({...ctx, state});
  assert.equal(ctx.cacheApi.saves.length, 0);
  assert.ok(ctx.coreApi.warnings.some((warning) => warning.includes('unsupported entry')));
});

test('post refuses a metrics symlink instead of excluding it', {skip: process.platform === 'win32'}, async () => {
  const ctx = await context();
  const state = await setup(ctx);
  await mkdir(path.join(state.store, 'proofs'), {recursive: true});
  await writeFile(path.join(state.store, 'proofs', 'item'), 'proof');
  await symlink('proofs', path.join(state.store, 'metrics'));
  await finish({...ctx, state});
  assert.equal(ctx.cacheApi.saves.length, 0);
  assert.ok(ctx.coreApi.warnings.some((warning) => warning.includes('metrics entry is a symlink')));
});

test('restore falls back to a legacy cache version after a filtered-cache miss', async () => {
  const ctx = await context();
  const store = path.join(ctx.env.RUNNER_TEMP, 'stoop', 'store');
  const prefix = path.relative(ctx.env.GITHUB_WORKSPACE, store).split(path.sep).join('/');
  ctx.cacheApi = cacheFixture(async (paths, keys) => paths.length === 1 && paths[0] === store
    ? {key: keys.key, location: tarArchive([{name: `${prefix}/proof`, data: 'legacy'}])}
    : null);
  const state = await setup(ctx);
  assert.equal(ctx.cacheApi.restores.length, 2);
  assert.equal(state.storeState, 'restored');
  assert.equal(await readFile(path.join(state.store, 'proof'), 'utf8'), 'legacy');
});

test('post removes stale attestation when minting is unavailable', async () => {
  const ctx = await context();
  const state = await setup(ctx);
  await mkdir(state.store, {recursive: true});
  await writeFile(path.join(state.store, 'proof'), 'changed');
  await writeFile(path.join(state.store, 'attest-v1.json'), 'stale');
  await finish({...ctx, state});
  assert.equal(ctx.cacheApi.saves.length, 1);
  await assert.rejects(readFile(path.join(state.store, 'attest-v1.json')));
});

test('post mints a fresh attestation and reports failed record commands', async () => {
  const ctx = await context({ACTIONS_ID_TOKEN_REQUEST_URL: 'https://oidc.example', STUB_FAILED: '2'});
  const state = await setup(ctx);
  await mkdir(state.store, {recursive: true});
  await writeFile(path.join(state.store, 'proof'), 'changed');
  await finish({...ctx, state});
  assert.equal(await readFile(path.join(state.store, 'attest-v1.json'), 'utf8'), 'new attestation');
  assert.equal(ctx.cacheApi.saves.length, 1);
  assert.match(ctx.coreApi.notices[0], /^2 commands failed\. Stoop checks each command's inputs separately/);
});

test('attest and verify use the exact declared scope from the cache key', async () => {
  const record = await context({GITHUB_JOB: 'record-job', ACTIONS_ID_TOKEN_REQUEST_URL: 'https://oidc.example'});
  record.inputScope = 'shared-scope';
  record.env.STUB_LOG = path.join(record.env.RUNNER_TEMP, 'commands.log');
  const recorded = await setup(record);
  await mkdir(recorded.store, {recursive: true});
  await writeFile(path.join(recorded.store, 'proof'), 'changed');
  await finish({...record, state: recorded});
  const attest = (await readFile(record.env.STUB_LOG, 'utf8')).trim().split('\n').map(JSON.parse)
    .find((args) => args[0] === 'store' && args[1] === 'attest');
  assert.equal(attest[attest.indexOf('--scope') + 1], recorded.scope);
  assert.ok(recorded.prefix.endsWith(`-${recorded.scope}.`));

  const check = await context({GITHUB_EVENT_NAME: 'pull_request', ACTIONS_CACHE_MODE: 'read', GITHUB_JOB: 'check-job'});
  check.inputScope = 'shared-scope';
  check.env.STUB_LOG = path.join(check.env.RUNNER_TEMP, 'commands.log');
  const store = path.join(check.env.RUNNER_TEMP, 'stoop', 'store');
  const prefix = path.relative(check.env.GITHUB_WORKSPACE, store).split(path.sep).join('/');
  check.cacheApi = cacheFixture(async (_paths, keys) => ({key: keys.key, location: tarArchive([{name: `${prefix}/proof`, data: 'cached'}])}));
  const checked = await setup(check);
  const verify = (await readFile(check.env.STUB_LOG, 'utf8')).trim().split('\n').map(JSON.parse)
    .find((args) => args[0] === 'store' && args[1] === 'verify');
  assert.equal(checked.storeState, 'verified');
  assert.equal(verify[verify.indexOf('--scope') + 1], recorded.scope);
  assert.equal(checked.scope, recorded.scope);
});

test('cache scope enforces its exact 128-byte boundary', async () => {
  for (const [scope, accepted] of [
    // Without a scope input the job ID names the store family.
    ['', true], ['x'.repeat(128), true], ['x'.repeat(129), false],
    ['scope.with.dots', false], ['123_scope-name', true],
  ]) {
    const ctx = await context();
    ctx.inputScope = scope;
    const state = await setup(ctx);
    assert.equal(state.storeState, accepted ? 'cold' : 'untrusted');
    assert.equal(ctx.cacheApi.restores.length, accepted ? 2 : 0);
    await mkdir(state.store, {recursive: true});
    await writeFile(path.join(state.store, 'proof'), 'changed');
    await finish({...ctx, state});
    assert.equal(ctx.cacheApi.saves.length, accepted ? 1 : 0);
  }
});

test('untrusted reasons and keys cannot emit workflow commands', async () => {
  const payload = 'bad\n::error title=x::y\n::stop-commands::k ##[error] ##[add-mask]';
  const ctx = await context({RUNNER_OS: payload});
  ctx.cacheApi = cacheFixture(async (_paths, keys) => ({key: keys.key, location: tarArchive([{name: '/escape'}])}));
  let state;
  const lines = await capture(async () => { state = await setup(ctx); });
  const postLines = await capture(() => finish({...ctx, state: {...state, shim: true, reason: payload}}));
  const verify = await context({GITHUB_EVENT_NAME: 'pull_request', ACTIONS_CACHE_MODE: 'read'});
  verify.env.STUB_VERIFY_OUTPUT = payload;
  verify.env.STUB_VERIFY_CODE = '1';
  const store = path.join(verify.env.RUNNER_TEMP, 'stoop', 'store');
  const prefix = path.relative(verify.env.GITHUB_WORKSPACE, store).split(path.sep).join('/');
  verify.cacheApi = cacheFixture(async (_paths, keys) => ({key: keys.key, location: tarArchive([{name: `${prefix}/proof`, data: 'cached'}])}));
  const output = [];
  const originalWrite = process.stdout.write;
  process.stdout.write = (chunk) => { output.push(String(chunk)); return true; };
  let verifyLines;
  try { verifyLines = await capture(() => setup(verify)); } finally { process.stdout.write = originalWrite; }
  for (const line of [...lines, ...postLines, ...verifyLines, ...output.map((text) => text.trimEnd())]) {
    assert.equal(/[\r\n\u0000-\u001f\u007f-\u009f\u2028\u2029]/.test(line), false);
    assert.equal(line.startsWith('::'), false);
    assert.equal(line.includes('::'), false);
    assert.equal(line.includes('##['), false);
  }
  assert.ok(lines.some((line) => line.includes(': :error title=x: :y')));
  assert.ok(lines.some((line) => line.includes('#%23[error]') && line.includes('#%23[add-mask]')));
  assert.ok(output.some((line) => line.includes(': :stop-commands: :k')));
});

test('off post reports off and ignores a failure marker', async () => {
  const ctx = await context();
  ctx.inputMode = 'off';
  const state = await setup(ctx);
  await writeFile(path.join(ctx.env.RUNNER_TEMP, 'stoop', 'shim-failed'), '');
  const lines = await capture(() => finish({...ctx, state}));
  assert.deepEqual(lines, ['stoop: off for this job']);
  assert.equal(ctx.cacheApi.saves.length, 0);
});

test('failed record shim saves an empty store, a shim that cannot write the cache does not', async () => {
  for (const [event, mode, expected] of [['push', 'write', 1], ['pull_request', 'write', 1], ['pull_request', 'read', 0], ['push', 'none', 0]]) {
    const ctx = await context({GITHUB_EVENT_NAME: event, ACTIONS_CACHE_MODE: mode});
    ctx.binary = '';
    const state = await setup(ctx);
    await mkdir(state.store, {recursive: true});
    await writeFile(path.join(state.store, 'proof'), 'must be removed');
    await writeFile(path.join(ctx.env.RUNNER_TEMP, 'stoop', 'shim-failed'), '');
    await finish({...ctx, state});
    assert.equal(ctx.cacheApi.saves.length, expected, `${event} ${mode}`);
    if (expected) await assert.rejects(readFile(path.join(state.store, 'proof')));
  }
});

test('shim preserves command status and marks failure only while recording', {skip: process.platform === 'win32' && 'the POSIX shim runs under bash; Windows uses stoop.cmd, which this test does not exercise'}, async () => {
  const ctx = await context();
  ctx.binary = '';
  const state = await setup(ctx);
  const marker = path.join(ctx.env.RUNNER_TEMP, 'stoop', 'shim-failed');
  const run = async (extraEnv) => {
    await rm(marker, {force: true});
    try {
      await execFile('bash', [state.file, 'run', '--key', 'x', '--allow-network', '--', 'bash', '-c', 'exit 7'],
        {env: {...ctx.env, ...extraEnv}});
      assert.fail('command should fail');
    } catch (error) {
      assert.equal(error.code, 7);
    }
    return readFile(marker).then(() => true, () => false);
  };
  assert.equal(await run({}), true);
  assert.equal(await run({STOOP_NO_RECORD: '1'}), false);
  assert.equal(await run({STOOP_OFF: '1'}), false);
  for (const value of ['', '0', 'false', 'no', 'off', ' FALSE ']) {
    assert.equal(await run({STOOP_NO_RECORD: value, STOOP_OFF: '0'}), true, value);
  }
});

test('shim switch parsing matches Rust env_flag for ASCII and Unicode whitespace', {skip: process.platform === 'win32' && 'the POSIX shim runs under bash'}, async () => {
  const ctx = await context();
  ctx.binary = '';
  const state = await setup(ctx);
  const marker = path.join(ctx.env.RUNNER_TEMP, 'stoop', 'shim-failed');
  const cases = [
    ['', false], ['0', false], [' false ', false], ['\tNO\r\n', false], ['oFf', false],
    ['\u00a0FALSE\u2007', false], ['\u0085No\u3000', false], ['\u2000\tOFF\u2029 ', false],
    ['1', true], ['true', true], ['false false', true], ['\u200bfalse', true], ['０', true],
    ['\u001cno', true],
  ];
  for (const codepoint of [0x85, 0xa0, 0x1680, ...Array.from({length: 11}, (_, i) => 0x2000 + i),
    0x2028, 0x2029, 0x202f, 0x205f, 0x3000]) {
    const space = String.fromCodePoint(codepoint);
    cases.push([`${space}OfF${space}`, false]);
  }
  for (const flag of ['STOOP_OFF', 'STOOP_NO_RECORD']) {
    for (const [value, enabled] of cases) {
      await rm(marker, {force: true});
      await assert.rejects(execFile('bash', [state.file, 'run', '--', 'bash', '-c', 'exit 7'],
        {env: {...ctx.env, STOOP_OFF: '', STOOP_NO_RECORD: '', [flag]: value}}), (error) => error.code === 7);
      const marked = await access(marker).then(() => true, () => false);
      assert.equal(marked, !enabled, `${flag}=${JSON.stringify(value)}`);
    }
  }
});

test('shim handles sh arguments and explain without executing', {skip: process.platform === 'win32' && 'the POSIX shim runs under bash; Windows uses stoop.cmd, which this test does not exercise'}, async () => {
  const ctx = await context({STOOP_NO_RECORD: '1'});
  ctx.binary = '';
  const state = await setup(ctx);
  const script = path.join(ctx.env.RUNNER_TEMP, 'script.sh');
  await writeFile(script, 'printf "%s" "$1"\n');
  const result = await execFile('bash', [state.file, 'sh', '--key', 'job', script, 'argument'], {env: ctx.env});
  assert.equal(result.stdout, 'argument');
  await assert.rejects(execFile('bash', [state.file, 'explain', '--', 'bash', '-c', 'exit 0'], {env: ctx.env}),
    (error) => error.code === 1 && error.stdout.includes('would run'));
});

test('bundled main and post exchange GitHub state after a failed subprocess', async () => {
  const ctx = await context({GITHUB_EVENT_NAME: 'pull_request', ACTIONS_CACHE_MODE: 'none'});
  const stateFile = path.join(ctx.env.RUNNER_TEMP, 'state');
  const envFile = path.join(ctx.env.RUNNER_TEMP, 'environment');
  const pathFile = path.join(ctx.env.RUNNER_TEMP, 'path');
  const marker = path.join(ctx.env.RUNNER_TEMP, 'summary-marker');
  for (const file of [stateFile, envFile, pathFile]) await writeFile(file, '');
  const env = {...ctx.env, INPUT_BINARY: launcher, INPUT_MODE: 'on', INPUT_SCOPE: 'bundled',
    'INPUT_LOOKUP-TIMEOUT': '30', GITHUB_ACTIONS: 'true',
    GITHUB_STATE: stateFile, GITHUB_ENV: envFile, GITHUB_PATH: pathFile, STUB_SUMMARY_MARKER: marker};
  const main = await execFile(process.execPath, [path.join(actionDir, 'dist', 'main.cjs')], {env, timeout: 30000});
  assert.match(main.stdout, /mode on, check role, store none/);
  const stateText = await readFile(stateFile, 'utf8');
  const match = /^stoop<<([^\r\n]+)\r?\n([\s\S]*?)\r?\n\1(?:\r?\n|$)/m.exec(stateText);
  assert.ok(match, stateText);
  const state = JSON.parse(match[2]);
  const exported = {};
  const environment = await readFile(envFile, 'utf8');
  const entries = /^([A-Za-z_][A-Za-z0-9_]*)<<([^\r\n]+)\r?\n([\s\S]*?)\r?\n\2(?:\r?\n|$)/gm;
  for (const entry of environment.matchAll(entries)) exported[entry[1]] = entry[3];
  assert.equal(exported.STOOP_STORE, state.store);
  assert.equal(exported.STOOP_SCOPE, 'bundled');
  assert.equal(exported.STOOP_LOOKUP_TIMEOUT, '30s');
  assert.equal(exported.STOOP_NO_RECORD, '1');
  await assert.rejects(execFile(process.execPath, ['-e', 'process.exit(23)'], {env}),
    (error) => error.code === 23);
  const postEnv = {...env, ...exported, STATE_stoop: match[2]};
  const post = await execFile(process.execPath, [path.join(actionDir, 'dist', 'post.cjs')], {env: postEnv, timeout: 30000});
  assert.match(post.stdout, /stoop: totals /);
  assert.equal(await readFile(marker, 'utf8'), 'summary ran');
  assert.equal(JSON.parse(await readFile(`${marker}.env`, 'utf8')).store, state.store);
  const witness = await execFile(process.execPath, [path.join(actionDir, 'fixtures', 'post-witness', 'post.cjs')], {env: postEnv});
  assert.match(witness.stdout, /stoop post ran summary with the exported store after the failed step/);
});

test('E1 consumer invokes the bundled action in check role on a main push', async () => {
  const ctx = await context({GITHUB_EVENT_NAME: 'push'});
  assert.equal(resolveRole(ctx.env).role, 'record', 'without the fixture this job records');
  const event = path.join(ctx.env.RUNNER_TEMP, 'event.json');
  const stateFile = path.join(ctx.env.RUNNER_TEMP, 'state');
  const envFile = path.join(ctx.env.RUNNER_TEMP, 'environment');
  const pathFile = path.join(ctx.env.RUNNER_TEMP, 'path');
  await writeFile(event, JSON.stringify({repository: {default_branch: 'main'}}));
  for (const file of [stateFile, envFile, pathFile]) await writeFile(file, '');
  const env = {...ctx.env, GITHUB_EVENT_PATH: event, GITHUB_ACTIONS: 'true', INPUT_BINARY: launcher,
    INPUT_SCOPE: 'e1-check-absolute', GITHUB_STATE: stateFile, GITHUB_ENV: envFile, GITHUB_PATH: pathFile};
  const result = await execFile(process.execPath, [path.join(actionDir, 'fixtures', 'check-role', 'index.cjs')], {env, timeout: 30000});
  assert.match(result.stdout, /mode on, check role, store none/);
  assert.match(await readFile(envFile, 'utf8'), /STOOP_NO_RECORD<<[^\r\n]+\r?\n1\r?\n/);
});

test('a job that cannot write the cache is a check job and never saves a changed store', async () => {
  for (const cacheMode of ['read', 'none']) {
    const ctx = await context({GITHUB_EVENT_NAME: 'push', ACTIONS_CACHE_MODE: cacheMode});
    const state = await setup(ctx);
    assert.equal(state.role, 'check', cacheMode);
    await mkdir(state.store, {recursive: true});
    await writeFile(path.join(state.store, 'proof'), 'changed');
    await finish({...ctx, state});
    assert.equal(ctx.cacheApi.saves.length, 0, cacheMode);
  }
});

test('cache download receives its two-minute timeout and compressed limit', async () => {
  const ctx = await context();
  let received;
  ctx.cacheApi = cacheFixture(async (_paths, keys) => ({key: keys.key, location: async (_file, limits) => {
    received = limits;
    throw new Error('fixture stop');
  }}));
  await setup(ctx);
  assert.equal(received.timeoutMs, 120000);
  assert.equal(received.maxBytes, 300 * 1024 * 1024);
});

test('invalid mode falls back to off without restoring a cache', async () => {
  const ctx = await context();
  ctx.inputMode = 'on, test=unknown';
  const state = await setup(ctx);
  assert.equal(state.mode, 'off');
  assert.equal(state.shim, true);
  assert.equal(ctx.env.STOOP_OFF, '1');
  assert.equal(ctx.cacheApi.restores.length, 0);
  assert.ok(ctx.coreApi.warnings.some((warning) => warning.includes('invalid mode')));
});

test('write-only and none cache modes never restore', async () => {
  for (const mode of ['write-only', 'none']) {
    const ctx = await context({ACTIONS_CACHE_MODE: mode});
    const state = await setup(ctx);
    assert.equal(state.storeState, 'none');
    assert.equal(ctx.cacheApi.restores.length, 0, mode);
  }
});

test('E1 cache fixtures are refused by check-role setup with a read-only cache', async (t) => {
  const cases = [
    ['absolute', process.platform === 'win32' ? 'a member path has a forbidden character' : 'a member is outside the store'],
    ['parent', 'a member path escapes the store'],
    ['link', 'an unsupported member type'],
    ['oversize', 'the archive is too large when unpacked'],
    ['unknown', 'an unsupported member type'],
    ['forged', null],
  ];
  for (const [kind, reason] of cases) {
    await t.test(kind, async () => {
      const shortRoot = process.platform === 'darwin' ? '/tmp' : os.tmpdir();
      const ctx = await context({GITHUB_EVENT_NAME: 'pull_request', ACTIONS_CACHE_MODE: 'read', STUB_VERIFY_CODE: '1'}, shortRoot);
      try {
        ctx.inputScope = `e1-check-${kind}`;
        const store = path.join(ctx.env.RUNNER_TEMP, 'stoop', 'store');
        const prefix = path.relative(ctx.env.GITHUB_WORKSPACE, store).split(path.sep).join('/');
        const archive = kind === 'forged'
          ? tarArchive([{name: `${prefix}/proof`, data: 'unattested'}])
          : archiveFor(kind, store, ctx.env.GITHUB_WORKSPACE);
        ctx.cacheApi = cacheFixture(async (_paths, keys) => ({key: keys.key, location: archive}));
        let state;
        const lines = await capture(async () => { state = await setup(ctx); });
        assert.equal(state.role, 'check');
        assert.equal(state.storeState, 'untrusted');
        assert.equal(ctx.coreApi.vars.STOOP_STORE_STATE, 'untrusted');
        assert.equal(ctx.cacheApi.saves.length, 0);
        if (reason) assert.ok(lines.includes(`stoop: store archive refused: ${reason}`), lines.join(' | '));
        await assert.rejects(access(path.join(store, 'accepted-before-refusal')));
        await assert.rejects(access(path.join(ctx.env.RUNNER_TEMP, 'stoop', `e1-sentinel-${kind}`)));
        await assert.rejects(access(path.join(store, 'proof')));
        if (kind === 'forged') {
          const control = await context({GITHUB_EVENT_NAME: 'pull_request', ACTIONS_CACHE_MODE: 'read', STUB_VERIFY_CODE: '0'}, shortRoot);
          try {
            control.inputScope = ctx.inputScope;
            control.cacheApi = cacheFixture(async (_paths, keys) => ({key: keys.key, location: archive}));
            const accepted = await setup(control);
            assert.equal(accepted.storeState, 'verified');
            assert.equal(await readFile(path.join(accepted.store, 'proof'), 'utf8'), 'unattested');
          } finally {
            await rm(control.env.RUNNER_TEMP, {recursive: true, force: true});
          }
        }
      } finally {
        await rm(ctx.env.RUNNER_TEMP, {recursive: true, force: true});
      }
    });
  }
});

test('unsafe cache archives are refused without changing outside sentinels', async (t) => {
  const cases = {
    absolute: [(prefix) => [{name: '/absolute-escape'}], 'a member is outside the store'],
    'dot-dot escape': [(prefix) => [{name: `${prefix}/../escape`}], 'a member path escapes the store'],
    'symlink entry': [(prefix) => [{name: `${prefix}/link`, type: '2', link: '../escape-dir'}], 'an unsupported member type'],
    'symlink then file': [(prefix) => [
      {name: `${prefix}/link`, type: '2', link: '../escape-dir'},
      {name: `${prefix}/link/file`, data: 'escape'},
    ], 'an unsupported member type'],
    'hard link': [(prefix) => [{name: `${prefix}/hard`, type: '1', link: 'target'}], 'an unsupported member type'],
    'pax path escape': [(prefix) => [
      {name: 'PaxHeader', type: 'x', data: pax('path', `${prefix}/../escape`)},
      {name: `${prefix}/normal`, data: 'escape'},
    ], 'a member path escapes the store'],
    'GNU long name escape': [(prefix) => [
      {name: '././@LongLink', type: 'L', data: `${prefix}/../escape\0`},
      {name: `${prefix}/normal`, data: 'escape'},
    ], 'a member path escapes the store'],
    'outside prefix': [() => [{name: '../other/file-with-extra-tail', data: 'escape'}], 'a member is outside the store'],
    'AppleDouble sibling': [(prefix) => [{name: `${prefix.slice(0, prefix.lastIndexOf('/') + 1)}._store`, data: 'metadata'}],
      'a member is outside the store'],
    'pax linkpath': [(prefix) => [
      {name: 'PaxHeader', type: 'x', data: pax('linkpath', '../escape')},
      {name: `${prefix}/file`, data: 'escape'},
    ], 'pax linkpath is not allowed'],
    'global pax': [(prefix) => [
      {name: 'GlobalPaxHeader', type: 'g', data: pax('path', `${prefix}/other`)},
      {name: `${prefix}/file`, data: 'data'},
    ], 'global pax headers are not allowed'],
    'pax sparse metadata': [(prefix) => [
      {name: 'PaxHeader', type: 'x', data: pax('GNU.sparse.map', '0,1')},
      {name: `${prefix}/file`, data: 'data'},
    ], 'pax sparse entries are not allowed'],
    'backslash path': [(prefix) => [{name: `${prefix}/bad\\name`, data: 'escape'}], 'a member path has a forbidden character'],
    'colon path': [(prefix) => [{name: `${prefix}/bad:name`, data: 'data'}], 'a member path has a forbidden character'],
    'path limit': [(prefix) => [{name: `${prefix}/a-very-long-name`, data: 'escape'}], 'a member path is too long'],
    duplicate: [(prefix) => [{name: `${prefix}/dup/`, type: '5'}, {name: `${prefix}/dup/`, type: '5'}], 'a member appears twice'],
    'entry limit': [(prefix) => [
      {name: `${prefix}/a/`, type: '5'}, {name: `${prefix}/b/`, type: '5'}, {name: `${prefix}/c/`, type: '5'},
    ], 'the archive has too many entries'],
    'size limit': [(prefix) => [{name: `${prefix}/large`, data: '12345'}], 'the archive is too large when unpacked'],
  };
  for (const [name, [members, reason]] of Object.entries(cases)) {
    await t.test(name, async () => {
      const ctx = await context();
      const store = path.join(ctx.env.RUNNER_TEMP, 'stoop', 'store');
      const prefix = path.relative(ctx.env.GITHUB_WORKSPACE, store).split(path.sep).join('/');
      const workspaceSentinel = path.join(ctx.env.GITHUB_WORKSPACE, 'sentinel');
      const tempSentinel = path.join(ctx.env.RUNNER_TEMP, 'sentinel');
      await writeFile(workspaceSentinel, 'workspace sentinel');
      await writeFile(tempSentinel, 'temp sentinel');
      ctx.limits = name === 'entry limit' ? {maxEntries: 2}
        : name === 'size limit' ? {maxUnpackedBytes: 4} : name === 'path limit' ? {maxPathBytes: 20} : {};
      ctx.cacheApi = cacheFixture(async (_paths, keys) => ({key: keys.key, location: tarArchive(members(prefix))}));
      let state;
      const lines = await capture(async () => { state = await setup(ctx); });
      assert.equal(state.storeState, 'untrusted', name);
      assert.equal(state.restoredKey, ctx.cacheApi.restores[0].keys.key);
      assert.ok(lines.includes(`stoop: store archive refused: ${reason}`), `${name}: ${lines.join(' | ')}`);
      await assert.rejects(access(store));
      assert.equal(await readFile(workspaceSentinel, 'utf8'), 'workspace sentinel');
      assert.equal(await readFile(tempSentinel, 'utf8'), 'temp sentinel');
    });
  }
});

test('cache lookup errors leave a cold store', async (t) => {
  const deadline = controlledRestoreDeadline(t);
  const ctx = await context();
  ctx.limits = {timeoutMs: deadline.timeoutMs};
  ctx.cacheApi = cacheFixture(async () => { throw new Error('lookup failed'); });
  const state = await setup(ctx);
  assert.equal(state.storeState, 'cold');
  assert.ok(ctx.coreApi.warnings.some((line) => line.includes('cache restore failed')));
  await assert.rejects(access(state.store));
  assert.equal(deadline.pending, false);
});

test('stalled cache downloads fail open within their deadline', {timeout: 30000}, async (t) => {
  const deadline = controlledRestoreDeadline(t);
  const ctx = await context();
  ctx.limits = {timeoutMs: deadline.timeoutMs};
  const store = path.join(ctx.env.RUNNER_TEMP, 'stoop', 'store');
  const started = deferred();
  const release = deferred();
  const finished = deferred();
  ctx.cacheApi = cacheFixture(async (_paths, keys) => ({key: keys.key, location: async () => {
    started.resolve();
    await release.promise;
    finished.resolve();
  }}));
  let state;
  const lines = await capture(async () => {
    const pending = setup(ctx);
    try {
      await reachedBeforeSetup(started.promise, pending, 'download');
      deadline.expire();
      state = await pending;
    } finally {
      release.resolve();
    }
    await finished.promise;
    await new Promise((resolve) => setImmediate(resolve));
  });
  assert.equal(state.storeState, 'cold');
  assert.ok(lines.includes('stoop: store restore timed out after 120 s; running without a store'));
  await assert.rejects(access(store));
});

test('a cache lookup resolving after its deadline cannot start a download', {timeout: 30000}, async (t) => {
  const deadline = controlledRestoreDeadline(t);
  const ctx = await context();
  ctx.limits = {timeoutMs: deadline.timeoutMs};
  const started = deferred();
  const result = deferred();
  let downloads = 0;
  ctx.cacheApi.resolve = () => { started.resolve(); return result.promise; };
  ctx.cacheApi.download = async () => { downloads++; };
  const pending = setup(ctx);
  let state;
  try {
    await reachedBeforeSetup(started.promise, pending, 'lookup');
    deadline.expire();
    state = await pending;
  } finally {
    result.resolve({key: 'late', location: 'unused'});
  }
  assert.equal(state.storeState, 'cold');
  await new Promise((resolve) => setImmediate(resolve));
  assert.equal(downloads, 0);
});

test('publication and deadline are ordered at the final rename', {timeout: 30000}, async (t) => {
  const deadline = controlledRestoreDeadline(t);
  for (const timeoutFirst of [true, false]) {
    const ctx = await context();
    ctx.limits = {timeoutMs: deadline.timeoutMs};
    const store = path.join(ctx.env.RUNNER_TEMP, 'stoop', 'store');
    const prefix = path.relative(ctx.env.GITHUB_WORKSPACE, store).split(path.sep).join('/');
    ctx.cacheApi = cacheFixture(async (_paths, keys) => ({key: keys.key, location: tarArchive([{name: `${prefix}/proof`, data: 'cached'}])}));
    const reached = deferred();
    const release = deferred();
    const finished = deferred();
    ctx.beforePublish = async (stage) => {
      reached.resolve();
      await release.promise;
      if (timeoutFirst) {
        await mkdir(stage, {recursive: true});
        await writeFile(path.join(stage, 'proof'), 'late');
        finished.resolve();
      }
    };
    let state;
    const lines = await capture(async () => {
      const pending = setup(ctx);
      try {
        await reachedBeforeSetup(reached.promise, pending, 'publication barrier');
        assert.equal(deadline.pending, true);
        if (timeoutFirst) {
          deadline.expire();
          state = await pending;
        } else {
          release.resolve();
          state = await pending;
        }
      } finally {
        release.resolve();
      }
      if (timeoutFirst) {
        await finished.promise;
        await new Promise((resolve) => setImmediate(resolve));
      }
    });
    assert.equal(deadline.pending, false);
    if (timeoutFirst) {
      assert.equal(state.storeState, 'cold');
      assert.ok(lines.includes('stoop: store restore timed out after 120 s; running without a store'));
      await assert.rejects(access(store));
    } else {
      assert.equal(state.storeState, 'restored');
      assert.equal(await readFile(path.join(store, 'proof'), 'utf8'), 'cached');
      assert.equal(lines.some((line) => line.includes('store restore timed out')), false);
    }
  }
});

test('the restore deadline aborts an unpack already in progress', {timeout: 30000}, async (t) => {
  const deadline = controlledRestoreDeadline(t);
  const ctx = await context();
  ctx.limits = {timeoutMs: deadline.timeoutMs};
  const started = deferred();
  const finished = deferred();
  let aborted = false;
  ctx.cacheApi = cacheFixture(async (_paths, keys) => ({key: keys.key, location: async () => {}}));
  ctx.unpackArchive = async (_archive, stage, _store, _workspace, {signal}) => {
    signal.addEventListener('abort', () => {
      aborted = true;
      finished.resolve();
    }, {once: true});
    await mkdir(stage);
    await writeFile(path.join(stage, 'proof'), 'cached');
    started.resolve();
    await finished.promise;
  };
  let state;
  const lines = await capture(async () => {
    const pending = setup(ctx);
    await reachedBeforeSetup(started.promise, pending, 'unpack');
    deadline.expire();
    state = await pending;
  });
  assert.equal(aborted, true, 'unpack must receive the abort signal');
  assert.equal(state.storeState, 'cold');
  assert.ok(lines.includes('stoop: store restore timed out after 120 s; running without a store'));
  await assert.rejects(access(state.store));
});

test('setup clears a planted store before install in every cache mode and role', async () => {
  for (const event of ['push', 'pull_request']) {
    for (const mode of [undefined, 'read', 'write', 'write-only', 'none']) {
      const ctx = await context({GITHUB_EVENT_NAME: event, ACTIONS_CACHE_MODE: mode});
      const store = path.join(ctx.env.RUNNER_TEMP, 'stoop', 'store');
      await mkdir(store, {recursive: true});
      await writeFile(path.join(store, 'proof'), 'untrusted');
      const state = await setup(ctx);
      await assert.rejects(access(path.join(state.store, 'proof')), `${event} ${mode}`);
    }
  }
  for (const kind of ['off', 'shim', 'invalid-scope']) {
    const ctx = await context();
    if (kind === 'invalid-scope') ctx.inputScope = '';
    if (kind === 'off') ctx.inputMode = 'off';
    if (kind === 'shim') ctx.binary = '';
    const store = path.join(ctx.env.RUNNER_TEMP, 'stoop', 'store');
    await mkdir(store, {recursive: true});
    await writeFile(path.join(store, 'proof'), 'untrusted');
    const state = await setup(ctx);
    await assert.rejects(access(path.join(state.store, 'proof')), kind);
  }
});

test('setup clears the store before the supplied binary is installed', async () => {
  const ctx = await context({ACTIONS_CACHE_MODE: 'none'});
  const store = path.join(ctx.env.RUNNER_TEMP, 'stoop', 'store');
  const probe = path.join(ctx.env.RUNNER_TEMP, 'probe.cjs');
  const observed = path.join(ctx.env.RUNNER_TEMP, 'before-install');
  await mkdir(store, {recursive: true});
  await writeFile(path.join(store, 'proof'), 'untrusted');
  await writeFile(probe, "const fs = require('node:fs'); fs.writeFileSync(process.env.PROBE_FILE, fs.existsSync(process.env.PROBE_STORE) ? 'present' : 'absent'); console.log('stoop 1.0.0');\n");
  ctx.env.PROBE_FILE = observed;
  ctx.env.PROBE_STORE = store;
  ctx.binary = path.join(ctx.env.RUNNER_TEMP, process.platform === 'win32' ? 'probe.cmd' : 'probe');
  const source = process.platform === 'win32'
    ? `@echo off\r\n"${process.execPath}" "${probe}" %*\r\n`
    : `#!/bin/sh\nexec '${process.execPath}' '${probe}' "$@"\n`;
  await writeFile(ctx.binary, source, {mode: 0o755});
  const state = await setup(ctx);
  assert.equal(state.shim, false);
  assert.equal(await readFile(observed, 'utf8'), 'absent', 'store removed before installation');
});

test('setup removes a file or symlink at the store path without following the link', async () => {
  for (const kind of ['file', ...(process.platform === 'win32' ? [] : ['symlink'])]) {
    const ctx = await context({ACTIONS_CACHE_MODE: 'none'});
    const store = path.join(ctx.env.RUNNER_TEMP, 'stoop', 'store');
    const target = path.join(ctx.env.RUNNER_TEMP, 'target');
    await mkdir(path.dirname(store), {recursive: true});
    await writeFile(target, 'keep');
    if (kind === 'file') await writeFile(store, 'untrusted');
    else await symlink(target, store);
    await setup(ctx);
    await assert.rejects(access(store), kind);
    assert.equal(await readFile(target, 'utf8'), 'keep', kind);
  }
});

test('a fingerprint failure clears the store and retains the installed version in the shim scope', async () => {
  const ctx = await context({ACTIONS_CACHE_MODE: 'write-only'});
  const base = path.join(ctx.env.RUNNER_TEMP, 'stoop');
  const store = path.join(base, 'store');
  const probe = path.join(ctx.env.RUNNER_TEMP, 'corrupt-store.cjs');
  ctx.env.CORRUPT_STORE = store;
  await writeFile(probe, "require('node:fs').writeFileSync(process.env.CORRUPT_STORE, 'not a directory'); console.log('stoop 0.4.0-test');\n");
  ctx.binary = path.join(ctx.env.RUNNER_TEMP, process.platform === 'win32' ? 'corrupt.cmd' : 'corrupt');
  const source = process.platform === 'win32'
    ? `@echo off\r\n"${process.execPath}" "${probe}" %*\r\n`
    : `#!/bin/sh\nexec '${process.execPath}' '${probe}' "$@"\n`;
  await writeFile(ctx.binary, source, {mode: 0o755});
  const state = await setup(ctx);
  assert.equal(state.shim, true);
  assert.equal(state.version, '0.4.0-test');
  assert.match(state.key, /^stoop-0\.4\.0-test-/);
  assert.ok(ctx.coreApi.warnings.some((line) => line.includes('stoop not installed')));
  assert.deepEqual(ctx.coreApi.paths, [path.join(base, 'bin')]);
  assert.equal(ctx.coreApi.vars.STOOP_STORE, store);
  await assert.rejects(access(store), 'failed fingerprint must not leave the store exposed');
  if (process.platform === 'win32') assert.match(await readFile(state.file, 'utf8'), /^#!\/bin\/sh\nSTOOP_SHIM_BASH=1 /);
  else assert.equal(await readFile(state.file, 'utf8'), await readFile(path.join(actionDir, 'fallback', 'stoop'), 'utf8'));
  await writeFile(path.join(base, 'shim-failed'), '');
  await finish({...ctx, state});
  assert.equal(ctx.cacheApi.saves.length, 1);
  assert.equal(ctx.cacheApi.saves[0].key, state.key);
});

test('unpack stops at once when its signal is already aborted and leaves no staging directory', async () => {
  const ctx = await context();
  const store = path.join(ctx.env.RUNNER_TEMP, 'stoop', 'store');
  const stage = path.join(ctx.env.RUNNER_TEMP, 'stage');
  const prefix = path.relative(ctx.env.GITHUB_WORKSPACE, store).split(path.sep).join('/');
  const archive = path.join(ctx.env.RUNNER_TEMP, 'cache.tar.gz');
  await writeFile(archive, tarArchive([{name: `${prefix}/proof`, data: 'cached'}]));
  const controller = new AbortController();
  controller.abort();
  await assert.rejects(unpack(archive, stage, store, ctx.env.GITHUB_WORKSPACE, {signal: controller.signal}),
    /cache unpack was cancelled/);
  await assert.rejects(access(stage));
});

test('an unavailable cache service reports none without failing setup', async () => {
  const ctx = await context();
  ctx.cacheApi = cacheFixture(async () => { throw new CacheUnavailable('service unavailable'); });
  let state;
  const lines = await capture(async () => { state = await setup(ctx); });
  assert.equal(state.storeState, 'none');
  assert.ok(lines.some((line) => line === 'stoop: cache unavailable: service unavailable'));
  await assert.rejects(access(state.store));
});

async function verifiedRestoreContext(code) {
  const ctx = await context({GITHUB_EVENT_NAME: 'pull_request', ACTIONS_CACHE_MODE: 'read', STUB_VERIFY_CODE: code});
  ctx.env.STUB_FINAL_STORE = path.join(ctx.env.RUNNER_TEMP, 'stoop', 'store');
  ctx.env.STUB_VERIFY_PROBE = path.join(ctx.env.RUNNER_TEMP, 'verify.json');
  const prefix = path.relative(ctx.env.GITHUB_WORKSPACE, ctx.env.STUB_FINAL_STORE).split(path.sep).join('/');
  const archive = tarArchive([{name: `${prefix}/proof`, data: 'cached'}]);
  ctx.cacheApi = cacheFixture(async (_paths, keys) => ({key: keys.key, location: archive}));
  return ctx;
}

test('check role verifies a staged store before creating the final path', async () => {
  const ctx = await verifiedRestoreContext('0');
  const state = await setup(ctx);
  const probe = JSON.parse(await readFile(ctx.env.STUB_VERIFY_PROBE, 'utf8'));
  assert.equal(probe.finalExists, false);
  assert.notEqual(probe.stagedStore, state.store);
  assert.equal(probe.stagedContents, 'cached');
  assert.equal(state.storeState, 'verified');
});

test('failed staged verification leaves no final store', async () => {
  const ctx = await verifiedRestoreContext('1');
  const state = await setup(ctx);
  assert.equal(state.storeState, 'untrusted');
  await assert.rejects(access(state.store));
});

for (const [kind, suffix, accepted] of [
  ['exact', '.12-3', true], ['sibling scope', '-docs.12-3', false],
  ['missing attempt', '.12', false], ['extra suffix', '.12-3x', false],
  ['extra component', '.12-3-4', false], ['newline', '.12-3\n', false],
  ['unicode separator', '.12-3\u2028', false], ['legacy command', '.##[error]##[add-mask]12-3', false],
]) {
  test(`cache hit validation: ${kind}`, async () => {
    const ctx = await context({GITHUB_JOB: 'lint'});
    const store = path.join(ctx.env.RUNNER_TEMP, 'stoop', 'store');
    const prefix = path.relative(ctx.env.GITHUB_WORKSPACE, store).split(path.sep).join('/');
    const archive = tarArchive([{name: `${prefix}/proof`, data: 'cached'}]);
    let downloads = 0;
    ctx.cacheApi.resolve = async (keys) => ({key: `${keys.prefix.slice(0, -1)}${suffix}`, location: archive});
    ctx.cacheApi.download = async (location, destination) => { downloads++; await writeFile(destination, location); };
    let state;
    const lines = await capture(async () => { state = await setup(ctx); });
    assert.equal(downloads, accepted ? 1 : 0, `${kind}: rejected before download`);
    assert.equal(state.storeState, accepted ? 'restored' : 'cold', kind);
    assert.equal(lines.some((line) => line.includes('##[')), false, `${kind}: no workflow command`);
  });
}

test('record role verifies restored stores when OIDC is available', async () => {
  for (const [url, code, expected] of [
    ['https://oidc.example', '0', 'restored'], ['https://oidc.example', '1', 'cold'],
    ['', '1', 'cold'], [undefined, '1', 'restored'],
  ]) {
    const oidc = url !== undefined;
    const ctx = await context({ACTIONS_ID_TOKEN_REQUEST_URL: url, STUB_VERIFY_CODE: code});
    ctx.env.STUB_LOG = path.join(ctx.env.RUNNER_TEMP, 'commands.log');
    ctx.env.STUB_FINAL_STORE = path.join(ctx.env.RUNNER_TEMP, 'stoop', 'store');
    ctx.env.STUB_VERIFY_PROBE = path.join(ctx.env.RUNNER_TEMP, 'verify.json');
    const prefix = path.relative(ctx.env.GITHUB_WORKSPACE, ctx.env.STUB_FINAL_STORE).split(path.sep).join('/');
    ctx.cacheApi = cacheFixture(async (_paths, keys) => ({
      key: keys.key, location: tarArchive([{name: `${prefix}/proof`, data: 'cached'}]),
    }));
    const state = await setup(ctx);
    const commands = (await readFile(ctx.env.STUB_LOG, 'utf8')).trim().split('\n').map(JSON.parse);
    const verify = commands.find((args) => args[0] === 'store' && args[1] === 'verify');
    assert.equal(Boolean(verify), oidc, `verify requested when OIDC ${oidc}`);
    if (verify) assert.equal(verify[verify.indexOf('--scope') + 1], state.scope);
    assert.equal(state.storeState, expected, `OIDC ${oidc}, verify ${code}`);
    const proof = await readFile(path.join(state.store, 'proof'), 'utf8').catch(() => null);
    assert.equal(proof, expected === 'restored' ? 'cached' : null);
    if (oidc) {
      const probe = JSON.parse(await readFile(ctx.env.STUB_VERIFY_PROBE, 'utf8'));
      assert.equal(probe.finalExists, false, 'verification precedes publication');
      assert.equal(probe.stagedContents, 'cached');
    }
  }
});

test('a record job without OIDC verifies a restored store exactly when the store carries an attestation', async () => {
  for (const [attested, code, expected] of [[true, '0', 'restored'], [true, '1', 'cold'], [false, '1', 'restored']]) {
    const ctx = await context({STUB_VERIFY_CODE: code});
    ctx.env.STUB_LOG = path.join(ctx.env.RUNNER_TEMP, 'commands.log');
    ctx.env.STUB_FINAL_STORE = path.join(ctx.env.RUNNER_TEMP, 'stoop', 'store');
    ctx.env.STUB_VERIFY_PROBE = path.join(ctx.env.RUNNER_TEMP, 'verify.json');
    const prefix = path.relative(ctx.env.GITHUB_WORKSPACE, ctx.env.STUB_FINAL_STORE).split(path.sep).join('/');
    const entries = [{name: `${prefix}/proof`, data: 'cached'}];
    if (attested) entries.push({name: `${prefix}/attest-v1.json`, data: '{}'});
    ctx.cacheApi = cacheFixture(async (_paths, keys) => ({key: keys.key, location: tarArchive(entries)}));
    const state = await setup(ctx);
    assert.equal(state.role, 'record');
    const commands = (await readFile(ctx.env.STUB_LOG, 'utf8')).trim().split('\n').map(JSON.parse);
    const verify = commands.find((args) => args[0] === 'store' && args[1] === 'verify');
    assert.equal(Boolean(verify), attested, `attested=${attested}: verify requested`);
    assert.equal(state.storeState, expected, `attested=${attested}, verify ${code}`);
    const proof = await readFile(path.join(state.store, 'proof'), 'utf8').catch(() => null);
    assert.equal(proof, expected === 'restored' ? 'cached' : null);
    if (attested) {
      const probe = JSON.parse(await readFile(ctx.env.STUB_VERIFY_PROBE, 'utf8'));
      assert.equal(probe.finalExists, false, 'verification precedes publication');
    }
  }
});

test('shim installation never looks up or downloads a cache', async () => {
  const ctx = await context({GITHUB_EVENT_NAME: 'pull_request'});
  ctx.binary = '';
  let lookups = 0;
  let downloads = 0;
  ctx.cacheApi.resolve = async () => { lookups++; return {key: 'unexpected', location: 'unexpected'}; };
  ctx.cacheApi.download = async () => { downloads++; };
  const state = await setup(ctx);
  assert.equal(state.shim, true);
  assert.equal(lookups, 0, 'shim must not look up a cache');
  assert.equal(downloads, 0, 'shim must not download a cache');
});

for (const shim of [false, true]) {
  test(`post warns instead of claiming a failed ${shim ? 'shim invalidation' : 'record'} save`, async () => {
    for (const id of [-1, 0, undefined, 42]) {
      const ctx = await context();
      if (shim) ctx.binary = '';
      const state = await setup(ctx);
      await mkdir(state.store, {recursive: true});
      await writeFile(path.join(state.store, 'proof'), 'changed');
      if (shim) await writeFile(path.join(state.base, 'shim-failed'), '');
      ctx.cacheApi.save = async () => id;
      const lines = await capture(() => finish({...ctx, state}));
      assert.equal(lines.some((line) => line.startsWith('stoop: saved ')), id === 42, `shim ${shim}, id ${id}`);
      assert.equal(ctx.coreApi.warnings.some((line) => line.includes('no positive id; not saved')), id !== 42,
        `shim ${shim}, id ${id}: missing save warning`);
    }
  });
}

test('stoop children see runner credentials only where they need them', async () => {
  const credentials = {ACTIONS_ID_TOKEN_REQUEST_URL: 'https://oidc.example',
    ACTIONS_ID_TOKEN_REQUEST_TOKEN: 'request-token', ACTIONS_RUNTIME_TOKEN: 'runtime-token'};
  const withCachedStore = (ctx) => {
    ctx.env.STUB_ENV_LOG = path.join(ctx.env.RUNNER_TEMP, 'env.log');
    const store = path.join(ctx.env.RUNNER_TEMP, 'stoop', 'store');
    const prefix = path.relative(ctx.env.GITHUB_WORKSPACE, store).split(path.sep).join('/');
    ctx.cacheApi = cacheFixture(async (_paths, keys) => ({key: keys.key, location: tarArchive([{name: `${prefix}/proof`, data: 'cached'}])}));
    return ctx;
  };
  const seenBy = async (ctx) => new Map((await readFile(ctx.env.STUB_ENV_LOG, 'utf8')).trim().split('\n').map(JSON.parse)
    .map((entry) => [entry.args.slice(0, 2).join(' '), entry.credentials]));

  const record = withCachedStore(await context(credentials));
  const recorded = await setup(record);
  assert.equal(recorded.storeState, 'restored');
  await writeFile(path.join(recorded.store, 'proof'), 'changed');
  await finish({...record, state: recorded});
  const seen = await seenBy(record);
  const reportCommands = process.platform === 'win32' ? [] : ['report --quiet'];
  assert.deepEqual([...seen.keys()].sort(),
    ['--version', 'prune --local', 'prune --outputs', ...reportCommands, 'store attest', 'store verify', 'summary']);
  for (const command of ['--version', 'store verify', 'summary', 'prune --local', 'prune --outputs']) {
    assert.deepEqual(seen.get(command), [], `${command} must not see runner credentials`);
  }
  // Attestation and reporting need the OIDC pair, but never the runtime token.
  for (const command of ['store attest', ...reportCommands]) {
    assert.deepEqual(seen.get(command), ['ACTIONS_ID_TOKEN_REQUEST_TOKEN', 'ACTIONS_ID_TOKEN_REQUEST_URL']);
  }

  const check = withCachedStore(await context({...credentials, GITHUB_EVENT_NAME: 'pull_request', ACTIONS_CACHE_MODE: 'read'}));
  const checked = await setup(check);
  await finish({...check, state: checked});
  const checkSeen = await seenBy(check);
  assert.deepEqual([...checkSeen.keys()].sort(), ['--version', ...reportCommands, 'store verify', 'summary']);
  for (const [command, names] of checkSeen) {
    assert.deepEqual(names, command === 'report --quiet' ?
      ['ACTIONS_ID_TOKEN_REQUEST_TOKEN', 'ACTIONS_ID_TOKEN_REQUEST_URL'] : [],
    `${command} has incorrect runner credentials`);
  }
});

const OUTPUT_A = 'a'.repeat(64);
const OUTPUT_B = 'b'.repeat(64);
const LISTING = `${OUTPUT_A}\t1\t10\n${OUTPUT_B}\t2\t20`;

test('outputs live beside the proof store, not inside it, for a job that can use the cache', {skip: process.platform === 'win32' && 'outputs are not captured on Windows'}, async () => {
  for (const [overrides, mode, relocated] of [[{}, 'on', true], [{}, 'shadow', false], [{ACTIONS_CACHE_MODE: 'read'}, 'on', true],
    [{ACTIONS_CACHE_MODE: 'write-only'}, 'on', true], [{ACTIONS_CACHE_MODE: 'none'}, 'on', false], [{}, 'off', false],
    [{RUNNER_OS: 'Windows'}, 'on', false], [{STOOP_OUTPUTS_STORE: '/chosen/by/the/job'}, 'on', false]]) {
    const ctx = await context(overrides);
    Object.assign(ctx, {inputMode: mode, outputsPublish: true});
    const outputs = path.join(ctx.env.RUNNER_TEMP, 'stoop', 'outputs');
    await mkdir(outputs, {recursive: true});
    await writeFile(path.join(outputs, 'stale'), 'left by an earlier job');
    const state = await setup(ctx);
    const label = `${JSON.stringify(overrides)} ${mode}`;
    assert.deepEqual(state.outputs, relocated ? {store: outputs} : undefined, label);
    assert.equal(ctx.coreApi.vars.STOOP_OUTPUTS_STORE, relocated ? outputs : undefined, label);
    if (relocated) {
      await assert.rejects(access(path.join(outputs, 'stale')), label);
      assert.ok(!outputs.startsWith(`${state.store}${path.sep}`), 'the proof store, which is what the cache saves, does not hold the outputs');
      assert.deepEqual(JSON.parse(ctx.coreApi.state.stoop).outputs, {store: outputs}, 'the post step is told');
    }
  }
  // Without the opt-in nothing moves, so every caller that does not ask is unchanged.
  const quiet = await context();
  const state = await setup(quiet);
  assert.equal(state.outputs, undefined);
  assert.equal(quiet.coreApi.vars.STOOP_OUTPUTS_STORE, undefined);
});

async function publishingJob(overrides = {}, extraEnv = {}) {
  const ctx = await context(overrides);
  Object.assign(ctx.env, {STUB_LOG: path.join(ctx.env.RUNNER_TEMP, 'stub.log'), STUB_OUTPUTS_LIST: LISTING, ...extraEnv});
  Object.assign(ctx, {outputsPublish: true});
  const state = await setup(ctx);
  await mkdir(state.store, {recursive: true});
  await writeFile(path.join(state.store, 'proof'), 'changed');
  return {ctx, state};
}
const stubCommands = async (ctx) => (await readFile(ctx.env.STUB_LOG, 'utf8').catch(() => '')).trim().split('\n').filter(Boolean)
  .map(JSON.parse).filter((args) => args[0] === 'outputs');

test('post saves the proof store first and then one cache entry per bundle, naming the stores itself', {skip: process.platform === 'win32' && 'outputs are not captured on Windows'}, async () => {
  const {ctx, state} = await publishingJob();
  // A later step may rewrite the environment; the commands must still read this job's stores.
  ctx.env.STOOP_OUTPUTS_STORE = '/elsewhere';
  ctx.env.STOOP_STORE = '/elsewhere/proofs';
  const lines = await capture(() => finish({...ctx, state}));
  assert.deepEqual(ctx.cacheApi.saves.map((save) => save.key), [state.key, bundleKey(OUTPUT_A), bundleKey(OUTPUT_B)]);
  const stores = ['--store', state.store, '--outputs-store', state.outputs.store];
  const directory = bundleDirectory(state.base);
  assert.deepEqual(await stubCommands(ctx), [
    ['outputs', 'list', ...stores],
    ['outputs', 'bundle', OUTPUT_A, '--into', directory, ...stores],
    ['outputs', 'bundle', OUTPUT_B, '--into', directory, ...stores],
  ]);
  await assert.rejects(access(directory));
  assert.ok(lines.some((line) => line.includes('stoop: outputs: 2 saved')), lines.join('\n'));
  assert.deepEqual(ctx.coreApi.warnings, []);
});

test('post saves no bundle unless the cache holds the proofs that name it', {skip: process.platform === 'win32' && 'outputs are not captured on Windows'}, async () => {
  for (const id of [-1, 0, undefined]) {
    const {ctx, state} = await publishingJob();
    ctx.cacheApi.save = async (paths, key) => { ctx.cacheApi.saves.push({paths, key}); return key === state.key ? id : 1; };
    await capture(() => finish({...ctx, state}));
    assert.deepEqual(ctx.cacheApi.saves.map((save) => save.key), [state.key], `proof save returned ${id}`);
    assert.deepEqual(await stubCommands(ctx), [], `proof save returned ${id}`);
  }
  // Control: an identical store is already in the cache, so the bundles go ahead.
  const same = await publishingJob();
  await rm(path.join(same.state.store, 'proof'));
  await capture(() => finish({...same.ctx, state: same.state}));
  assert.deepEqual(same.ctx.cacheApi.saves.map((save) => save.key), [bundleKey(OUTPUT_A), bundleKey(OUTPUT_B)]);
});

test('a job that cannot write the cache saves nothing, and a write-only job saves bundles although every lookup is refused', {skip: process.platform === 'win32' && 'outputs are not captured on Windows'}, async () => {
  for (const mode of ['read', 'none']) {
    const {ctx, state} = await publishingJob({ACTIONS_CACHE_MODE: mode});
    await capture(() => finish({...ctx, state}));
    assert.deepEqual(ctx.cacheApi.saves, [], mode);
    assert.deepEqual(await stubCommands(ctx), [], mode);
  }
  const {ctx, state} = await publishingJob({ACTIONS_CACHE_MODE: 'write-only'});
  ctx.cacheApi.resolve = async () => { throw new Error('HTTP 403: cache read denied'); };
  await capture(() => finish({...ctx, state}));
  assert.deepEqual(ctx.cacheApi.saves.map((save) => save.key), [state.key, bundleKey(OUTPUT_A), bundleKey(OUTPUT_B)]);
});

test('a bundle that cannot be made or saved costs a note, never the job', {skip: process.platform === 'win32' && 'outputs are not captured on Windows'}, async () => {
  const failing = await publishingJob({}, {STUB_BUNDLE_FAIL: '1'});
  const lines = await capture(() => finish({...failing.ctx, state: failing.state}));
  assert.deepEqual(failing.ctx.cacheApi.saves.map((save) => save.key), [failing.state.key]);
  assert.deepEqual(failing.ctx.coreApi.warnings, []);
  assert.ok(lines.some((line) => line.includes('could not be made')), lines.join('\n'));
  const refused = await publishingJob();
  const original = refused.ctx.cacheApi.save;
  refused.ctx.cacheApi.save = async (paths, key) => {
    if (key.startsWith('stoop-outputs-v2-')) throw new Error('Unable to reserve cache: quota');
    return original.call(refused.ctx.cacheApi, paths, key);
  };
  const quota = await capture(() => finish({...refused.ctx, state: refused.state}));
  assert.deepEqual(refused.ctx.coreApi.warnings, []);
  assert.ok(quota.some((line) => line.includes('was not saved: Unable to reserve cache: quota')), quota.join('\n'));
  assert.deepEqual(refused.ctx.cacheApi.saves.map((save) => save.key), [refused.state.key]);
});
