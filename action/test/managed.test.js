import test from 'node:test';
import assert from 'node:assert/strict';
import {chmod, mkdir, mkdtemp, readFile, rm, writeFile} from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import {fileURLToPath} from 'node:url';
import {setup} from '../src/main.js';
import {ownRun} from '../src/lib/own-run.js';
import {finish} from '../src/post.js';

const actionDir = fileURLToPath(new URL('..', import.meta.url));
const key = `stoopsk1_${Buffer.alloc(32, 7).toString('base64url')}`;
const repo = {id: 123, full_name: 'owner/repo', default_branch: 'main'};
const payload = {repository: repo, sender: {login: 'developer', type: 'User'}};

async function fixture(t, extra = {}) {
  const root = await mkdtemp(path.join(os.tmpdir(), 'stoop-managed-action-'));
  t.after(() => rm(root, {recursive: true, force: true}));
  const workspace = path.join(root, 'workspace');
  await mkdir(workspace);
  const binary = path.join(root, 'stoop-test');
  const trace = path.join(root, 'trace');
  await writeFile(binary, `#!${process.execPath}\n${String.raw`
const fs = require('node:fs');
const args = process.argv.slice(2);
fs.appendFileSync(process.env.TRACE_FILE, JSON.stringify({args, finalize: process.env.STOOP_FINALIZE_JOB, key: !!process.env.STOOP_SECRET_KEY, token: !!process.env['INPUT_GITHUB-TOKEN'], store: process.env.STOOP_STORE, outputs: process.env.STOOP_OUTPUTS_STORE}) + String.fromCharCode(10));
if (args[0] === '--version') console.log('stoop 1.2.3');
if (args[0] === 'summary') console.log('stoop: totals ' + JSON.stringify({failed: 0}));
if (args[0] === 'report') console.log('stoop: metrics-v1 {}');
if (args[0] === 'relay' && args[1] === 'start') {
  if (process.env.FAIL_START) process.exit(1);
  // A private project's job with no key is declined: one line, exit 0, no relay.
  if (process.env.PRIVATE_PROJECT && !process.env.STOOP_SECRET_KEY) {
    console.error('stoop: shared passes off: this project needs a STOOP_SECRET_KEY secret to share passes; passes stay local');
  } else {
    fs.mkdirSync(process.env.RUNNER_TEMP + '/stoop', {recursive: true});
    fs.writeFileSync(process.env.RUNNER_TEMP + '/stoop/relay.sock', '');
  }
}
`}`);
  await chmod(binary, 0o755);
  const vars = {};
  const saved = {};
  const coreApi = {
    exportVariable: (name, value) => { vars[name] = value; },
    saveState: (name, value) => { saved[name] = value; },
    getState: (name) => saved[name] ?? '',
    addPath: () => {}, warning: () => {}, notice: () => {},
  };
  const cacheApi = {resolve: () => { throw Error('cache read'); }, save: () => { throw Error('cache write'); },
    available: () => { throw Error('cache access'); }};
  const env = {PATH: process.env.PATH, RUNNER_TEMP: root, RUNNER_OS: 'Linux', RUNNER_ARCH: 'X64',
    GITHUB_WORKSPACE: workspace, GITHUB_SERVER_URL: 'https://github.com', GITHUB_EVENT_NAME: 'push',
    GITHUB_REPOSITORY: repo.full_name, GITHUB_REPOSITORY_ID: '123', GITHUB_ACTOR: 'developer',
    GITHUB_REF: 'refs/heads/main', GITHUB_RUN_ATTEMPT: '1', GITHUB_RUN_ID: '42', GITHUB_JOB: 'test',
    ACTIONS_ID_TOKEN_REQUEST_URL: 'https://example.invalid/token', ACTIONS_ID_TOKEN_REQUEST_TOKEN: 'request-token',
    STOOP_SECRET_KEY: key, TRACE_FILE: trace, ...extra};
  const options = {env, coreApi, cacheApi, actionDir, binary, inputMode: '', inputScope: 'test',
    inputSharedPasses: 'managed', outputsRelay: true, outputsPublish: true, payload,
    startRelay: () => { throw Error('peer relay called'); },
    shareApi: {upload: () => { throw Error('peer upload called'); }, download: () => { throw Error('peer download called'); }}};
  if (process.platform === 'win32') {
    env.RUNNER_OS = 'Windows';
    options.binary = '';
  }
  return {options, env, vars, saved, trace};
}

async function records(trace) {
  return (await readFile(trace, 'utf8')).trim().split('\n').map((line) => JSON.parse(line));
}

test('managed action keeps credentials in the sealed relay and unsupported runners local', async (t) => {
  const f = await fixture(t, {STOOP_OUTPUTS_RELAY: '/inherited', STOOP_PEER_RELAY: '1', STOOP_OUTPUTS_STORE: '/inherited'});
  const state = await setup(f.options);
  if (process.platform === 'win32') {
    assert.equal(state.shim, true);
    assert.equal(state.managedStarted, false);
    assert.equal(f.vars.STOOP_PASS_MODE, 'off');
    assert.equal(f.vars.STOOP_PASS, '');
    assert.equal(f.vars.STOOP_PEER_RELAY, '');
    assert.equal(f.vars.STOOP_OUTPUTS_RELAY, '');
    assert.equal(f.vars.STOOP_PASS_SEALED, '1');
    assert.equal(f.env.STOOP_SECRET_KEY, undefined);
    assert.equal(JSON.stringify(f.saved).includes(key), false);
    await finish({env: f.env, coreApi: f.options.coreApi, cacheApi: f.options.cacheApi});
    await assert.rejects(readFile(f.trace), {code: 'ENOENT'});
    return;
  }
  assert.equal(state.managedStarted, true);
  assert.equal(f.vars.STOOP_PASS_SEALED, '1');
  assert.equal(f.vars.STOOP_PASS_MODE, 'on');
  assert.equal(f.vars.STOOP_PASS, path.join(f.env.RUNNER_TEMP, 'stoop', 'relay.sock'));
  assert.equal(f.vars.STOOP_OUTPUTS_RELAY, '');
  assert.equal(f.vars.STOOP_PEER_RELAY, '');
  assert.equal(f.vars.STOOP_OUTPUTS_STORE, path.join(f.env.RUNNER_TEMP, 'stoop', 'managed', 'outputs'));
  assert.equal(f.env.STOOP_SECRET_KEY, undefined);
  assert.equal(JSON.stringify(f.saved).includes(key), false);
  await finish({env: {...f.env, ...f.vars, STOOP_SECRET_KEY: key}, coreApi: f.options.coreApi, cacheApi: f.options.cacheApi});
  const calls = await records(f.trace);
  assert.deepEqual(calls.filter((call) => call.key).map((call) => call.args), [['relay', 'start', '--managed']]);
  assert.ok(calls.some((call) => call.args[0] === 'summary'));
  assert.ok(calls.some((call) => call.args[0] === 'report'));
  assert.deepEqual(calls.filter((call) => call.finalize === '1').map((call) => call.args),
    [['relay', 'flush', '--deadline-ms', '60000']]);
  assert.ok(calls.some((call) => call.args.join(' ') === 'relay stop'));
});

test('only a default-branch run publishes what recorders need', {skip: process.platform === 'win32'}, async (t) => {
  for (const [name, event, ref, published] of [
    ['default branch push', 'push', 'refs/heads/main', true],
    ['branch push', 'push', 'refs/heads/topic', false],
    ['pull_request_target', 'pull_request_target', 'refs/heads/main', false],
  ]) {
    const f = await fixture(t, {GITHUB_EVENT_NAME: event, GITHUB_REF: ref});
    f.env.GITHUB_EVENT_PATH = path.join(f.env.RUNNER_TEMP, 'event.json');
    await writeFile(f.env.GITHUB_EVENT_PATH, JSON.stringify({repository: {default_branch: 'main'}}));
    await mkdir(path.join(f.env.RUNNER_TEMP, 'stoop'), {recursive: true});
    await writeFile(path.join(f.env.RUNNER_TEMP, 'stoop', 'signed-ci.json'), '{"v":1}');
    const uploads = [];
    await finish({env: f.env, coreApi: f.options.coreApi, cacheApi: f.options.cacheApi,
      state: {mode: 'on', scope: 'test', shim: false, managed: true, store: f.env.RUNNER_TEMP, file: f.options.binary},
      shareApi: {upload: async (artifact) => uploads.push(artifact.name)}});
    assert.deepEqual(uploads, published ? ['stoop-signed-ci-v1'] : [], name);
  }
});

test('every run of the repository shares; runs carrying outside code do not', () => {
  const env = {GITHUB_REPOSITORY_ID: '123', GITHUB_ACTOR: 'other[bot]'};
  const ours = {id: 123};
  const fork = {id: 456};
  const allowed = (event, body = {}) => ownRun({...env, GITHUB_EVENT_NAME: event}, body);
  for (const event of ['push', 'merge_group', 'workflow_dispatch', 'schedule', 'release', 'repository_dispatch']) {
    assert.equal(allowed(event), true, event);
  }
  for (const event of ['pull_request', 'pull_request_review', 'pull_request_review_comment']) {
    assert.equal(allowed(event, {pull_request: {head: {repo: ours}}}), true, event);
    assert.equal(allowed(event, {pull_request: {head: {repo: fork}}}), false, event);
    assert.equal(allowed(event), false, event);
  }
  for (const event of ['pull_request_target', 'issue_comment', 'workflow_run', 'issues']) {
    assert.equal(allowed(event, {pull_request: {head: {repo: ours}}, workflow_run: {head_repository: ours}}), false, event);
  }
  assert.equal(ownRun({GITHUB_EVENT_NAME: 'push'}, {}), false);
});

test('a Dependabot run without the secret runs unshared instead of failing', async (t) => {
  const f = await fixture(t, {STOOP_SECRET_KEY: '', GITHUB_ACTOR: 'dependabot[bot]', PRIVATE_PROJECT: '1'});
  if (process.platform === 'win32') f.options.binary = path.join(f.env.RUNNER_TEMP, 'unused.cmd');
  const notices = [];
  f.options.coreApi.notice = (message) => notices.push(message);
  const state = await setup(f.options);
  assert.equal(state.managedStarted, false);
  if (process.platform !== 'win32') {
    assert.equal(f.vars.STOOP_PASS_MODE, 'off');
    assert.ok(notices.some((message) => message.includes('Dependabot secrets')));
  }
});

test('a public project shares through the hosted service with no key', {skip: process.platform === 'win32'}, async (t) => {
  for (const inputSharedPasses of ['', 'managed']) {
    const f = await fixture(t, {STOOP_SECRET_KEY: ''});
    // No cache or artifact access: the passes come from the service.
    const state = await setup({...f.options, inputSharedPasses, inputScope: ''});
    assert.equal(state.managedStarted, true, inputSharedPasses);
    assert.equal(state.scope, 'test');
    assert.equal(f.vars.STOOP_PASS_MODE, 'on');
    assert.equal(f.vars.STOOP_PASS_SEALED, '1');
    assert.equal(f.vars.STOOP_PASS_FINALIZER, '1');
    assert.equal(f.vars.STOOP_PASS, path.join(f.env.RUNNER_TEMP, 'stoop', 'relay.sock'));
    assert.equal(f.vars.STOOP_STORE, path.join(f.env.RUNNER_TEMP, 'stoop', 'managed', 'store'));
    await finish({env: {...f.env, ...f.vars}, coreApi: f.options.coreApi, cacheApi: f.options.cacheApi, state});
    const calls = await records(f.trace);
    assert.equal(calls.some((call) => call.key), false);
    assert.ok(calls.some((call) => call.args.join(' ') === 'relay flush --deadline-ms 60000'));
  }
});

test('a step that says how it shares is left alone', {skip: process.platform === 'win32'}, async (t) => {
  for (const extra of [{STOOP_PASS_MODE: 'off'}, {STOOP_PASS_URL: 'https://passes.example.org'},
    {ACTIONS_ID_TOKEN_REQUEST_URL: ''}]) {
    const f = await fixture(t, extra);
    const cacheApi = {resolve: async () => null, save: async () => 1, available: () => true};
    const state = await setup({...f.options, inputSharedPasses: '', inputRelay: 'off', outputsRelay: false,
      outputsPublish: false, cacheApi});
    assert.equal(state.managed, false, JSON.stringify(extra));
    assert.equal((await records(f.trace)).some((call) => call.args[0] === 'relay'), false);
    // Only a job that names nothing is told to share nothing.
    assert.equal(f.vars.STOOP_PASS_MODE, 'ACTIONS_ID_TOKEN_REQUEST_URL' in extra ? 'off' : undefined);
  }
});

test('a project the service does not admit uses the cache and starts nothing later', {skip: process.platform === 'win32'}, async (t) => {
  for (const extra of [{STOOP_SECRET_KEY: '', PRIVATE_PROJECT: '1'}, {FAIL_START: '1'}]) {
    const f = await fixture(t, extra);
    let restores = 0;
    const cacheApi = {resolve: async () => { restores += 1; return null; }, save: async () => 1, available: () => true};
    const state = await setup({...f.options, inputSharedPasses: '', inputRelay: 'off', outputsRelay: false,
      outputsPublish: false, cacheApi});
    assert.equal(state.managed, false, JSON.stringify(extra));
    assert.equal(state.managedStarted, false);
    assert.equal(state.store, path.join(f.env.RUNNER_TEMP, 'stoop', 'store'));
    assert.ok(restores > 0);
    assert.equal(f.vars.STOOP_PASS_MODE, 'off');
    assert.equal(f.vars.STOOP_PASS_SEALED, undefined);
  }
});

test('failed managed startup and ineligible jobs never access cache or peer sharing', async (t) => {
  // A malformed key is a configuration error; a missing one never is.
  for (const scenario of ['failed', 'fork']) {
    const f = await fixture(t, scenario === 'failed' ? {FAIL_START: '1'} : {});
    if (scenario === 'fork') {
      f.env.GITHUB_EVENT_NAME = 'pull_request';
      f.options.payload = {...payload, pull_request: {head: {repo: {id: 456, full_name: 'other/fork'}}, base: {repo}}};
    }
    const state = await setup(f.options);
    assert.equal(state.managedStarted, false);
    assert.equal(f.vars.STOOP_PASS_MODE, 'off');
    assert.equal(f.vars.STOOP_PASS_SEALED, '1');
    await finish({env: {...f.env, ...f.vars}, coreApi: f.options.coreApi, cacheApi: f.options.cacheApi});
    if (process.platform === 'win32') {
      assert.equal(state.shim, true);
      await assert.rejects(readFile(f.trace), {code: 'ENOENT'});
      continue;
    }
    const calls = await records(f.trace);
    assert.equal(calls.filter((call) => call.key).length, scenario === 'failed' ? 1 : 0);
    assert.equal(calls.some((call) => call.args[1] === 'flush'), false);
  }
});

test('an invalid managed scope names the fix and keeps the relay off', async (t) => {
  for (const inputScope of ['bad/name', 'x'.repeat(129)]) {
    const f = await fixture(t);
    const warnings = [];
    f.options.coreApi.warning = (message) => warnings.push(message);
    const state = await setup({...f.options, inputScope});
    assert.equal(state.managedStarted, false);
    assert.equal(f.vars.STOOP_PASS_MODE, 'off');
    assert.equal(f.vars.STOOP_PASS, '');
    assert.ok(warnings.some((msg) => msg.includes('managed sharing is off: set with.scope')));
    assert.equal(f.env.STOOP_SECRET_KEY, undefined);
  }
});

test('trusted managed requests reject malformed keys and accept a missing one', {timeout: 60000}, async (t) => {
  const missing = await fixture(t, {STOOP_SECRET_KEY: ''});
  if (process.platform === 'win32') missing.options.binary = path.join(missing.env.RUNNER_TEMP, 'unused.cmd');
  await setup(missing.options);
  for (const bad of ['stoopsk1_wrong', `stoopsk1_${'A'.repeat(42)}B`]) {
    const f = await fixture(t, {STOOP_SECRET_KEY: bad});
    if (process.platform !== 'win32') {
      await assert.rejects(setup(f.options), /valid STOOP_SECRET_KEY/);
    } else {
      f.options.binary = path.join(f.env.RUNNER_TEMP, 'unused.cmd');
      const state = await setup(f.options);
      assert.equal(state.managedStarted, false);
    }
    assert.equal(f.env.STOOP_SECRET_KEY, undefined);
  }
});
