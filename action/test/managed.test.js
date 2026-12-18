import test from 'node:test';
import assert from 'node:assert/strict';
import {chmod, mkdir, mkdtemp, readFile, rm, writeFile} from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import {fileURLToPath} from 'node:url';
import {setup, trustedManagedJob} from '../src/main.js';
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
fs.appendFileSync(process.env.TRACE_FILE, JSON.stringify({args, key: !!process.env.STOOP_SECRET_KEY, store: process.env.STOOP_STORE, outputs: process.env.STOOP_OUTPUTS_STORE}) + String.fromCharCode(10));
if (args[0] === '--version') console.log('stoop 1.2.3');
if (args[0] === 'summary') console.log('stoop: totals ' + JSON.stringify({failed: 0}));
if (args[0] === 'report') console.log('stoop: metrics-v1 {}');
if (args[0] === 'relay' && args[1] === 'start' && process.env.FAIL_START) process.exit(1);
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
  assert.ok(calls.some((call) => call.args.join(' ') === 'relay flush --deadline-ms 60000'));
  assert.ok(calls.some((call) => call.args.join(' ') === 'relay stop'));
});

test('the GitHub queue can share its default-branch push, not arbitrary bot work', async (t) => {
  const sender = {login: 'github-merge-queue[bot]', id: 118344674, type: 'Bot'};
  const after = 'a'.repeat(40);
  const f = await fixture(t, {GITHUB_ACTOR: sender.login, GITHUB_ACTOR_ID: String(sender.id), GITHUB_SHA: after});
  const event = {sender, after, repository: repo, ref: f.env.GITHUB_REF, deleted: false};
  f.options.payload = event;
  const allowed = (env, patch) => trustedManagedJob({...f.env, ...env}, {...event, ...patch});
  assert.equal(allowed({}, {}), true);
  assert.equal(allowed({GITHUB_EVENT_NAME: 'merge_group'}, {}), true);
  for (const type of ['User', 'App']) assert.equal(allowed({}, {sender: {...sender, type}}), false);
  for (const login of ['github-actions[bot]', 'other[bot]']) {
    assert.equal(allowed({GITHUB_ACTOR: login}, {sender: {...sender, login}}), false);
  }
  for (const ref of ['refs/heads/other', 'refs/tags/main', 'refs/heads/gh-readonly-queue/main/pr-1']) {
    assert.equal(allowed({GITHUB_REF: ref}, {ref}), false);
  }
  assert.equal(allowed({GITHUB_SERVER_URL: 'https://example.invalid'}, {}), false);
  assert.equal(allowed({GITHUB_ACTOR_ID: '321'}, {}), false);
  assert.equal(allowed({GITHUB_TRIGGERING_ACTOR: 'dependabot[bot]'}, {}), false);
  assert.equal(allowed({}, {sender: {...sender, id: 321}}), false);
  assert.equal(allowed({}, {repository: {...repo, default_branch: ''}}), false);
  assert.equal(allowed({}, {repository: {...repo, id: 456}}), false);
  assert.equal(allowed({}, {ref: 'refs/heads/other'}), false);
  assert.equal(allowed({}, {after: 'b'.repeat(40)}), false);
  assert.equal(allowed({}, {deleted: true}), false);
  const state = await setup(f.options);
  assert.equal(state.managedStarted, process.platform !== 'win32');
  assert.equal(f.vars.STOOP_PASS_MODE, process.platform === 'win32' ? 'off' : 'on');
});

test('failed managed startup and ineligible jobs never access cache or peer sharing', async (t) => {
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

test('trusted requests reject missing and malformed keys; unknown events cannot share', async (t) => {
  for (const bad of ['', 'stoopsk1_wrong', `stoopsk1_${'A'.repeat(42)}B`]) {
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
  const base = {GITHUB_EVENT_NAME: 'push', GITHUB_REPOSITORY: repo.full_name, GITHUB_REPOSITORY_ID: '123', GITHUB_ACTOR: 'developer'};
  assert.equal(trustedManagedJob(base, payload), true);
  assert.equal(trustedManagedJob({...base, GITHUB_EVENT_NAME: 'pull_request_target'}, payload), false);
  assert.equal(trustedManagedJob({...base, GITHUB_ACTOR: 'dependabot[bot]'}, {...payload, sender: {login: 'dependabot[bot]', type: 'Bot'}}), false);
  assert.equal(trustedManagedJob({...base, GITHUB_REPOSITORY_ID: ''}, payload), false);
  assert.equal(trustedManagedJob({...base, GITHUB_EVENT_NAME: 'pull_request'}, {...payload, pull_request: {head: {repo}, base: {repo}}}), true);
  assert.equal(trustedManagedJob({...base, GITHUB_EVENT_NAME: 'merge_group'}, payload), true);
});
