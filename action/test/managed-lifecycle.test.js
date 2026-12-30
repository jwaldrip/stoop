import test from 'node:test';
import assert from 'node:assert/strict';
import {chmod, mkdir, mkdtemp, readFile, rm, writeFile} from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import {fileURLToPath} from 'node:url';
import {setup} from '../src/main.js';
import {finish} from '../src/post.js';

const actionDir = fileURLToPath(new URL('..', import.meta.url));
const key = `stoopsk1_${Buffer.alloc(32, 9).toString('base64url')}`;
const repo = {id: 123, full_name: 'owner/repo', default_branch: 'main'};
const payload = {repository: repo, sender: {login: 'developer', type: 'User'}};

async function fixture(t, extra = {}) {
  const root = await mkdtemp(path.join(os.tmpdir(), 'stoop-action-lifecycle-'));
  t.after(() => rm(root, {recursive: true, force: true}));
  const binary = path.join(root, 'stoop-fake');
  const trace = path.join(root, 'trace');
  await writeFile(binary, `#!${process.execPath}\n${String.raw`
const fs = require('node:fs');
const args = process.argv.slice(2);
fs.appendFileSync(process.env.TRACE_FILE, JSON.stringify({args, store: process.env.STOOP_STORE, outputs: process.env.STOOP_OUTPUTS_STORE, key: !!process.env.STOOP_SECRET_KEY}) + String.fromCharCode(10));
if (args[0] === '--version') console.log('stoop 1.2.3');
if (args[0] === 'summary') console.log('stoop: totals {"failed":0}');
if (args[0] === 'relay' && args[1] === 'start') {
  fs.mkdirSync(process.env.RUNNER_TEMP + '/stoop', {recursive: true});
  fs.writeFileSync(process.env.RUNNER_TEMP + '/stoop/relay.sock', '');
}
`}`);
  await chmod(binary, 0o755);
  const core = {vars: {}, state: {}};
  core.exportVariable = (name, value) => { core.vars[name] = value; };
  core.saveState = (name, value) => { core.state[name] = value; };
  core.getState = (name) => core.state[name] ?? '';
  core.addPath = () => {};
  core.warning = () => {};
  core.notice = () => {};
  const cache = {saved: [], async resolve() { return null; }, available() { return true; },
    async save(paths) { this.saved.push(paths); return 1; }};
  const env = {PATH: process.env.PATH, RUNNER_TEMP: root, RUNNER_OS: 'Linux', RUNNER_ARCH: 'X64',
    GITHUB_WORKSPACE: root, GITHUB_SERVER_URL: 'https://github.com', GITHUB_EVENT_NAME: 'push',
    GITHUB_REPOSITORY: repo.full_name, GITHUB_REPOSITORY_ID: '123', GITHUB_ACTOR: 'developer',
    GITHUB_REF: 'refs/heads/main', GITHUB_RUN_ATTEMPT: '1', GITHUB_RUN_ID: '42', GITHUB_JOB: 'test',
    TRACE_FILE: trace, STOOP_REPORT: 'off', ...extra};
  return {root, trace, env, core, cache, options: {env, coreApi: core, cacheApi: cache, actionDir, binary,
    inputScope: 'test', inputMode: '', inputSharedPasses: 'managed', inputRelay: 'off', outputsRelay: false,
    outputsPublish: false, payload}};
}

async function calls(trace) {
  return (await readFile(trace, 'utf8')).trim().split('\n').map((line) => JSON.parse(line));
}

test('off and unsupported managed jobs do not require the secret', async (t) => {
  const off = await fixture(t);
  off.options.inputMode = 'off';
  const offState = await setup(off.options);
  assert.equal(offState.mode, 'off');
  assert.equal(offState.managedStarted, false);
  assert.equal(off.core.vars.STOOP_PASS_SEALED, '1');
  assert.equal(off.cache.saved.length, 0);
  const windows = await fixture(t, {RUNNER_OS: 'Windows'});
  windows.options.binary = path.join(windows.root, 'unused.cmd');
  const winState = await setup(windows.options);
  assert.equal(winState.managedStarted, false);
  assert.equal(windows.core.vars.STOOP_PASS_MODE, 'off');
  assert.equal(windows.core.vars.STOOP_PEER_RELAY, '');
  assert.equal(windows.core.vars.STOOP_OUTPUTS_RELAY, '');
  await finish({env: windows.env, coreApi: windows.core, cacheApi: windows.cache, state: winState});
  assert.equal(windows.cache.saved.length, 0);
});

test('managed stores are never captured by a legacy action post step', {skip: process.platform === 'win32'}, async (t) => {
  const f = await fixture(t);
  f.options.inputSharedPasses = '';
  f.env.STOOP_OUTPUTS_STORE = path.join(f.root, 'legacy-outputs');
  const legacy = await setup(f.options);
  f.options.inputSharedPasses = 'managed';
  f.env.STOOP_SECRET_KEY = key;
  const managed = await setup(f.options);
  const privateRoot = path.join(f.root, 'stoop', 'managed');
  assert.equal(managed.store, path.join(privateRoot, 'store'));
  assert.equal(managed.outputs.store, path.join(privateRoot, 'outputs'));
  assert.notEqual(legacy.store, managed.store);
  for (const dir of [legacy.store, managed.store, managed.outputs.store]) await mkdir(dir, {recursive: true});
  await writeFile(path.join(legacy.store, 'legacy'), 'legacy');
  await writeFile(path.join(managed.store, 'private-proof'), 'private-proof');
  await writeFile(path.join(managed.outputs.store, 'private-output'), 'private-output');
  await finish({env: f.env, coreApi: f.core, cacheApi: f.cache, state: legacy});
  assert.equal(f.cache.saved.length, 1);
  assert.ok(f.cache.saved[0][0].startsWith(`${legacy.store}${path.sep}`));
  assert.ok(!f.cache.saved[0].some((entry) => entry.includes(privateRoot)));
  const postCalls = (await calls(f.trace)).filter((call) => ['summary', 'prune'].includes(call.args[0]));
  assert.ok(postCalls.length > 0);
  assert.ok(postCalls.every((call) => call.store === legacy.store && call.outputs === path.join(f.root, 'legacy-outputs')));
  assert.equal(await readFile(path.join(managed.store, 'private-proof'), 'utf8'), 'private-proof');
  assert.equal(await readFile(path.join(managed.outputs.store, 'private-output'), 'utf8'), 'private-output');
  await finish({env: f.env, coreApi: f.core, cacheApi: f.cache, state: managed});
});

test('legacy setup cannot inherit the preceding managed outputs store', {skip: process.platform === 'win32'}, async (t) => {
  const f = await fixture(t, {STOOP_SECRET_KEY: key});
  const managed = await setup(f.options);
  await mkdir(managed.outputs.store, {recursive: true});
  await writeFile(path.join(managed.outputs.store, 'private-output'), 'private-output');
  f.options.inputSharedPasses = '';
  const legacy = await setup(f.options);
  assert.equal(legacy.postOutputsStore, '');
  assert.equal(f.core.vars.STOOP_OUTPUTS_STORE, '');
  await finish({env: f.env, coreApi: f.core, cacheApi: f.cache, state: legacy});
  assert.equal(await readFile(path.join(managed.outputs.store, 'private-output'), 'utf8'), 'private-output');
  await finish({env: f.env, coreApi: f.core, cacheApi: f.cache, state: managed});
});

test('trusted managed producers ignore cache write mode but forks never use the service', {skip: process.platform === 'win32'}, async (t) => {
  const trusted = await fixture(t, {STOOP_SECRET_KEY: key, ACTIONS_CACHE_MODE: 'none'});
  const state = await setup(trusted.options);
  assert.equal(state.role, 'record');
  assert.equal(state.managedStarted, true);
  assert.notEqual(trusted.core.vars.STOOP_NO_RECORD, '1');
  await finish({env: trusted.env, coreApi: trusted.core, cacheApi: trusted.cache, state});
  assert.equal(trusted.cache.saved.length, 0);
  const fork = await fixture(t, {ACTIONS_CACHE_MODE: 'none', GITHUB_EVENT_NAME: 'pull_request'});
  fork.options.payload = {...payload, pull_request: {base: {repo}, head: {repo: {id: 456, full_name: 'other/fork'}}}};
  const forkState = await setup(fork.options);
  assert.equal(forkState.managedStarted, false);
  assert.equal(fork.core.vars.STOOP_PASS_MODE, 'off');
  assert.ok((await calls(fork.trace)).every((call) => call.args[0] !== 'relay'));
  await finish({env: fork.env, coreApi: fork.core, cacheApi: fork.cache, state: forkState});
  assert.equal(fork.cache.saved.length, 0);
});
