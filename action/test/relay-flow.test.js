import baseTest from 'node:test';
import assert from 'node:assert/strict';
import {chmod, mkdir, mkdtemp, readFile, rm, writeFile} from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import {fileURLToPath} from 'node:url';
import {setup} from '../src/main.js';
import {finish} from '../src/post.js';
import {fingerprint} from '../src/lib/store.js';

// The relay does not run on Windows, and the stub binary these tests drive is a shell script.
const skip = process.platform === 'win32' && 'the relay does not run on Windows';
const test = (name, run) => baseTest(name, {skip}, run);
test.before = baseTest.before;
test.after = baseTest.after;

const actionDir = fileURLToPath(new URL('..', import.meta.url));
const stub = path.join(actionDir, 'fixtures', 'stoop-stub.cjs');
let root, launcher;

test.before(async () => {
  root = await mkdtemp(path.join(os.tmpdir(), 'stoop-relay-flow-'));
  launcher = path.join(root, 'stub');
  await writeFile(launcher, `#!/bin/sh\nexec '${process.execPath}' '${stub}' "$@"\n`);
  await chmod(launcher, 0o755);
});
test.after(async () => { await rm(root, {recursive: true, force: true}); });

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

const cacheApi = {
  async resolve() { return null; },
  async download() {},
  async save() { return 1; },
};

async function context(over = {}, extra = {}) {
  const temp = await mkdtemp(path.join(root, 'run-'));
  const workspace = path.join(temp, 'workspace');
  await mkdir(workspace);
  const env = {PATH: process.env.PATH, RUNNER_TEMP: temp, RUNNER_OS: 'Linux', RUNNER_ARCH: 'X64', GITHUB_EVENT_NAME: 'pull_request',
    GITHUB_REF: 'refs/pull/7/merge', GITHUB_RUN_ATTEMPT: '1', GITHUB_RUN_ID: '500', GITHUB_JOB: 'test', GITHUB_WORKSPACE: workspace,
    GITHUB_REPOSITORY: 'o/r', GITHUB_REPOSITORY_ID: '42', GITHUB_TOKEN: 'job-token', ...over};
  return {env, coreApi: coreFixture(), cacheApi, actionDir, inputMode: '', inputScope: 'test', binary: launcher,
    payload: {repository: {private: true, default_branch: 'main'}}, ...extra};
}

async function capture(operation) {
  const original = console.log;
  const lines = [];
  console.log = (...args) => lines.push(args.join(' '));
  try { await operation(); } finally { console.log = original; }
  return lines;
}

const listedArtifact = {
  id: 10, name: 'stoop-relay-v1-0.4.0-test-Linux-X64-test', size_in_bytes: 900, expired: false,
  created_at: '2026-12-12T10:00:00Z', expires_at: '2999-01-01T00:00:00Z',
  workflow_run: {id: 410, repository_id: 42, head_repository_id: 42},
};

function shareApi(over = {}) {
  const calls = {list: [], download: [], upload: []};
  return {
    calls,
    async list(request) { calls.list.push(request); return over.listed ?? [listedArtifact]; },
    async download({artifact, into}) {
      calls.download.push(artifact.id);
      await mkdir(path.join(into, 'proofs'), {recursive: true});
      await writeFile(path.join(into, 'proofs', 'a.json'), '{}');
    },
    async upload(request) { calls.upload.push(request); return {id: 99}; },
  };
}

test('a private repository takes the proofs other refs shared before its first command, and saves them with the rest', async () => {
  const api = shareApi();
  const ctx = await context({STUB_MERGE_COUNT: '3'}, {shareApi: api});
  let state;
  const lines = await capture(async () => { state = await setup(ctx); });
  assert.equal(api.calls.list.length, 1);
  assert.equal(api.calls.list[0].name, 'stoop-relay-v1-0.4.0-test-Linux-X64-test');
  assert.equal(api.calls.list[0].token, 'job-token');
  assert.deepEqual(api.calls.download, [10]);
  assert.match(lines.join('\n'), /relay: used 1 proof set from other refs \(runs 410\), 3 new proofs/);
  assert.equal(state.share.on, true);
  assert.equal(state.share.merged, 3);
  assert.equal(state.share.name, 'stoop-relay-v1-0.4.0-test-Linux-X64-test');
  assert.equal(state.share.publish, true);
  // The merge is news to this ref's cache, so the post step sees a changed store.
  assert.notEqual(state.fingerprint, await fingerprint(state.store));
  // Nothing about the artifact or the token reaches the later steps of the job.
  assert.equal(Object.values(ctx.coreApi.vars).some((value) => String(value).includes('job-token')), false);
});

test('a job that merged nothing new leaves the cache fingerprint alone', async () => {
  const ctx = await context({STUB_MERGE_COUNT: '0'}, {shareApi: shareApi()});
  const state = await setup(ctx);
  assert.equal(state.share.merged, 0);
  assert.equal(state.fingerprint, await fingerprint(state.store));
});

test('a public repository shares nothing unless it says so', async () => {
  const api = shareApi();
  const ctx = await context({}, {shareApi: api, payload: {repository: {private: false, default_branch: 'main'}}});
  const state = await setup(ctx);
  assert.deepEqual(state.share, {on: false});
  assert.equal(api.calls.list.length, 0);

  const opted = await context({}, {shareApi: api, inputRelay: 'on', payload: {repository: {private: false, default_branch: 'main'}}});
  const stated = await setup(opted);
  assert.equal(stated.share.on, true);
  assert.equal(api.calls.list.length, 1);
});

test('without a token or with a refused listing the job runs as it would without the relay', async () => {
  const denied = {async list() { throw Object.assign(new Error('artifact listing returned HTTP 403'), {status: 403}); }};
  const ctx = await context({}, {shareApi: denied});
  let state;
  const lines = await capture(async () => { state = await setup(ctx); });
  assert.equal(state.shim, false);
  assert.equal(state.share.merged, 0);
  assert.match(lines.join('\n'), /relay unavailable \(HTTP 403\): give this job `permissions: actions: read`/);

  const bare = await context({GITHUB_TOKEN: ''}, {shareApi: shareApi()});
  const bareLines = await capture(async () => { await setup(bare); });
  assert.match(bareLines.join('\n'), /no token to list artifacts with/);
});

test('a cache entry the job refused does not stop the relay, and one it used still does', async () => {
  const restoring = {...cacheApi, async resolve() { return {key: 'stoop-0.4.0-test-Linux-X64-test.600-1', location: 'https://example.invalid/cache'}; }};
  const unpackArchive = async (_archive, stage) => {
    await mkdir(stage, {recursive: true});
    await writeFile(path.join(stage, 'proof'), 'cached');
  };
  const joined = async (verifyCode) => {
    const api = shareApi();
    const ctx = await context({ACTIONS_ID_TOKEN_REQUEST_URL: 'https://example.invalid/', STUB_VERIFY_CODE: verifyCode}, {shareApi: api, cacheApi: restoring, unpackArchive});
    return {api, state: await setup(ctx)};
  };
  // The restored store fails verification: the cache gave nothing, so the older artifact is still asked for.
  const refused = await joined('1');
  assert.equal(refused.state.storeState, 'cold');
  assert.deepEqual(refused.api.calls.download, [10]);
  // The control: a verified store from a newer run already holds what the artifact has.
  const used = await joined('0');
  assert.equal(used.state.storeState, 'restored');
  assert.deepEqual(used.api.calls.download, []);
});

test('the post step shares the long proofs of a changed store as one artifact and cleans up after itself', async () => {
  const api = shareApi({listed: []});
  const ctx = await context({STUB_PACK_PROOFS: '2'}, {shareApi: api, inputRetention: '2'});
  const state = await setup(ctx);
  assert.equal(state.share.baseline !== undefined, true);
  // The job records one more proof, so the eligible proofs differ from the ones it started with.
  ctx.env.STUB_PACK_SALT = 'recorded-here';
  const lines = await capture(async () => { await finish({...ctx, state}); });
  assert.equal(api.calls.upload.length, 1);
  const [upload] = api.calls.upload;
  assert.equal(upload.name, state.share.name);
  assert.equal(upload.retentionDays, 2);
  assert.ok(upload.files.every((file) => file.startsWith(upload.root)));
  assert.equal(upload.files.length, 2);
  assert.match(lines.join('\n'), /relay: shared 2 proofs \(\d+ KiB\) as stoop-relay-v1-0\.4\.0-test-Linux-X64-test \(artifact 99\)/);
  await assert.rejects(readFile(path.join(upload.root, 'proofs', 'key0.json')), /ENOENT/);
});

test('the bundles the pack wrote travel in the same artifact and are reported', async () => {
  const api = shareApi({listed: []});
  const ctx = await context({STUB_PACK_PROOFS: '2', STUB_PACK_BUNDLES: '2', STUB_LOG: path.join(root, 'bundles.log')}, {shareApi: api, outputsPublish: true});
  const state = await setup(ctx);
  ctx.env.STUB_PACK_SALT = 'recorded-here';
  const lines = await capture(async () => { await finish({...ctx, state}); });
  const [upload] = api.calls.upload;
  assert.equal(upload.files.filter((file) => file.includes(`${path.sep}bundles${path.sep}`)).length, 2);
  assert.match(lines.join('\n'), /relay: shared 2 proofs and 2 bundles \(\d+ KiB\)/);
  // The pack reads the bundles through the job's own outputs store and the real proof store.
  const pack = (await readFile(path.join(root, 'bundles.log'), 'utf8')).trim().split('\n').map(JSON.parse)
    .filter((args) => args[0] === 'store' && args[1] === 'pack').pop();
  assert.equal(pack[pack.indexOf('--store') + 1], state.store);
  assert.equal(pack[pack.indexOf('--outputs-store') + 1], state.outputs.store);
});

test('the post step uploads nothing when the eligible proofs are the ones the job started with', async () => {
  const api = shareApi({listed: []});
  const ctx = await context({STUB_PACK_PROOFS: '2'}, {shareApi: api});
  const state = await setup(ctx);
  const lines = await capture(async () => { await finish({...ctx, state}); });
  assert.equal(api.calls.upload.length, 0);
  assert.match(lines.join('\n'), /relay: nothing new to share/);
});

test('runs whose proofs other refs cannot use do not upload, and neither does a job that only checks', async () => {
  for (const [over, expected] of [
    [{GITHUB_EVENT_NAME: 'push', GITHUB_REF: 'refs/heads/main'}, /not sharing proofs from a run of this kind/],
    [{GITHUB_EVENT_NAME: 'schedule', GITHUB_REF: 'refs/heads/main'}, /not sharing proofs from a run of this kind/],
  ]) {
    const api = shareApi({listed: []});
    const ctx = await context({STUB_PACK_PROOFS: '2', ...over}, {shareApi: api});
    const state = await setup(ctx);
    ctx.env.STUB_PACK_SALT = 'changed';
    const lines = await capture(async () => { await finish({...ctx, state}); });
    assert.equal(api.calls.upload.length, 0);
    assert.match(lines.join('\n'), expected);
  }
  const api = shareApi({listed: []});
  const ctx = await context({STUB_PACK_PROOFS: '2', ACTIONS_CACHE_MODE: 'read'}, {shareApi: api});
  const state = await setup(ctx);
  ctx.env.STUB_PACK_SALT = 'changed';
  await capture(async () => { await finish({...ctx, state}); });
  assert.equal(api.calls.upload.length, 0, 'only jobs that can write the cache share');
});

test('a second job of the same run and scope says so instead of failing', async () => {
  const api = shareApi({listed: []});
  api.upload = async () => { throw new Error('Conflict: an artifact with this name already exists on the workflow run'); };
  const ctx = await context({STUB_PACK_PROOFS: '1'}, {shareApi: api});
  const state = await setup(ctx);
  ctx.env.STUB_PACK_SALT = 'changed';
  const lines = await capture(async () => { await finish({...ctx, state}); });
  assert.match(lines.join('\n'), /another job of this run already shared this scope/);
  assert.deepEqual(ctx.coreApi.warnings, []);
});

test('an attestation is asked for only where the job can mint one', async () => {
  const log = path.join(root, 'attest.log');
  const api = shareApi({listed: []});
  const ctx = await context({STUB_PACK_PROOFS: '1', ACTIONS_ID_TOKEN_REQUEST_URL: 'https://example.invalid/', ACTIONS_ID_TOKEN_REQUEST_TOKEN: 't', STUB_LOG: log}, {shareApi: api});
  const state = await setup(ctx);
  ctx.env.STUB_PACK_SALT = 'changed';
  await capture(async () => { await finish({...ctx, state}); });
  const commands = (await readFile(log, 'utf8')).trim().split('\n').map(JSON.parse);
  assert.ok(commands.some((args) => args[0] === 'store' && args[1] === 'attest' && args.includes('--store')));
  assert.ok(api.calls.upload[0].files.some((file) => file.endsWith('attest-v1.json')));
});
