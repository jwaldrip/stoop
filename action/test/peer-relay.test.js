import baseTest from 'node:test';
import assert from 'node:assert/strict';
import {execFile as execFileCallback} from 'node:child_process';
import {createServer} from 'node:http';
import net from 'node:net';
import {access, chmod, mkdir, mkdtemp, readdir, readFile, rm, writeFile} from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import {promisify} from 'node:util';
import {fileURLToPath} from 'node:url';
import {setup} from '../src/main.js';
import {finish} from '../src/post.js';
import {createRelayDispatcher, serveRelay} from '../src/lib/outputs-relay.js';
import {
  commandScope, keyHash, passArtifactName, seedDirectory,
} from '../src/lib/relay-artifacts.js';
import {guardCounts} from '../src/lib/peer-relay.js';
import {startRelay, stopRelay} from '../src/lib/relay-launch.js';
import {runBinary} from '../src/lib/install.js';
import {childEnv} from '../src/lib/child-env.js';

const execFile = promisify(execFileCallback);
const skip = process.platform === 'win32' && 'the relay does not run on Windows';
const test = (name, run) => baseTest(name, {skip}, run);
test.before = baseTest.before;
test.after = baseTest.after;

const actionDir = fileURLToPath(new URL('..', import.meta.url));
const stubPath = path.join(actionDir, 'fixtures', 'stoop-stub.cjs');
const relayScript = path.join(actionDir, 'src', 'relay.js');

let root;
let launcher;

test.before(async () => {
  // The per-user macOS temp prefix alone can push the nested relay
  // sockets past sockaddr_un.sun_path. Keep the whole fixture tree short.
  const parent = process.platform === 'win32' ? os.tmpdir() : '/tmp';
  root = await mkdtemp(path.join(parent, 'stoop-peer-relay-'));
  launcher = path.join(root, 'stub');
  await writeFile(launcher, `#!/bin/sh\nexec '${process.execPath}' '${stubPath}' "$@"\n`);
  await chmod(launcher, 0o755);
});

test.after(async () => {
  await rm(root, {recursive: true, force: true});
});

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

const noopCache = {
  async resolve() { return null; },
  async download() {},
  async save() { return 1; },
};

/** In-memory artifact mirror keyed by artifact id and supporting duplicate conflict detection. */
function fakeMirror(over = {}) {
  let nextId = 100;
  const artifacts = [];
  const calls = {list: [], download: [], upload: []};
  return {
    artifacts,
    calls,
    seed(artifact, files) {
      artifacts.push({artifact, files});
    },
    async list({env, token, name, page = 1, nextUrl, timeoutMs, signal}) {
      calls.list.push({name, token, page, nextUrl, timeoutMs, repo: env.GITHUB_REPOSITORY});
      if (over.onList) return over.onList({env, token, name, page, nextUrl, timeoutMs, signal, artifacts});
      const matching = artifacts.filter((entry) => entry.artifact.name === name).map((entry) => entry.artifact);
      const start = (page - 1) * 100;
      const slice = matching.slice(start, start + 100);
      Object.defineProperty(slice, 'rate', {
        value: over.rate ?? {limit: 15000, remaining: 4000, used: 11000, reset: Math.floor(Date.now() / 1000) + 3600},
      });
      Object.defineProperty(slice, 'totalCount', {value: matching.length});
      return slice;
    },
    async download({artifact, into, token, signal}) {
      calls.download.push({id: artifact.id, token});
      if (over.onDownload) return over.onDownload({artifact, into, token, signal});
      const entry = artifacts.find((item) => item.artifact.id === artifact.id);
      if (!entry) {
        const error = new Error('Artifact not found');
        error.status = 404;
        error.name = 'ArtifactNotFoundError';
        throw error;
      }
      for (const [relative, content] of Object.entries(entry.files)) {
        await mkdir(path.dirname(path.join(into, relative)), {recursive: true});
        await writeFile(path.join(into, relative), content);
      }
    },
    async upload({name, files, root: uploadRoot, retentionDays}) {
      const captured = {};
      for (const file of files) {
        captured[path.relative(uploadRoot, file).split(path.sep).join('/')] = await readFile(file);
      }
      calls.upload.push({name, files: Object.keys(captured).sort(), retentionDays});
      if (over.onUpload) return over.onUpload({name, files, root: uploadRoot, retentionDays, captured});
      const runId = Number(over.runId || 400);
      if (artifacts.some((entry) => entry.artifact.name === name && entry.artifact.workflow_run?.id === runId)) {
        const err = new Error('Conflict: an artifact with this name already exists on the workflow run');
        err.status = 409;
        throw err;
      }
      const id = ++nextId;
      const bytes = Object.values(captured).reduce((sum, buf) => sum + buf.length, 0);
      artifacts.push({
        artifact: {
          id,
          name,
          size_in_bytes: Math.max(1, bytes),
          expired: false,
          created_at: new Date(1797100000000 + id * 1000).toISOString(),
          expires_at: '2999-01-01T00:00:00Z',
          workflow_run: {
            id: runId,
            repository_id: Number(over.repositoryId ?? 42),
            head_repository_id: Number(over.headRepositoryId ?? 42),
            head_branch: over.branch ?? 'feature-a',
          },
        },
        files: captured,
      });
      return {id, size: bytes};
    },
  };
}

async function makeWorkspace(name, extraEnv = {}) {
  const dir = await mkdtemp(path.join(root, `${name}-`));
  const base = path.join(dir, 'stoop');
  const store = path.join(base, 'store');
  const outputsStore = path.join(base, 'outputs');
  const relayDir = path.join(base, 'relay');
  const incoming = path.join(relayDir, 'incoming');
  const work = path.join(relayDir, 'work');
  const workspace = path.join(dir, 'workspace');
  await mkdir(store, {recursive: true});
  await mkdir(outputsStore, {recursive: true});
  await mkdir(incoming, {recursive: true});
  await mkdir(work, {recursive: true});
  await mkdir(workspace, {recursive: true});
  const env = {
    PATH: process.env.PATH,
    RUNNER_TEMP: dir,
    RUNNER_OS: 'Linux',
    RUNNER_ARCH: 'X64',
    GITHUB_WORKSPACE: workspace,
    GITHUB_REPOSITORY: 'o/r',
    GITHUB_REPOSITORY_ID: '42',
    GITHUB_RUN_ID: '500',
    GITHUB_RUN_ATTEMPT: '1',
    GITHUB_JOB: 'job-a',
    GITHUB_EVENT_NAME: 'push',
    GITHUB_REF: 'refs/heads/feature-a',
    ...extraEnv,
  };
  return {dir, base, store, outputsStore, relayDir, incoming, work, workspace, env};
}

function stubRunner(baseEnv) {
  const invocations = [];
  const run = async (bin, args, {oidc = false, signal, timeoutMs = 30000} = {}) => {
    const spawnEnv = childEnv(baseEnv);
    delete spawnEnv.GITHUB_TOKEN;
    if (oidc) {
      if (baseEnv.ACTIONS_ID_TOKEN_REQUEST_URL) spawnEnv.ACTIONS_ID_TOKEN_REQUEST_URL = baseEnv.ACTIONS_ID_TOKEN_REQUEST_URL;
      if (baseEnv.ACTIONS_ID_TOKEN_REQUEST_TOKEN) spawnEnv.ACTIONS_ID_TOKEN_REQUEST_TOKEN = baseEnv.ACTIONS_ID_TOKEN_REQUEST_TOKEN;
    }
    invocations.push({
      bin,
      args,
      oidc,
      seenSecrets: ['ACTIONS_RUNTIME_TOKEN', 'ACTIONS_ID_TOKEN_REQUEST_TOKEN', 'ACTIONS_ID_TOKEN_REQUEST_URL', 'INPUT_GITHUB-TOKEN', 'GITHUB_TOKEN']
        .filter((k) => spawnEnv[k] !== undefined),
    });
    return runBinary(bin, args, {env: spawnEnv, signal, timeout: timeoutMs, windowsHide: true});
  };
  return {run, invocations};
}

function exchange(socket, request) {
  return new Promise((resolve, reject) => {
    const connection = net.connect(socket);
    const chunks = [];
    connection.on('data', (chunk) => chunks.push(chunk));
    connection.on('error', reject);
    connection.on('close', () => {
      const all = Buffer.concat(chunks);
      if (all.length === 0) return resolve(null);
      const length = all.readUInt32BE(0);
      assert.equal(all.length, 4 + length);
      resolve(JSON.parse(all.subarray(4).toString('utf8')));
    });
    connection.on('connect', () => {
      const body = Buffer.from(JSON.stringify(request), 'utf8');
      const prefix = Buffer.alloc(4);
      prefix.writeUInt32BE(body.length);
      connection.write(Buffer.concat([prefix, body]));
    });
  });
}

async function captureLogs(fn) {
  const origLog = console.log;
  const origErr = console.error;
  const lines = [];
  console.log = (...parts) => lines.push(parts.join(' '));
  console.error = (...parts) => lines.push(parts.join(' '));
  try {
    const value = await fn();
    return {value, lines};
  } finally {
    console.log = origLog;
    console.error = origErr;
  }
}

const DIGEST_A = `p-${'a'.repeat(32)}`;
const DIGEST_B = `p-${'b'.repeat(32)}`;
const BUNDLE_HEX = 'c'.repeat(64);

test('uploads from first branch over real socket and finds from different job/branch even with newer cache', async () => {
  const mirror = fakeMirror({runId: 410, branch: 'feature-a'});
  const logs = [];

  // Branch A (run 410, scope-a) publishes immediately via pass-publish over Unix socket.
  const wsA = await makeWorkspace('branch-a', {
    GITHUB_RUN_ID: '410',
    GITHUB_JOB: 'build-a',
    GITHUB_REF: 'refs/heads/feature-a',
    ACTIONS_RUNTIME_TOKEN: 'rt-secret-a',
    ACTIONS_ID_TOKEN_REQUEST_URL: 'https://oidc.invalid/',
    ACTIONS_ID_TOKEN_REQUEST_TOKEN: 'oidc-secret-a',
    STUB_ATTEST_JSON: '1',
    STUB_PACK_BUNDLES: '1',
    STUB_PACK_BUNDLE_HEX: BUNDLE_HEX,
    STUB_PACK_RESTORE_CONTENT: `o-${BUNDLE_HEX}`,
  });
  const runnerA = stubRunner(wsA.env);
  const dispatchA = createRelayDispatcher({
    cacheApi: noopCache,
    shareApi: mirror,
    env: wsA.env,
    base: wsA.base,
    work: wsA.work,
    incoming: wsA.incoming,
    workspace: wsA.workspace,
    seed: seedDirectory(wsA.base),
    peer: {
      enabled: true,
      bin: launcher,
      store: wsA.store,
      outputsStore: wsA.outputsStore,
      version: '0.14.0',
      role: 'record',
      retentionDays: 3,
      canPublish: true,
      canAttest: true,
    },
    tokens: {
      runtimeToken: 'rt-secret-a',
      githubToken: 'gh-secret-a',
      oidcRequestUrl: 'https://oidc.invalid/',
      oidcRequestToken: 'oidc-secret-a',
    },
    run: runnerA.run,
  });
  const socketA = path.join(wsA.relayDir, 'relay.sock');
  const serverA = await serveRelay({socket: socketA, handle: dispatchA});
  try {
    const key = 'cargo test --workspace';
    const res = await captureLogs(() => exchange(socketA, {op: 'pass-publish', key, proof: DIGEST_A}));
    logs.push(...res.lines);
    assert.deepEqual(res.value, {status: 'hit'});
    assert.equal(mirror.calls.upload.length, 1);
    assert.equal(mirror.calls.upload[0].name, passArtifactName('0.14.0', wsA.env, key));
    assert.equal(mirror.calls.upload[0].retentionDays, 3);
    assert.ok(mirror.calls.upload[0].files.includes('attest-v1.json'));
    assert.ok(mirror.calls.upload[0].files.includes(`bundles/${BUNDLE_HEX}/objects/member`));

    const packCall = runnerA.invocations.find((c) => c.args[0] === 'store' && c.args[1] === 'pack');
    assert.ok(packCall);
    assert.equal(packCall.args.includes('--min-seconds'), false);
    assert.equal(packCall.args[packCall.args.indexOf('--store') + 1], wsA.store);
    assert.equal(packCall.args[packCall.args.indexOf('--outputs-store') + 1], wsA.outputsStore);
    assert.equal(packCall.args[packCall.args.indexOf('--key') + 1], key);
    assert.equal(packCall.args[packCall.args.indexOf('--proof') + 1], DIGEST_A);
    assert.deepEqual(packCall.seenSecrets, []);

    const attestCall = runnerA.invocations.find((c) => c.args[0] === 'store' && c.args[1] === 'attest');
    assert.ok(attestCall);
    assert.equal(attestCall.args[attestCall.args.indexOf('--scope') + 1], commandScope(key));
    assert.deepEqual(attestCall.seenSecrets.sort(), ['ACTIONS_ID_TOKEN_REQUEST_TOKEN', 'ACTIONS_ID_TOKEN_REQUEST_URL']);

    // Own publish is skipped by pass-find in the same relay.
    assert.deepEqual(await exchange(socketA, {op: 'pass-find', key}), {status: 'miss'});
    assert.equal(mirror.calls.download.length, 0);

    // Branch B (different job/branch/run 500, check role, AND newer cache restored!) finds & verifies Branch A's upload.
    const wsB = await makeWorkspace('branch-b', {
      GITHUB_RUN_ID: '500',
      GITHUB_JOB: 'verify-b',
      GITHUB_EVENT_NAME: 'pull_request',
      GITHUB_REF: 'refs/pull/99/merge',
      ACTIONS_CACHE_MODE: 'read',
      STUB_VERIFY_REQUIRE_ATTEST: '1',
      STUB_MERGE_FROM_PAYLOAD: '1',
    });
    const runnerB = stubRunner(wsB.env);
    const dispatchB = createRelayDispatcher({
      cacheApi: noopCache,
      shareApi: mirror,
      env: wsB.env,
      base: wsB.base,
      work: wsB.work,
      incoming: wsB.incoming,
      workspace: wsB.workspace,
      seed: seedDirectory(wsB.base),
      peer: {
        enabled: true,
        bin: launcher,
        store: wsB.store,
        outputsStore: wsB.outputsStore,
        version: '0.14.0',
        role: 'check',
        retentionDays: 1,
        canPublish: false,
        canAttest: false,
      },
      tokens: {githubToken: 'gh-secret-b'},
      run: runnerB.run,
    });
    const socketB = path.join(wsB.relayDir, 'relay.sock');
    const serverB = await serveRelay({socket: socketB, handle: dispatchB});
    try {
      const findRes = await captureLogs(() => exchange(socketB, {op: 'pass-find', key}));
      logs.push(...findRes.lines);
      assert.deepEqual(findRes.value, {status: 'hit', more: true});
      assert.equal(mirror.calls.list.filter((c) => c.token === 'gh-secret-b').length, 1, 'wsB listed slot 0 once without slot 1');
      assert.equal(mirror.calls.download.length, 1);
      assert.ok((await readdir(path.join(wsB.store, 'proofs'))).length > 0);
      assert.equal(
        await readFile(path.join(seedDirectory(wsB.base), BUNDLE_HEX, 'objects', 'member'), 'utf8'),
        'x'.repeat(8),
      );
      const verifyCall = runnerB.invocations.find((c) => c.args[0] === 'store' && c.args[1] === 'verify');
      assert.equal(verifyCall.args[verifyCall.args.indexOf('--scope') + 1], commandScope(key));
      assert.deepEqual(verifyCall.seenSecrets, []);
      const mergeCall = runnerB.invocations.find((c) => c.args[0] === 'store' && c.args[1] === 'merge');
      assert.ok(mergeCall);
      assert.equal(mergeCall.args[mergeCall.args.indexOf('--key') + 1], key);

      // Subsequent fetch serves the seeded bundle even when Actions cache has a miss.
      const fetchInto = path.join(wsB.incoming, 'fetch-1-0');
      assert.deepEqual(await exchange(socketB, {op: 'fetch', content: BUNDLE_HEX, into: fetchInto}), {status: 'hit'});

      // No raw keys, SHA hashes, paths, or secrets appear in logs.
      const logBlob = logs.join('\n');
      assert.equal(logBlob.includes(key), false);
      assert.equal(logBlob.includes(keyHash(key)), false);
      assert.equal(logBlob.includes(wsA.store), false);
      assert.equal(logBlob.includes(wsB.store), false);
    } finally {
      serverB.close();
      serverB.closeAllConnections?.();
    }
  } finally {
    serverA.close();
    serverA.closeAllConnections?.();
  }
});

test('same-run active sibling job finds upload; duplicate proof with newly seeded bundle still hits', async () => {
  const mirror = fakeMirror({runId: 500, branch: 'main'});
  const key = 'lint:js';
  const wsA = await makeWorkspace('sibling-a', {
    GITHUB_RUN_ID: '500',
    GITHUB_JOB: 'lint-a',
    ACTIONS_RUNTIME_TOKEN: 'rt',
    STUB_PACK_BUNDLES: '1',
    STUB_PACK_BUNDLE_HEX: BUNDLE_HEX,
  });
  const dispatchA = createRelayDispatcher({
    cacheApi: noopCache, shareApi: mirror, env: wsA.env, base: wsA.base, work: wsA.work,
    incoming: wsA.incoming, workspace: wsA.workspace, seed: seedDirectory(wsA.base),
    peer: {enabled: true, bin: launcher, store: wsA.store, outputsStore: wsA.outputsStore, version: '0.14.0', role: 'record', retentionDays: 1, canPublish: true, canAttest: false},
    tokens: {runtimeToken: 'rt', githubToken: 'gh'},
    run: stubRunner(wsA.env).run,
  });
  assert.deepEqual(await dispatchA({op: 'pass-publish', key, proof: DIGEST_A}), {status: 'hit'});

  // Sibling job in exact same run 500, whose store ALREADY has the proof (STUB_MERGE_COUNT=0) but lacks the bundle in seed!
  const wsB = await makeWorkspace('sibling-b', {
    GITHUB_RUN_ID: '500',
    GITHUB_JOB: 'lint-b',
    STUB_MERGE_COUNT: '0',
  });
  const dispatchB = createRelayDispatcher({
    cacheApi: noopCache, shareApi: mirror, env: wsB.env, base: wsB.base, work: wsB.work,
    incoming: wsB.incoming, workspace: wsB.workspace, seed: seedDirectory(wsB.base),
    peer: {enabled: true, bin: launcher, store: wsB.store, outputsStore: wsB.outputsStore, version: '0.14.0', role: 'record', retentionDays: 1, canPublish: true, canAttest: false},
    tokens: {runtimeToken: 'rt', githubToken: 'gh'},
    run: stubRunner(wsB.env).run,
  });
  assert.deepEqual(await dispatchB({op: 'pass-find', key}), {status: 'hit', more: true});
  // Repeating pass-find sees nothing new (neither proof nor bundle) -> miss, 0 extra downloads!
  assert.deepEqual(await dispatchB({op: 'pass-find', key}), {status: 'miss'});
  assert.equal(mirror.calls.download.length, 1);
});

test('recorded source selects exact run and architecture with separate continuations', async () => {
  const key = 'recorded-source:test';
  const mirror = fakeMirror();
  const safeName = key.replace(/[^A-Za-z0-9._-]/g, '_');
  const files = (digest) => ({
    [`proofs/${safeName}.json`]: JSON.stringify({v: 1, key, proofs: [{digest}]}),
    'attest-v1.json': JSON.stringify({scope: commandScope(key)}),
  });
  const makeArtifact = (id, runId, arch, repo = 42) => ({
    id, name: passArtifactName('0.14.0', {RUNNER_OS: 'Linux', RUNNER_ARCH: arch}, key),
    size_in_bytes: 500, expired: false, created_at: `2026-12-12T10:0${id % 10}:00Z`,
    expires_at: '2999-01-01T00:00:00Z',
    workflow_run: {id: runId, repository_id: 42, head_repository_id: repo},
  });
  mirror.seed(makeArtifact(201, 401, 'X64'), files(DIGEST_A));
  mirror.seed(makeArtifact(202, 402, 'X64'), files(DIGEST_B));
  mirror.seed(makeArtifact(203, 403, 'ARM64'), files(`p-${'c'.repeat(32)}`));
  mirror.seed(makeArtifact(204, 403, 'ARM64', 999), files(`p-${'d'.repeat(32)}`));
  const ws = await makeWorkspace('recorded-source', {STUB_VERIFY_REQUIRE_ATTEST: '1', STUB_MERGE_FROM_PAYLOAD: '1'});
  const dispatch = createRelayDispatcher({
    cacheApi: noopCache, shareApi: mirror, env: ws.env, base: ws.base, work: ws.work,
    incoming: ws.incoming, workspace: ws.workspace, seed: seedDirectory(ws.base),
    peer: {enabled: true, bin: launcher, store: ws.store, outputsStore: ws.outputsStore, version: '0.14.0', role: 'check', retentionDays: 1, canPublish: false, canAttest: false},
    tokens: {githubToken: 'gh'}, run: stubRunner(ws.env).run,
  });

  assert.deepEqual(await dispatch({op: 'pass-find', key, source: {run_id: 401, arch: 'X64'}}), {status: 'hit', more: true});
  assert.deepEqual(await dispatch({op: 'pass-find', key, more: true, source: {run_id: 402, arch: 'X64'}}), {status: 'hit', more: true});
  assert.deepEqual(await dispatch({op: 'pass-find', key, more: true, source: {run_id: 403, arch: 'ARM64'}}), {status: 'hit', more: true});
  assert.deepEqual(mirror.calls.download.map(({id}) => id), [201, 202, 203]);
  assert.equal(mirror.calls.list[2].name, passArtifactName('0.14.0', {...ws.env, RUNNER_ARCH: 'ARM64'}, key));

  for (const source of [null, {}, {run_id: '401', arch: 'X64'}, {run_id: 0, arch: 'X64'},
    {run_id: 401, arch: 'x64'}, {run_id: 401, arch: 'X64', extra: true}]) {
    const result = await dispatch({op: 'pass-find', key, source});
    assert.equal(result.kind, 'refused');
  }
  assert.equal((await dispatch({op: 'pass-publish', key, proof: DIGEST_A, source: {run_id: 401, arch: 'X64'}})).kind, 'refused');
});

test('scans past more than 3 recent nonmatches and supports paging across >3 valid candidates', async () => {
  const key = 'pkg/sub.test_1';
  const name = passArtifactName('0.14.0', {RUNNER_OS: 'Linux', RUNNER_ARCH: 'X64'}, key);
  const mirror = fakeMirror();
  const safeName = key.replace(/[^A-Za-z0-9._-]/g, '_');

  // Seed 5 artifacts: 4 newest nonmatches (missing 404, stray file, wrong key attestation, fork PR ignored before download), 5th valid!
  const mkArtifact = (id, created, extraRun = {}) => ({
    id, name, size_in_bytes: 500, expired: false, created_at: created, expires_at: '2999-01-01T00:00:00Z',
    workflow_run: {id: 400 + id, repository_id: 42, head_repository_id: 42, ...extraRun},
  });
  mirror.seed(mkArtifact(10, '2026-12-12T10:01:00Z'), {
    [`proofs/${safeName}.json`]: JSON.stringify({v: 1, key, proofs: [{digest: DIGEST_A}]}),
    'attest-v1.json': JSON.stringify({scope: commandScope(key)}),
  });
  mirror.seed(mkArtifact(11, '2026-12-12T10:02:00Z'), {
    [`proofs/${safeName}.json`]: JSON.stringify({v: 1, key, proofs: [{digest: DIGEST_B}]}),
    'attest-v1.json': JSON.stringify({scope: commandScope('other-key')}),
  });
  mirror.seed(mkArtifact(12, '2026-12-12T10:03:00Z'), {
    [`proofs/${safeName}.json`]: '{}',
    'evil.sh': 'nope',
  });
  // Artifact 13 exists in listing, missing on download (404).
  mirror.artifacts.push({artifact: mkArtifact(13, '2026-12-12T10:04:00Z'), files: null});
  const baseDownload = mirror.download.bind(mirror);
  mirror.download = async (args) => {
    if (args.artifact.id === 13) {
      mirror.calls.download.push({id: 13, token: args.token});
      const err = new Error('Artifact not found');
      err.status = 404;
      err.name = 'ArtifactNotFoundError';
      throw err;
    }
    return baseDownload(args);
  };
  // Artifact 14 is a fork PR -> filtered out before download.
  mirror.seed(mkArtifact(14, '2026-12-12T10:05:00Z', {head_repository_id: 999}), {
    [`proofs/${safeName}.json`]: '{}',
  });
  // Artifact 15 has wrong proof key inside JSON.
  mirror.seed(mkArtifact(15, '2026-12-12T10:04:30Z'), {
    [`proofs/${safeName}.json`]: JSON.stringify({v: 1, key: 'wrong-key', proofs: [{digest: DIGEST_A}]}),
    'attest-v1.json': JSON.stringify({scope: commandScope(key)}),
  });

  const ws = await makeWorkspace('skip-nonmatches', {
    STUB_VERIFY_REQUIRE_ATTEST: '1',
    STUB_MERGE_FROM_PAYLOAD: '1',
  });
  const dispatch = createRelayDispatcher({
    cacheApi: noopCache, shareApi: mirror, env: ws.env, base: ws.base, work: ws.work,
    incoming: ws.incoming, workspace: ws.workspace, seed: seedDirectory(ws.base),
    peer: {enabled: true, bin: launcher, store: ws.store, outputsStore: ws.outputsStore, version: '0.14.0', role: 'check', retentionDays: 1, canPublish: false, canAttest: false},
    tokens: {githubToken: 'gh'},
    run: stubRunner(ws.env).run,
  });

  // Skips fork (14), 404 (13), wrong key (15), stray file (12), wrong attestation scope (11) -> merges 10!
  assert.deepEqual(await dispatch({op: 'pass-find', key}), {status: 'hit', more: true});
  assert.deepEqual(mirror.calls.download.map((d) => d.id), [15, 13, 12, 11, 10]);

  // Repeating pass-find does not re-download missing/refused/seen artifacts.
  assert.deepEqual(await dispatch({op: 'pass-find', key}), {status: 'miss'});
  assert.equal(mirror.calls.download.length, 5);

  // One distinct import per call with more:true continuation avoids extra listing until slot 0 is exhausted.
  const pageMirror = fakeMirror();
  for (let i = 1; i <= 5; i += 1) {
    pageMirror.seed(mkArtifact(20 + i, `2026-12-12T11:0${i}:00Z`), {
      [`proofs/${safeName}.json`]: JSON.stringify({v: 1, key, proofs: [{digest: `p-${String(i).repeat(32)}`}]}),
      'attest-v1.json': JSON.stringify({scope: commandScope(key)}),
    });
  }
  const pageWs = await makeWorkspace('paging', {STUB_VERIFY_REQUIRE_ATTEST: '1', STUB_MERGE_FROM_PAYLOAD: '1'});
  const pageDispatch = createRelayDispatcher({
    cacheApi: noopCache, shareApi: pageMirror, env: pageWs.env, base: pageWs.base, work: pageWs.work,
    incoming: pageWs.incoming, workspace: pageWs.workspace, seed: seedDirectory(pageWs.base),
    peer: {enabled: true, bin: launcher, store: pageWs.store, outputsStore: pageWs.outputsStore, version: '0.14.0', role: 'check', retentionDays: 1, canPublish: false, canAttest: false},
    tokens: {githubToken: 'gh'},
    run: stubRunner(pageWs.env).run,
  });
  assert.deepEqual(await pageDispatch({op: 'pass-find', key}), {status: 'hit', more: true});
  assert.deepEqual(pageMirror.calls.download.map((d) => d.id), [25]);
  for (const expectedId of [24, 23, 22, 21]) {
    assert.deepEqual(await pageDispatch({op: 'pass-find', key, more: true}), {status: 'hit', more: true});
    assert.equal(pageMirror.calls.download.at(-1).id, expectedId);
    assert.equal(pageMirror.calls.list.length, 1, 'continuation uses cached slot 0 listing without re-listing');
  }
  assert.deepEqual(await pageDispatch({op: 'pass-find', key, more: true}), {status: 'miss'});
  assert.equal(pageMirror.calls.list.length, 2, 'only lists slot 1 once slot 0 is exhausted');
});

test('enforces secret guards, completeness, size limits, read-only, rate reserve, duplicate, bad request, and mirror errors', async () => {
  const key = 'test/unit:fast';
  const mkDispatch = async (mirror, envOver = {}, peerOver = {}, limitsOver = {}) => {
    const ws = await makeWorkspace('guard', {ACTIONS_RUNTIME_TOKEN: 'rt', ...envOver});
    return {
      ws,
      dispatch: createRelayDispatcher({
        cacheApi: noopCache, shareApi: mirror, env: ws.env, base: ws.base, work: ws.work,
        incoming: ws.incoming, workspace: ws.workspace, seed: seedDirectory(ws.base),
        peer: {enabled: true, bin: launcher, store: ws.store, outputsStore: ws.outputsStore, version: '0.14.0', role: 'record', retentionDays: 1, canPublish: true, canAttest: false, ...peerOver},
        tokens: {runtimeToken: peerOver.noRuntime ? '' : 'rt', githubToken: peerOver.noGithub ? '' : 'gh'},
        run: stubRunner(ws.env).run,
        limits: limitsOver,
      }),
    };
  };

  // Secret path, text, and general guards + missing/filtered proof + incomplete bundles + payload oversize.
  for (const [envOver, expectedPattern, limitsOver] of [
    [{STUB_PACK_GUARD: 'path'}, /secret path guard/],
    [{STUB_PACK_GUARD: 'text'}, /secret text guard/],
    [{STUB_PACK_GUARD: 'both'}, /secret path and text guard/],
    [{STUB_PACK_GUARD: 'secret'}, /secret guard/],
    [{STUB_PACK_PROOFS: '0'}, /not found or filtered/],
    [{STUB_PACK_LEFT_OUT: '1'}, /bundles missing/],
    [{STUB_PACK_NO_BUNDLES: '1'}, /bundles missing/],
    [{STUB_PACK_RESTORE_CONTENT: `o-${BUNDLE_HEX}`, STUB_PACK_OMIT_BUNDLE: '1'}, /bundle missing/],
    [{STUB_PACK_BUNDLES: '1', STUB_PACK_BUNDLE_BYTES: '500'}, /exceeds size limit/, {payloadBytes: 100}],
  ]) {
    const mirror = fakeMirror();
    const {dispatch} = await mkDispatch(mirror, envOver, {}, limitsOver);
    const res = await dispatch({op: 'pass-publish', key, proof: DIGEST_A});
    assert.equal(res.status, 'error');
    assert.equal(res.kind, 'refused');
    assert.match(res.message, expectedPattern);
    assert.equal(res.message.includes(key), false);
    assert.equal(mirror.calls.upload.length, 0);
  }

  // Bad requests & path injection attempts.
  const {dispatch: badDispatch} = await mkDispatch(fakeMirror());
  for (const req of [
    null,
    ['pass-find'],
    {op: 'pass-other', key},
    {op: 'pass-find', key: ''},
    {op: 'pass-find', key: 'bad\nkey'},
    {op: 'pass-find', key, more: 'yes'},
    {op: 'pass-find', key, more: 1},
    {op: 'pass-find', key, store: '/tmp/evil'},
    {op: 'pass-publish', key, proof: 'a'.repeat(64)},
    {op: 'pass-publish', key, proof: `p-${'A'.repeat(32)}`},
    {op: 'pass-publish', key, proof: DIGEST_A, into: '/tmp/evil'},
  ]) {
    const res = await badDispatch(req);
    assert.equal(res.status, 'error', JSON.stringify(req));
    assert.equal(res.kind, 'refused', JSON.stringify(req));
  }

  // Read-only / unauthorized publish refused with forbidden.
  const roMirror = fakeMirror();
  const {dispatch: roDispatch} = await mkDispatch(roMirror, {}, {role: 'check', canPublish: false});
  assert.equal((await roDispatch({op: 'pass-publish', key, proof: DIGEST_A})).kind, 'forbidden');
  assert.equal(roMirror.calls.upload.length, 0);

  // Duplicate publish in same relay returns miss; sibling 409 on slot 0 advances to slot 1.
  const dupMirror = fakeMirror({runId: 500});
  const {dispatch: dup1} = await mkDispatch(dupMirror);
  assert.deepEqual(await dup1({op: 'pass-publish', key, proof: DIGEST_A}), {status: 'hit'});
  assert.deepEqual(await dup1({op: 'pass-publish', key, proof: DIGEST_A}), {status: 'miss'});
  assert.equal(dupMirror.calls.upload.length, 1);

  const {dispatch: dup2} = await mkDispatch(dupMirror);
  assert.deepEqual(await dup2({op: 'pass-publish', key, proof: DIGEST_A}), {status: 'hit'});
  assert.equal(dupMirror.calls.upload.at(-1).name, passArtifactName('0.14.0', {RUNNER_OS: 'Linux', RUNNER_ARCH: 'X64'}, key, 1));

  // Rate reserve stops downloads before touching artifacts.
  const lowRateMirror = fakeMirror({
    rate: {limit: 1000, remaining: 50, used: 950, reset: Math.floor(Date.now() / 1000) + 300},
  });
  lowRateMirror.seed({
    id: 77, name: passArtifactName('0.14.0', {RUNNER_OS: 'Linux', RUNNER_ARCH: 'X64'}, key),
    size_in_bytes: 500, expired: false, created_at: '2026-12-12T10:00:00Z', expires_at: '2999-01-01T00:00:00Z',
    workflow_run: {id: 400, repository_id: 42, head_repository_id: 42},
  }, {'proofs/a.json': '{}'});
  const {dispatch: rateDispatch} = await mkDispatch(lowRateMirror);
  const rateRes = await rateDispatch({op: 'pass-find', key});
  assert.equal(rateRes.status, 'error');
  assert.equal(rateRes.kind, 'unavailable');
  assert.equal(lowRateMirror.calls.download.length, 0);

  // Denied listing (403) fails cheaply on first and subsequent calls.
  let listHits = 0;
  const deniedMirror = fakeMirror({
    onList() {
      listHits += 1;
      const err = new Error('artifact listing returned HTTP 403');
      err.status = 403;
      throw err;
    },
  });
  const {dispatch: deniedDispatch} = await mkDispatch(deniedMirror);
  assert.equal((await deniedDispatch({op: 'pass-find', key})).kind, 'forbidden');
  assert.equal((await deniedDispatch({op: 'pass-find', key})).kind, 'forbidden');
  assert.equal(listHits, 1);

  // Unavailable mirror (503) and timeout on upload & list.
  const downMirror = fakeMirror({
    onList() { const err = new Error('HTTP 503'); err.status = 503; throw err; },
    onUpload() { const err = new Error('HTTP 503'); err.status = 503; throw err; },
  });
  const {dispatch: downDispatch} = await mkDispatch(downMirror);
  assert.equal((await downDispatch({op: 'pass-find', key})).kind, 'unavailable');
  assert.equal((await downDispatch({op: 'pass-publish', key, proof: DIGEST_A})).kind, 'unavailable');

  const slowMirror = fakeMirror({
    onList() { return new Promise(() => {}); },
    onUpload() { return new Promise(() => {}); },
  });
  const {dispatch: slowDispatch} = await mkDispatch(slowMirror, {}, {}, {lookupMs: 25, publishMs: 25});
  assert.equal((await slowDispatch({op: 'pass-find', key})).kind, 'timeout');
  assert.equal((await slowDispatch({op: 'pass-publish', key, proof: DIGEST_A})).kind, 'timeout');
});

test('appends the guard counts a pack reports to a path refusal and nothing else', async () => {
  const key = 'test/unit:fast';
  const publish = async (envOver) => {
    const ws = await makeWorkspace('guard-counts', {ACTIONS_RUNTIME_TOKEN: 'rt', ...envOver});
    const mirror = fakeMirror();
    const dispatch = createRelayDispatcher({
      cacheApi: noopCache, shareApi: mirror, env: ws.env, base: ws.base, work: ws.work,
      incoming: ws.incoming, workspace: ws.workspace, seed: seedDirectory(ws.base),
      peer: {enabled: true, bin: launcher, store: ws.store, outputsStore: ws.outputsStore, version: '0.14.0', role: 'record', retentionDays: 1, canPublish: true, canAttest: false},
      tokens: {runtimeToken: 'rt', githubToken: 'gh'},
      run: stubRunner(ws.env).run,
    });
    const res = await dispatch({op: 'pass-publish', key, proof: DIGEST_A});
    assert.equal(mirror.calls.upload.length, 0);
    return res;
  };
  const counts = 'output/key-material=1, tracked-input/credentials-name=2, untracked-marker/env-file=1';

  const path = await publish({STUB_PACK_GUARD: 'path', STUB_PACK_GUARD_COUNTS: counts});
  assert.deepEqual(path, {status: 'error', kind: 'refused', message: `refused by secret path guard [${counts}]`});
  const both = await publish({STUB_PACK_GUARD: 'both', STUB_PACK_GUARD_COUNTS: 'collapsed-parent/hidden=1'});
  assert.equal(both.message, 'refused by secret path and text guard [collapsed-parent/hidden=1]');

  // A text refusal and a pack that reports no counts keep their reasons unchanged.
  assert.equal((await publish({STUB_PACK_GUARD: 'text', STUB_PACK_GUARD_COUNTS: counts})).message, 'refused by secret text guard');
  assert.equal((await publish({STUB_PACK_GUARD: 'path'})).message, 'refused by secret path guard');
});

test('drops a counts line that carries anything but the fixed words and numbers', async () => {
  assert.equal(guardCounts('stoop: packed 0 proofs\nstoop: guard path refusals: tracked-input/env-file=3\n'), 'tracked-input/env-file=3');
  for (const line of [
    'tracked-input/zzleak.pem=1',
    'zzleak.pem=1',
    'tracked-input/env-file=1, zzleak.pem=1',
    'tracked-input/env-file=0',
    'tracked-input/env-file=01',
    'tracked-input/env-file=1, tracked-input/env-file=1',
    'tracked-input/env-file=2000000000',
    'tracked-input/env-file=12345678901',
    'Tracked-Input/env-file=1',
    'tracked-input/env-file=1 ',
    'tracked-input/env-file=1,tracked-input/ssh-key=1',
    'tracked-input/env-file=1; rm -rf /',
    '',
  ]) {
    assert.equal(guardCounts(`stoop: guard path refusals: ${line}\n`), null, line);
  }
  assert.equal(guardCounts('stoop: packed 0 proofs under 0 commands\n'), null);
  assert.equal(guardCounts('x stoop: guard path refusals: tracked-input/env-file=1\n'), null);

  const key = 'test/unit:fast';
  const ws = await makeWorkspace('guard-counts-bad', {
    ACTIONS_RUNTIME_TOKEN: 'rt', STUB_PACK_GUARD: 'path', STUB_PACK_GUARD_COUNTS: 'tracked-input/zzleak.pem=1',
  });
  const dispatch = createRelayDispatcher({
    cacheApi: noopCache, shareApi: fakeMirror(), env: ws.env, base: ws.base, work: ws.work,
    incoming: ws.incoming, workspace: ws.workspace, seed: seedDirectory(ws.base),
    peer: {enabled: true, bin: launcher, store: ws.store, outputsStore: ws.outputsStore, version: '0.14.0', role: 'record', retentionDays: 1, canPublish: true, canAttest: false},
    tokens: {runtimeToken: 'rt', githubToken: 'gh'},
    run: stubRunner(ws.env).run,
  });
  const res = await dispatch({op: 'pass-publish', key, proof: DIGEST_A});
  assert.equal(res.message, 'refused by secret path guard');
  assert.equal(JSON.stringify(res).includes('zzleak'), false);
});

test('setup and post: exports STOOP_PEER_RELAY=1 only when ready, skips bulk duplication, honors legacy fallback and cache-mode none', async () => {
  const startedPayloads = [];
  const fakeStart = async (opts) => {
    startedPayloads.push(opts);
    const dir = path.join(opts.base, 'relay');
    return {pid: 2 ** 22 + startedPayloads.length, socket: path.join(dir, 'relay.sock'), dir};
  };

  const makeCtx = async (envOver = {}, extra = {}) => {
    const temp = await mkdtemp(path.join(root, 'setup-'));
    const workspace = path.join(temp, 'workspace');
    await mkdir(workspace);
    const env = {
      PATH: process.env.PATH,
      RUNNER_TEMP: temp,
      RUNNER_OS: 'Linux',
      RUNNER_ARCH: 'X64',
      GITHUB_WORKSPACE: workspace,
      GITHUB_REPOSITORY: 'o/r',
      GITHUB_REPOSITORY_ID: '42',
      GITHUB_RUN_ID: '600',
      GITHUB_RUN_ATTEMPT: '1',
      GITHUB_JOB: 'job',
      GITHUB_EVENT_NAME: 'push',
      GITHUB_REF: 'refs/heads/main',
      ACTIONS_RUNTIME_TOKEN: 'rt-secret',
      ...envOver,
    };
    return {
      env,
      coreApi: coreFixture(),
      cacheApi: {
        saves: [],
        async resolve() { return null; },
        async download() {},
        async save(paths, key) { this.saves.push({paths, key}); return 1; },
      },
      actionDir,
      inputMode: '',
      inputScope: 'unit',
      binary: launcher,
      outputsRelay: true,
      outputsPublish: true,
      inputToken: 'separate-input-token',
      inputRetention: '7',
      payload: {repository: {private: true, default_branch: 'main'}},
      startRelay: fakeStart,
      ...extra,
    };
  };

  // 1. Private repo on main with peer-capable binary exports STOOP_PEER_RELAY=1, spends zero list calls at setup,
  // allows main/schedule publishing, uses separate inputToken, and skips duplicate scope pack upload in post.
  const mainMirror = fakeMirror();
  const mainCtx = await makeCtx({}, {shareApi: mainMirror});
  const mainState = await setup(mainCtx);
  assert.equal(mainState.peerRelay, true);
  assert.equal(mainCtx.coreApi.vars.STOOP_PEER_RELAY, '1');
  assert.equal(mainMirror.calls.list.length, 0, 'no API quota spent at setup');
  const launched = startedPayloads.at(-1);
  assert.equal(launched.token, 'separate-input-token');
  assert.equal(launched.peer.enabled, true);
  assert.equal(launched.peer.canPublish, true);
  assert.equal(launched.peer.retentionDays, 7);
  assert.equal(launched.peer.store, mainState.store);
  assert.equal(launched.peer.outputsStore, mainState.outputs.store);
  await mkdir(mainState.store, {recursive: true});
  await writeFile(path.join(mainState.store, 'proof'), 'new');
  await finish({...mainCtx, state: mainState});
  assert.equal(mainMirror.calls.upload.length, 0, 'no duplicate scope upload when peer relay active');
  assert.equal(mainCtx.cacheApi.saves.length, 1, 'actions cache store save still runs');

  // Schedule run also enables live peer sharing.
  const schedCtx = await makeCtx({GITHUB_EVENT_NAME: 'schedule'});
  const schedState = await setup(schedCtx);
  assert.equal(schedState.peerRelay, true);
  assert.equal(startedPayloads.at(-1).peer.canPublish, true);

  // Read-only cache mode starts peer relay for reads, but canPublish is false.
  const readCtx = await makeCtx({ACTIONS_CACHE_MODE: 'read', GITHUB_EVENT_NAME: 'pull_request'});
  await setup(readCtx);
  assert.equal(readCtx.coreApi.vars.STOOP_PEER_RELAY, '1');
  assert.equal(startedPayloads.at(-1).peer.canPublish, false);

  // Explicit off, public default, failed relay start, and cache-mode none never export STOOP_PEER_RELAY=1.
  for (const [label, envOver, extra] of [
    ['explicit off', {}, {inputRelay: 'off'}],
    ['public default', {}, {payload: {repository: {private: false, default_branch: 'main'}}}],
    ['relay start failed', {}, {startRelay: async () => ({reason: 'socket too long'})}],
    ['cache-mode none', {ACTIONS_CACHE_MODE: 'none'}, {}],
  ]) {
    const m = fakeMirror();
    const c = await makeCtx(envOver, {shareApi: m, ...extra});
    const st = await setup(c);
    assert.equal(st.peerRelay ?? false, false, label);
    assert.equal(c.coreApi.vars.STOOP_PEER_RELAY, undefined, label);
    if (label === 'cache-mode none') assert.equal(m.calls.list.length, 0, 'cache-mode none does no network');
  }

  // Older custom binary falls back to bulk flow with --min-seconds 0 (ignoring STOOP_RELAY_MIN_SECONDS) and no time-based message.
  const legacyMirror = fakeMirror();
  const legacyLog = path.join(root, 'legacy.log');
  const legacyCtx = await makeCtx({
    GITHUB_EVENT_NAME: 'pull_request',
    GITHUB_REF: 'refs/pull/7/merge',
    STUB_LEGACY_BINARY: '1',
    STOOP_RELAY_MIN_SECONDS: '300',
    STUB_PACK_PROOFS: '0',
    STUB_LOG: legacyLog,
  }, {shareApi: legacyMirror});
  const legacyState = await setup(legacyCtx);
  assert.equal(legacyState.peerRelay, false);
  assert.equal(legacyCtx.coreApi.vars.STOOP_PEER_RELAY, undefined);
  assert.equal(legacyMirror.calls.list.length, 1, 'fallback still uses bulk list');
  const postLines = await captureLogs(() => finish({...legacyCtx, state: legacyState}));
  assert.match(postLines.lines.join('\n'), /no proof to share/);
  assert.doesNotMatch(postLines.lines.join('\n'), /ran for/);
  const stubCmds = (await readFile(legacyLog, 'utf8')).trim().split('\n').map(JSON.parse);
  const legacyPack = stubCmds.find((args) => args[0] === 'store' && args[1] === 'pack');
  assert.equal(legacyPack[legacyPack.indexOf('--min-seconds') + 1], '0');

  // Missing cache backend still uses peer when share is enabled and permitted.
  const noCacheCtx = await makeCtx({}, {
    cacheApi: {
      available: () => false,
      async resolve() { throw new Error('unavailable'); },
      async download() {},
      async save() { throw new Error('unavailable'); },
    },
  });
  const noCacheState = await setup(noCacheCtx);
  assert.equal(noCacheState.peerRelay, true);
  assert.equal(noCacheCtx.coreApi.vars.STOOP_PEER_RELAY, '1');
});

test('detached relay process gets credentials by stdin only and keeps github/OIDC tokens out of environ and CLI', async () => {
  const dir = await mkdtemp(path.join(root, 'sp-'));
  const workspace = path.join(dir, 'ws');
  const store = path.join(dir, 's', 'store');
  await mkdir(workspace, {recursive: true});
  await mkdir(store, {recursive: true});

  const apiRequests = [];
  const apiServer = createServer((req, res) => {
    apiRequests.push({url: req.url, auth: req.headers.authorization});
    res.writeHead(200, {'content-type': 'application/json'}).end(JSON.stringify({total_count: 0, artifacts: []}));
  });
  await new Promise((resolve) => apiServer.listen(0, '127.0.0.1', resolve));
  const apiOrigin = `http://127.0.0.1:${apiServer.address().port}`;

  const envLog = path.join(dir, 'cli-env.log');
  const relayEnv = {
    ...process.env,
    RUNNER_TEMP: dir,
    RUNNER_OS: 'Linux',
    RUNNER_ARCH: 'X64',
    GITHUB_WORKSPACE: workspace,
    GITHUB_REPOSITORY: 'o/r',
    GITHUB_REPOSITORY_ID: '42',
    GITHUB_RUN_ID: '777',
    GITHUB_API_URL: apiOrigin,
    ACTIONS_RUNTIME_TOKEN: 'rt-stdin-only',
    ACTIONS_ID_TOKEN_REQUEST_TOKEN: 'oidc-stdin-only',
    ACTIONS_ID_TOKEN_REQUEST_URL: 'https://oidc.invalid/',
    'INPUT_GITHUB-TOKEN': 'input-gh-stdin-only',
    GITHUB_TOKEN: 'gh-stdin-only',
    STUB_ENV_LOG: envLog,
    STUB_PACK_PROOFS: '0',
  };

  let relay;
  try {
    relay = await startRelay({
      env: relayEnv,
      base: path.join(dir, 's'),
      script: relayScript,
      workspace,
      token: 'input-gh-stdin-only',
      peer: {
        enabled: true,
        bin: launcher,
        store,
        outputsStore: '',
        version: '0.14.0',
        role: 'record',
        retentionDays: 1,
        canPublish: true,
        canAttest: true,
      },
    });
    assert.ok(relay.pid > 0, JSON.stringify(relay));
    if (process.platform === 'linux') {
      const environ = await readFile(`/proc/${relay.pid}/environ`, 'utf8');
      assert.doesNotMatch(environ, /rt-stdin-only|oidc-stdin-only|input-gh-stdin-only|gh-stdin-only/);
    }
    assert.deepEqual(await exchange(relay.socket, {op: 'pass-find', key: 'k'}), {status: 'miss'});
    assert.equal(apiRequests.length, 1);
    assert.equal(apiRequests[0].auth, 'Bearer input-gh-stdin-only');

    const res = await exchange(relay.socket, {op: 'pass-publish', key: 'k', proof: DIGEST_A});
    assert.equal(res.status, 'error');
    assert.equal(res.kind, 'refused');
    const seen = (await readFile(envLog, 'utf8')).trim().split('\n').map(JSON.parse);
    assert.equal(seen.length, 1);
    assert.deepEqual(seen[0].credentials, []);
  } finally {
    if (relay) await stopRelay(relay);
    apiServer.closeAllConnections?.();
    await new Promise((resolve) => apiServer.close(resolve));
    await rm(dir, {recursive: true, force: true});
  }
});

test('initial empty miss costs 1 list call; distinct digests use slots 0 and 1 and dedup; sibling 409 never suppresses sibling find', async () => {
  const key = 'cargo test --lib';
  const name0 = passArtifactName('0.14.0', {RUNNER_OS: 'Linux', RUNNER_ARCH: 'X64'}, key, 0);
  const name1 = passArtifactName('0.14.0', {RUNNER_OS: 'Linux', RUNNER_ARCH: 'X64'}, key, 1);
  const safeName = key.replace(/[^A-Za-z0-9._-]/g, '_');

  // Ordinary empty miss: 1 list call, miss.
  const emptyMirror = fakeMirror();
  const emptyWs = await makeWorkspace('empty-miss');
  const emptyDispatch = createRelayDispatcher({
    cacheApi: noopCache, shareApi: emptyMirror, env: emptyWs.env, base: emptyWs.base, work: emptyWs.work,
    incoming: emptyWs.incoming, workspace: emptyWs.workspace, seed: seedDirectory(emptyWs.base),
    peer: {enabled: true, bin: launcher, store: emptyWs.store, outputsStore: emptyWs.outputsStore, version: '0.14.0', role: 'check', retentionDays: 1, canPublish: false, canAttest: false},
    tokens: {githubToken: 'gh'},
    run: stubRunner(emptyWs.env).run,
  });
  assert.deepEqual(await emptyDispatch({op: 'pass-find', key}), {status: 'miss'});
  assert.equal(emptyMirror.calls.list.length, 1);
  assert.equal(emptyMirror.calls.list[0].name, name0);

  // Two distinct proof digests in one job go to slots 0 and 1; same digest twice uploads once.
  const mirror = fakeMirror({runId: 500});
  const wsA = await makeWorkspace('multi-digest', {ACTIONS_RUNTIME_TOKEN: 'rt'});
  const dispatchA = createRelayDispatcher({
    cacheApi: noopCache, shareApi: mirror, env: wsA.env, base: wsA.base, work: wsA.work,
    incoming: wsA.incoming, workspace: wsA.workspace, seed: seedDirectory(wsA.base),
    peer: {enabled: true, bin: launcher, store: wsA.store, outputsStore: wsA.outputsStore, version: '0.14.0', role: 'record', retentionDays: 1, canPublish: true, canAttest: false},
    tokens: {runtimeToken: 'rt', githubToken: 'gh'},
    run: stubRunner(wsA.env).run,
  });
  assert.deepEqual(await dispatchA({op: 'pass-publish', key, proof: DIGEST_A}), {status: 'hit'});
  assert.deepEqual(await dispatchA({op: 'pass-publish', key, proof: DIGEST_A}), {status: 'miss'});
  assert.deepEqual(await dispatchA({op: 'pass-publish', key, proof: DIGEST_B}), {status: 'hit'});
  assert.deepEqual(mirror.calls.upload.map((u) => u.name), [name0, name1]);

  // The collision budget does not cap the number of distinct passes.
  for (let slot = 2; slot <= 8; slot++) {
    const proof = `p-${slot.toString().padStart(32, '0')}`;
    assert.deepEqual(await dispatchA({op: 'pass-publish', key, proof}), {status: 'hit'});
  }
  assert.equal(mirror.calls.upload.at(-1).name, `${name0}-8`);

  // A sibling already using slot 0 can still supply a pass to this job.
  const wrappedMirror = fakeMirror({
    runId: 500,
    onUpload({name, captured}) {
      if (name === name0) {
        throw new Error('Failed to CreateArtifact: Received non-retryable error: Failed request: (409) Conflict');
      }
      const id = 900 + wrappedMirror.artifacts.length;
      const bytes = Object.values(captured).reduce((sum, b) => sum + b.length, 0);
      const art = {
        id,
        name,
        size_in_bytes: Math.max(1, bytes),
        expired: false,
        created_at: new Date(1797100000000 + id * 1000).toISOString(),
        expires_at: '2999-01-01T00:00:00Z',
        workflow_run: {id: 500, repository_id: 42, head_repository_id: 42},
      };
      wrappedMirror.seed(art, captured);
      return {id, size: bytes};
    },
  });
  wrappedMirror.seed({
    id: 801,
    name: name0,
    size_in_bytes: 500,
    expired: false,
    created_at: '2026-12-12T10:00:00Z',
    expires_at: '2999-01-01T00:00:00Z',
    workflow_run: {id: 500, repository_id: 42, head_repository_id: 42},
  }, {[`proofs/${safeName}.json`]: JSON.stringify({v: 1, key, proofs: [{digest: DIGEST_A}]})});

  const wsB = await makeWorkspace('sibling-409', {ACTIONS_RUNTIME_TOKEN: 'rt', STUB_MERGE_FROM_PAYLOAD: '1'});
  const dispatchB = createRelayDispatcher({
    cacheApi: noopCache, shareApi: wrappedMirror, env: wsB.env, base: wsB.base, work: wsB.work,
    incoming: wsB.incoming, workspace: wsB.workspace, seed: seedDirectory(wsB.base),
    peer: {enabled: true, bin: launcher, store: wsB.store, outputsStore: wsB.outputsStore, version: '0.14.0', role: 'record', retentionDays: 1, canPublish: true, canAttest: false},
    tokens: {runtimeToken: 'rt', githubToken: 'gh'},
    run: stubRunner(wsB.env).run,
  });
  assert.deepEqual(await dispatchB({op: 'pass-publish', key, proof: DIGEST_B}), {status: 'hit'});
  assert.deepEqual(wrappedMirror.calls.upload.map((u) => u.name), [name0, name1]);
  assert.deepEqual(await dispatchB({op: 'pass-find', key}), {status: 'hit', more: true});
  assert.deepEqual(wrappedMirror.calls.download.map((d) => d.id), [801]);

  // All slots returning (409) gives error unavailable 'no free pass slot'.
  const fullMirror = fakeMirror({
    onUpload() {
      throw new Error('Failed to CreateArtifact: Received non-retryable error: Failed request: (409) Conflict');
    },
  });
  const wsFull = await makeWorkspace('all-409', {ACTIONS_RUNTIME_TOKEN: 'rt'});
  const fullDispatch = createRelayDispatcher({
    cacheApi: noopCache, shareApi: fullMirror, env: wsFull.env, base: wsFull.base, work: wsFull.work,
    incoming: wsFull.incoming, workspace: wsFull.workspace, seed: seedDirectory(wsFull.base),
    peer: {enabled: true, bin: launcher, store: wsFull.store, outputsStore: wsFull.outputsStore, version: '0.14.0', role: 'record', retentionDays: 1, canPublish: true, canAttest: false},
    tokens: {runtimeToken: 'rt', githubToken: 'gh'},
    run: stubRunner(wsFull.env).run,
  });
  const fullRes = await fullDispatch({op: 'pass-publish', key, proof: DIGEST_A});
  assert.equal(fullRes.status, 'error');
  assert.equal(fullRes.kind, 'unavailable');
  assert.match(fullRes.message, /no free pass slot/);
  assert.equal(fullMirror.calls.upload.length, 8);
});

test('fresh scan reaches slot 1 when slot 0 has only seen artifacts; stops at slot 1 hit; supports page 2 and continuation past 16 invalid/duplicate', async () => {
  const key = 'pkg/slot-and-page';
  const name0 = passArtifactName('0.14.0', {RUNNER_OS: 'Linux', RUNNER_ARCH: 'X64'}, key, 0);
  const name1 = passArtifactName('0.14.0', {RUNNER_OS: 'Linux', RUNNER_ARCH: 'X64'}, key, 1);
  const name2 = passArtifactName('0.14.0', {RUNNER_OS: 'Linux', RUNNER_ARCH: 'X64'}, key, 2);
  const safeName = key.replace(/[^A-Za-z0-9._-]/g, '_');

  const mkArt = (id, name, digest = DIGEST_A, extra = {}) => ({
    id,
    name,
    size_in_bytes: 500,
    expired: false,
    created_at: new Date(1797100000000 + id * 1000).toISOString(),
    expires_at: '2999-01-01T00:00:00Z',
    workflow_run: {id: 400 + id, repository_id: 42, head_repository_id: 42},
    ...extra,
  });

  // Slot 0 has only seen artifact (or duplicate proof on slot 0), slot 1 has a fresh artifact; slot 2 is never listed on slot 1 hit.
  const slotMirror = fakeMirror();
  slotMirror.seed(mkArt(10, name0), {[`proofs/${safeName}.json`]: JSON.stringify({v: 1, key, proofs: [{digest: DIGEST_A}]})});
  slotMirror.seed(mkArt(11, name1), {[`proofs/${safeName}.json`]: JSON.stringify({v: 1, key, proofs: [{digest: DIGEST_B}]})});
  slotMirror.seed(mkArt(12, name2), {[`proofs/${safeName}.json`]: JSON.stringify({v: 1, key, proofs: [{digest: `p-${'c'.repeat(32)}`}]})});

  const wsSlot = await makeWorkspace('slot-scan', {STUB_MERGE_FROM_PAYLOAD: '1'});
  const slotDispatch = createRelayDispatcher({
    cacheApi: noopCache, shareApi: slotMirror, env: wsSlot.env, base: wsSlot.base, work: wsSlot.work,
    incoming: wsSlot.incoming, workspace: wsSlot.workspace, seed: seedDirectory(wsSlot.base),
    peer: {enabled: true, bin: launcher, store: wsSlot.store, outputsStore: wsSlot.outputsStore, version: '0.14.0', role: 'check', retentionDays: 1, canPublish: false, canAttest: false},
    tokens: {githubToken: 'gh'},
    run: stubRunner(wsSlot.env).run,
  });
  // First call hits slot 0 (replies hit{more:true}, slot 1 NOT listed yet).
  assert.deepEqual(await slotDispatch({op: 'pass-find', key}), {status: 'hit', more: true});
  assert.deepEqual(slotMirror.calls.list.map((c) => c.name), [name0]);

  // Fresh scan now sees slot 0 artifact 10 is already seen -> advances to slot 1 -> hits 11 -> stops before slot 2!
  assert.deepEqual(await slotDispatch({op: 'pass-find', key}), {status: 'hit', more: true});
  assert.deepEqual(slotMirror.calls.list.map((c) => c.name), [name0, name0, name1]);
  assert.deepEqual(slotMirror.calls.download.map((d) => d.id), [10, 11]);
  assert.equal(slotMirror.calls.list.some((c) => c.name === name2), false);

  // total_count: 150 leads to page 2 when page 1 yields no hit.
  const p2Mirror = fakeMirror();
  for (let i = 1; i <= 150; i += 1) {
    // First 100 entries (page 1) are expired; entry 150 on page 2 is valid!
    const isPage1 = i <= 100;
    p2Mirror.seed(
      mkArt(i, name0, DIGEST_A, isPage1 ? {expired: true} : {}),
      {[`proofs/${safeName}.json`]: JSON.stringify({v: 1, key, proofs: [{digest: DIGEST_A}]})},
    );
  }
  const wsP2 = await makeWorkspace('page-2', {STUB_MERGE_FROM_PAYLOAD: '1'});
  const p2Dispatch = createRelayDispatcher({
    cacheApi: noopCache, shareApi: p2Mirror, env: wsP2.env, base: wsP2.base, work: wsP2.work,
    incoming: wsP2.incoming, workspace: wsP2.workspace, seed: seedDirectory(wsP2.base),
    peer: {enabled: true, bin: launcher, store: wsP2.store, outputsStore: wsP2.outputsStore, version: '0.14.0', role: 'check', retentionDays: 1, canPublish: false, canAttest: false},
    tokens: {githubToken: 'gh'},
    run: stubRunner(wsP2.env).run,
  });
  assert.deepEqual(await p2Dispatch({op: 'pass-find', key}), {status: 'hit', more: true});
  assert.deepEqual(p2Mirror.calls.list.map((c) => c.page), [1, 2]);
  assert.deepEqual(p2Mirror.calls.download.map((d) => d.id), [150]);

  // 16 invalid/duplicate downloads reply miss{more:true}; next more:true call does NOT re-list and tries candidate 17.
  const contMirror = fakeMirror();
  for (let i = 1; i <= 18; i += 1) {
    if (i <= 2) {
      contMirror.seed(mkArt(i, name0), {[`proofs/${safeName}.json`]: JSON.stringify({v: 1, key, proofs: [{digest: DIGEST_B}]})});
    } else {
      // 16 newest (ids 18..3) have corrupt payload (stray file) -> rejected without hitting.
      contMirror.seed(mkArt(i, name0), {[`proofs/${safeName}.json`]: '{}', 'bad.sh': 'x'});
    }
  }
  const wsCont = await makeWorkspace('cont-16', {STUB_MERGE_FROM_PAYLOAD: '1'});
  const contDispatch = createRelayDispatcher({
    cacheApi: noopCache, shareApi: contMirror, env: wsCont.env, base: wsCont.base, work: wsCont.work,
    incoming: wsCont.incoming, workspace: wsCont.workspace, seed: seedDirectory(wsCont.base),
    peer: {enabled: true, bin: launcher, store: wsCont.store, outputsStore: wsCont.outputsStore, version: '0.14.0', role: 'check', retentionDays: 1, canPublish: false, canAttest: false},
    tokens: {githubToken: 'gh'},
    run: stubRunner(wsCont.env).run,
  });
  assert.deepEqual(await contDispatch({op: 'pass-find', key}), {status: 'miss', more: true});
  assert.equal(contMirror.calls.list.length, 1);
  assert.equal(contMirror.calls.download.length, 16);
  assert.deepEqual(await contDispatch({op: 'pass-find', key, more: true}), {status: 'hit', more: true});
  assert.equal(contMirror.calls.list.length, 1, 'continuation does not re-list page 1');
  assert.equal(contMirror.calls.download.at(-1).id, 2, '17th candidate tried immediately');

  // Zero-hit pages exceeding maxListCalls return miss{more:true} with progress and terminate without loops.
  const zeroMirror = fakeMirror({
    onList({name, page}) {
      const items = [mkArt(1, name, DIGEST_A, {expired: true})];
      Object.defineProperty(items, 'totalCount', {value: 200});
      return items;
    },
  });
  const wsZero = await makeWorkspace('zero-progress');
  const zeroDispatch = createRelayDispatcher({
    cacheApi: noopCache, shareApi: zeroMirror, env: wsZero.env, base: wsZero.base, work: wsZero.work,
    incoming: wsZero.incoming, workspace: wsZero.workspace, seed: seedDirectory(wsZero.base),
    peer: {enabled: true, bin: launcher, store: wsZero.store, outputsStore: wsZero.outputsStore, version: '0.14.0', role: 'check', retentionDays: 1, canPublish: false, canAttest: false},
    tokens: {githubToken: 'gh'},
    run: stubRunner(wsZero.env).run,
    limits: {maxSlots: 2, maxPages: 2, maxListCalls: 3},
  });
  assert.deepEqual(await zeroDispatch({op: 'pass-find', key}), {status: 'miss', more: true});
  assert.deepEqual(zeroMirror.calls.list.map((c) => [c.name === name0 ? 0 : 1, c.page]), [[0, 1], [0, 2], [1, 1]]);
  assert.deepEqual(await zeroDispatch({op: 'pass-find', key, more: true}), {status: 'miss'});
  assert.deepEqual(zeroMirror.calls.list.map((c) => [c.name === name0 ? 0 : 1, c.page]), [[0, 1], [0, 2], [1, 1], [1, 2]]);

  // Rate limit reserve enforced on page 2 / slot 1 list calls too.
  let rateCall = 0;
  const rateLaterMirror = fakeMirror({
    onList({name}) {
      rateCall += 1;
      const items = rateCall === 1 ? [mkArt(1, name, DIGEST_A, {expired: true})] : [mkArt(2, name)];
      Object.defineProperty(items, 'rate', {value: {limit: 1000, remaining: rateCall === 1 ? 400 : 100, reset: Math.floor(Date.now() / 1000) + 60}});
      return items;
    },
  });
  const wsRate = await makeWorkspace('rate-later');
  const rateLaterDispatch = createRelayDispatcher({
    cacheApi: noopCache, shareApi: rateLaterMirror, env: wsRate.env, base: wsRate.base, work: wsRate.work,
    incoming: wsRate.incoming, workspace: wsRate.workspace, seed: seedDirectory(wsRate.base),
    peer: {enabled: true, bin: launcher, store: wsRate.store, outputsStore: wsRate.outputsStore, version: '0.14.0', role: 'check', retentionDays: 1, canPublish: false, canAttest: false},
    tokens: {githubToken: 'gh'},
    run: stubRunner(wsRate.env).run,
  });
  const rateLaterRes = await rateLaterDispatch({op: 'pass-find', key});
  assert.equal(rateLaterRes.status, 'error');
  assert.equal(rateLaterRes.kind, 'unavailable');
  assert.equal(rateLaterMirror.calls.download.length, 0);
});

test('failed second bundle leaves no merged proof and no partial seed, and fetch never sees a partial bundle', async () => {
  const key = 'pkg/failed-seed';
  const name0 = passArtifactName('0.14.0', {RUNNER_OS: 'Linux', RUNNER_ARCH: 'X64'}, key, 0);
  const safeName = key.replace(/[^A-Za-z0-9._-]/g, '_');
  const bundle1 = '1'.repeat(64);
  const bundle2 = '2'.repeat(64);

  // Create a payload where bundles/bundle1 is a regular dir and bundles/bundle2 is a symlink/unreadable dir
  // Wait: checkPayload checks bundles before seedBundles, so simulate bundle2 failing during seedBundles by
  // making seed/<bundle2> a pre-existing regular FILE (non-directory) which triggers seed target refusal after bundle1 stages!
  const mirror = fakeMirror();
  mirror.seed({
    id: 91,
    name: name0,
    size_in_bytes: 500,
    expired: false,
    created_at: '2026-12-12T10:00:00Z',
    expires_at: '2999-01-01T00:00:00Z',
    workflow_run: {id: 491, repository_id: 42, head_repository_id: 42},
  }, {
    [`proofs/${safeName}.json`]: JSON.stringify({v: 1, key, proofs: [{digest: DIGEST_A}]}),
    [`bundles/${bundle1}/objects/m`]: 'one',
    [`bundles/${bundle2}/objects/m`]: 'two',
  });

  const ws = await makeWorkspace('failed-seed', {STUB_MERGE_FROM_PAYLOAD: '1'});
  const seedDir = seedDirectory(ws.base);
  await mkdir(seedDir, {recursive: true});
  await writeFile(path.join(seedDir, bundle2), 'not-a-directory');

  const runner = stubRunner(ws.env);
  const dispatch = createRelayDispatcher({
    cacheApi: noopCache, shareApi: mirror, env: ws.env, base: ws.base, work: ws.work,
    incoming: ws.incoming, workspace: ws.workspace, seed: seedDir,
    peer: {enabled: true, bin: launcher, store: ws.store, outputsStore: ws.outputsStore, version: '0.14.0', role: 'check', retentionDays: 1, canPublish: false, canAttest: false},
    tokens: {githubToken: 'gh'},
    run: runner.run,
  });

  assert.deepEqual(await dispatch({op: 'pass-find', key}), {status: 'miss'});
  assert.equal(runner.invocations.some((c) => c.args[0] === 'store' && c.args[1] === 'merge'), false, 'merge does not run if seeding fails');
  assert.deepEqual(await readdir(path.join(ws.store, 'proofs')).catch(() => []), []);
  await assert.rejects(access(path.join(seedDir, bundle1)));
  assert.deepEqual(await dispatch({op: 'fetch', content: bundle1, into: path.join(ws.incoming, 'fetch-1-0')}), {status: 'miss'});
});

test('delayed downloads hold slot and staging until settled across 3 concurrent requests; delayed uploads hold staging and serialize duplicates', async () => {
  const key = 'pkg/delayed';
  const name0 = passArtifactName('0.14.0', {RUNNER_OS: 'Linux', RUNNER_ARCH: 'X64'}, key, 0);
  const safeName = key.replace(/[^A-Za-z0-9._-]/g, '_');

  let inFlightDownloads = 0;
  let peakDownloads = 0;
  const releaseDownloads = [];
  const downloadPaths = [];
  const dlMirror = fakeMirror({
    onDownload({into}) {
      inFlightDownloads += 1;
      peakDownloads = Math.max(peakDownloads, inFlightDownloads);
      downloadPaths.push(into);
      return new Promise((resolve) => {
        releaseDownloads.push(() => {
          inFlightDownloads -= 1;
          resolve();
        });
      });
    },
  });
  dlMirror.seed({
    id: 301,
    name: name0,
    size_in_bytes: 500,
    expired: false,
    created_at: '2026-12-12T10:00:00Z',
    expires_at: '2999-01-01T00:00:00Z',
    workflow_run: {id: 401, repository_id: 42, head_repository_id: 42},
  }, {[`proofs/${safeName}.json`]: JSON.stringify({v: 1, key, proofs: [{digest: DIGEST_A}]})});

  const wsDl = await makeWorkspace('delayed-dl');
  const dlDispatch = createRelayDispatcher({
    cacheApi: noopCache, shareApi: dlMirror, env: wsDl.env, base: wsDl.base, work: wsDl.work,
    incoming: wsDl.incoming, workspace: wsDl.workspace, seed: seedDirectory(wsDl.base),
    peer: {enabled: true, bin: launcher, store: wsDl.store, outputsStore: wsDl.outputsStore, version: '0.14.0', role: 'check', retentionDays: 1, canPublish: false, canAttest: false},
    tokens: {githubToken: 'gh'},
    run: stubRunner(wsDl.env).run,
    limits: {lookupMs: 25},
  });
  const dlSocket = path.join(wsDl.relayDir, 'dl.sock');
  const dlServer = await serveRelay({socket: dlSocket, handle: dlDispatch});
  try {
    const req1 = exchange(dlSocket, {op: 'pass-find', key});
    const req2 = exchange(dlSocket, {op: 'pass-find', key});
    const req3 = exchange(dlSocket, {op: 'pass-find', key});

    for (let i = 0; i < 100 && releaseDownloads.length < 2; i += 1) {
      await new Promise((r) => setTimeout(r, 10));
    }
    assert.equal(releaseDownloads.length, 2);
    const [res1, res2] = await Promise.all([req1, req2]);
    assert.equal(res1.kind, 'timeout');
    assert.equal(res2.kind, 'timeout');

    // Even after timeout replies, slots stay held (req3 has NOT started download #3) and staging dirs still exist!
    await new Promise((r) => setTimeout(r, 30));
    assert.equal(inFlightDownloads, 2);
    assert.equal(peakDownloads, 2);
    assert.equal(releaseDownloads.length, 2, '3rd request waits until one delayed download settles');
    await access(downloadPaths[0]);
    await access(downloadPaths[1]);

    // Settle the two delayed downloads -> staging cleaned up, 3rd request now runs and also gets timeout at 25ms.
    releaseDownloads.shift()();
    releaseDownloads.shift()();
    for (let i = 0; i < 100 && releaseDownloads.length < 1; i += 1) {
      await new Promise((r) => setTimeout(r, 10));
    }
    assert.equal(releaseDownloads.length, 1);
    assert.equal(peakDownloads, 2);
    await assert.rejects(access(downloadPaths[0]));
    await assert.rejects(access(downloadPaths[1]));
    const res3 = await req3;
    assert.equal(res3.kind, 'timeout');
    releaseDownloads.shift()();
    await new Promise((r) => setTimeout(r, 30));
    await assert.rejects(access(downloadPaths[2]));
  } finally {
    dlServer.close();
    dlServer.closeAllConnections?.();
  }

  // Delayed upload: keeps staging until upload settles, and a duplicate publish waits for it without re-uploading.
  let uploadCount = 0;
  let uploadRoot;
  const started = Promise.withResolvers();
  const upload = Promise.withResolvers();
  const ulMirror = fakeMirror({
    onUpload({root: r}) {
      uploadCount += 1;
      uploadRoot = r;
      started.resolve();
      return upload.promise;
    },
  });
  const wsUl = await makeWorkspace('delayed-ul', {ACTIONS_RUNTIME_TOKEN: 'rt'});
  const ulDispatch = createRelayDispatcher({
    cacheApi: noopCache, shareApi: ulMirror, env: wsUl.env, base: wsUl.base, work: wsUl.work,
    incoming: wsUl.incoming, workspace: wsUl.workspace, seed: seedDirectory(wsUl.base),
    peer: {enabled: true, bin: launcher, store: wsUl.store, outputsStore: wsUl.outputsStore, version: '0.14.0', role: 'record', retentionDays: 1, canPublish: true, canAttest: false},
    tokens: {runtimeToken: 'rt', githubToken: 'gh'},
    run: stubRunner(wsUl.env).run,
  });

  const controller = new AbortController();
  const ulPromise1 = ulDispatch({op: 'pass-publish', key, proof: DIGEST_A}, controller.signal);
  // Abort an in-flight upload, never the pack subprocess that prepares it.
  await Promise.race([
    started.promise,
    ulPromise1.then((result) => assert.fail(`publish ended before upload: ${JSON.stringify(result)}`)),
  ]);
  controller.abort();
  const ulRes1 = await ulPromise1;
  assert.equal(ulRes1.kind, 'timeout');
  await access(uploadRoot);

  // Duplicate publish arrives while delayed upload is still unsettled -> waits for it, then gets miss with 0 extra uploads!
  const ulPromise2 = ulDispatch({op: 'pass-publish', key, proof: DIGEST_A});
  await new Promise((r) => setTimeout(r, 30));
  assert.equal(uploadCount, 1);
  upload.resolve({id: 555, size: 100});
  assert.deepEqual(await ulPromise2, {status: 'miss'});
  assert.equal(uploadCount, 1);
  await assert.rejects(access(uploadRoot));

  // Concurrent distinct digests for the same key serialize per key and take slots 0 and 1 without colliding.
  const uploadEvents = [];
  let releaseFirst;
  const serialMirror = fakeMirror({
    onUpload({name}) {
      uploadEvents.push(`start:${name}`);
      if (uploadEvents.length === 1) {
        return new Promise((resolve) => {
          releaseFirst = () => {
            uploadEvents.push(`end:${name}`);
            resolve({id: 701, size: 10});
          };
        });
      }
      uploadEvents.push(`end:${name}`);
      return {id: 702, size: 10};
    },
  });
  const wsSer = await makeWorkspace('serial-key', {ACTIONS_RUNTIME_TOKEN: 'rt'});
  const serDispatch = createRelayDispatcher({
    cacheApi: noopCache, shareApi: serialMirror, env: wsSer.env, base: wsSer.base, work: wsSer.work,
    incoming: wsSer.incoming, workspace: wsSer.workspace, seed: seedDirectory(wsSer.base),
    peer: {enabled: true, bin: launcher, store: wsSer.store, outputsStore: wsSer.outputsStore, version: '0.14.0', role: 'record', retentionDays: 1, canPublish: true, canAttest: false},
    tokens: {runtimeToken: 'rt', githubToken: 'gh'},
    run: stubRunner(wsSer.env).run,
  });
  const pA = serDispatch({op: 'pass-publish', key, proof: DIGEST_A});
  const pB = serDispatch({op: 'pass-publish', key, proof: DIGEST_B});
  for (let i = 0; i < 100 && !releaseFirst; i += 1) await new Promise((r) => setTimeout(r, 10));
  await new Promise((r) => setTimeout(r, 30));
  assert.deepEqual(uploadEvents, [`start:${name0}`], 'second distinct publish waits for first on same key');
  releaseFirst();
  assert.deepEqual(await Promise.all([pA, pB]), [{status: 'hit'}, {status: 'hit'}]);
  assert.deepEqual(uploadEvents, [
    `start:${name0}`,
    `end:${name0}`,
    `start:${passArtifactName('0.14.0', {RUNNER_OS: 'Linux', RUNNER_ARCH: 'X64'}, key, 1)}`,
    `end:${passArtifactName('0.14.0', {RUNNER_OS: 'Linux', RUNNER_ARCH: 'X64'}, key, 1)}`,
  ]);
});

test('continuation after 16 duplicates, cursor TTL expiry, safe nextUrl handling, and child close staging retention', async () => {
  const key = 'pkg/dup16';
  const name0 = passArtifactName('0.14.0', {RUNNER_OS: 'Linux', RUNNER_ARCH: 'X64'}, key, 0);
  const safeName = key.replace(/[^A-Za-z0-9._-]/g, '_');

  // 16 distinct-id artifacts that all hold an already-merged proof (added=0, seeded=0) -> miss{more:true};
  // next more:true call tries candidate 17 without re-listing and imports DIGEST_B!
  const dupMirror = fakeMirror();
  const existingProof = JSON.stringify({v: 1, key, proofs: [{digest: DIGEST_A}]});
  const newProof = JSON.stringify({v: 1, key, proofs: [{digest: DIGEST_B}]});
  const mkArt = (id) => ({
    id,
    name: name0,
    size_in_bytes: 500,
    expired: false,
    created_at: new Date(1797100000000 + id * 1000).toISOString(),
    expires_at: '2999-01-01T00:00:00Z',
    workflow_run: {id: 400 + id, repository_id: 42, head_repository_id: 42},
  });
  dupMirror.seed(mkArt(1), {[`proofs/${safeName}.json`]: newProof});
  for (let i = 2; i <= 17; i += 1) {
    dupMirror.seed(mkArt(i), {[`proofs/${safeName}.json`]: existingProof});
  }

  const wsDup = await makeWorkspace('dup-16', {STUB_MERGE_FROM_PAYLOAD: '1'});
  await mkdir(path.join(wsDup.store, 'proofs'), {recursive: true});
  await writeFile(path.join(wsDup.store, 'proofs', `${safeName}.json`), existingProof);

  let clock = 1000;
  const dupDispatch = createRelayDispatcher({
    cacheApi: noopCache, shareApi: dupMirror, env: wsDup.env, base: wsDup.base, work: wsDup.work,
    incoming: wsDup.incoming, workspace: wsDup.workspace, seed: seedDirectory(wsDup.base),
    peer: {enabled: true, bin: launcher, store: wsDup.store, outputsStore: wsDup.outputsStore, version: '0.14.0', role: 'check', retentionDays: 1, canPublish: false, canAttest: false},
    tokens: {githubToken: 'gh'},
    run: stubRunner(wsDup.env).run,
    now: () => clock,
    limits: {lookupMs: 5000},
  });
  assert.deepEqual(await dupDispatch({op: 'pass-find', key}), {status: 'miss', more: true});
  assert.equal(dupMirror.calls.list.length, 1);
  assert.equal(dupMirror.calls.download.length, 16);
  assert.deepEqual(await dupDispatch({op: 'pass-find', key, more: true}), {status: 'hit', more: true});
  assert.equal(dupMirror.calls.list.length, 1);
  assert.equal(dupMirror.calls.download.at(-1).id, 1);

  // Cursor older than lookupMs resets and re-lists from slot 0 page 1 even with more:true.
  clock += 10000;
  assert.deepEqual(await dupDispatch({op: 'pass-find', key, more: true}), {status: 'miss'});
  assert.equal(dupMirror.calls.list.length, 3, 'expired cursor re-listed slot 0 and empty slot 1');

  // Validates nextUrl from backend and ignores unsafe nextUrl; uses safe nextUrl for page 2.
  const linkMirror = fakeMirror({
    onList({page, nextUrl}) {
      if (page === 1) {
        const items = [mkArt(101)];
        Object.defineProperty(items, 'nextUrl', {
          value: `https://api.github.com/repos/o/r/actions/artifacts?name=${encodeURIComponent(name0)}&per_page=100&page=2`,
        });
        return items;
      }
      assert.equal(nextUrl, `https://api.github.com/repos/o/r/actions/artifacts?name=${encodeURIComponent(name0)}&per_page=100&page=2`);
      const items = [mkArt(102)];
      Object.defineProperty(items, 'nextUrl', {
        value: 'https://evil.example/repos/o/r/actions/artifacts?name=x&page=3',
      });
      return items;
    },
  });
  linkMirror.artifacts.length = 0;
  linkMirror.seed(mkArt(101), {[`proofs/${safeName}.json`]: existingProof});
  linkMirror.seed(mkArt(102), {[`proofs/${safeName}.json`]: newProof});
  const wsLink = await makeWorkspace('next-link', {STUB_MERGE_FROM_PAYLOAD: '1'});
  await mkdir(path.join(wsLink.store, 'proofs'), {recursive: true});
  await writeFile(path.join(wsLink.store, 'proofs', `${safeName}.json`), existingProof);
  const linkDispatch = createRelayDispatcher({
    cacheApi: noopCache, shareApi: linkMirror, env: wsLink.env, base: wsLink.base, work: wsLink.work,
    incoming: wsLink.incoming, workspace: wsLink.workspace, seed: seedDirectory(wsLink.base),
    peer: {enabled: true, bin: launcher, store: wsLink.store, outputsStore: wsLink.outputsStore, version: '0.14.0', role: 'check', retentionDays: 1, canPublish: false, canAttest: false},
    tokens: {githubToken: 'gh'},
    run: stubRunner(wsLink.env).run,
    limits: {maxSlots: 1},
  });
  assert.deepEqual(await linkDispatch({op: 'pass-find', key}), {status: 'hit'});
  assert.equal(linkMirror.calls.list.length, 2);
  assert.equal(linkMirror.calls.list[1].nextUrl?.startsWith('https://api.github.com/repos/o/r/'), true);

  // Real child process close wait: aborted runCli holds publish staging until child actually closes.
  const slowBin = path.join(root, 'slow-child-close');
  await writeFile(
    slowBin,
    `#!/bin/sh\n'${process.execPath}' -e 'process.on("SIGTERM", () => setTimeout(() => process.exit(0), 90)); setInterval(() => {}, 1000);'\n`,
  );
  await chmod(slowBin, 0o755);
  const wsChild = await makeWorkspace('child-close', {ACTIONS_RUNTIME_TOKEN: 'rt'});
  const retained = [];
  const childDispatch = createRelayDispatcher({
    cacheApi: noopCache, shareApi: fakeMirror(), env: wsChild.env, base: wsChild.base, work: wsChild.work,
    incoming: wsChild.incoming, workspace: wsChild.workspace, seed: seedDirectory(wsChild.base),
    peer: {enabled: true, bin: slowBin, store: wsChild.store, outputsStore: wsChild.outputsStore, version: '0.14.0', role: 'record', retentionDays: 1, canPublish: true, canAttest: false},
    tokens: {runtimeToken: 'rt', githubToken: 'gh'},
    limits: {publishMs: 30},
  });
  const childRes = await childDispatch({op: 'pass-publish', key, proof: DIGEST_A}, undefined, (p) => retained.push(p));
  assert.equal(childRes.kind, 'timeout');
  assert.equal(retained.length, 1);
  // Staging directory still exists immediately after timeout return until child closes!
  assert.equal((await readdir(wsChild.work)).length, 1);
  await Promise.all(retained);
  assert.equal((await readdir(wsChild.work)).length, 0);
});
