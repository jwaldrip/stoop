import test from 'node:test';
import assert from 'node:assert/strict';
import {spawnSync} from 'node:child_process';
import {createHash} from 'node:crypto';
import {createServer} from 'node:http';
import {cp, mkdir, mkdtemp, readFile, realpath, rm, stat, utimes, writeFile} from 'node:fs/promises';
import {fileURLToPath} from 'node:url';
import os from 'node:os';
import path from 'node:path';
import {tarArchive} from '../fixtures/tar-fixture.mjs';
import {setup} from '../src/main.js';
import {finish} from '../src/post.js';
import {cacheBackend} from '../src/lib/cache-backend.js';
import {unpack} from '../src/lib/unpack.js';
import {cachePaths} from '../src/lib/store.js';
import {gunzipSync, zstdDecompressSync} from 'node:zlib';

const originalEnv = {...process.env};
const windows = process.platform === 'win32';
const hasZstd = () => ['zstd', 'zstdmt'].every((tool) => spawnSync(tool, ['--version'], {windowsHide: true}).status === 0);
let root;
let server;
let base;
let uploaded;
let reservation;
const releases = new Map();

function preventDownloadTimeout(t) {
  t.mock.method(AbortSignal, 'timeout', () => new AbortController().signal);
}

function readBody(request) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    request.on('data', (chunk) => chunks.push(chunk));
    request.on('end', () => resolve(Buffer.concat(chunks)));
    request.on('error', reject);
  });
}

/** Points the toolkit at the loopback cache service, on the cache service version given. */
function useService(version) {
  process.env.ACTIONS_RUNTIME_TOKEN = 'fixture-token';
  process.env.ACTIONS_CACHE_MODE = 'write';
  delete process.env.ACTIONS_CACHE_SERVICE_V2;
  delete process.env.ACTIONS_RESULTS_URL;
  delete process.env.ACTIONS_CACHE_URL;
  if (version === 'v2') {
    process.env.ACTIONS_RESULTS_URL = base;
    process.env.ACTIONS_CACHE_SERVICE_V2 = 'true';
  } else {
    process.env.ACTIONS_CACHE_URL = base;
  }
}

test.before(async () => {
  root = await mkdtemp(path.join(os.tmpdir(), 'stoop-toolkit-cache-'));
  server = createServer(async (request, response) => {
    const body = await readBody(request);
    const url = new URL(request.url, base);
    if (request.method === 'GET' && releases.has(url.pathname)) {
      response.writeHead(200).end(releases.get(url.pathname));
    } else if (request.method === 'POST' && url.pathname === '/_apis/artifactcache/caches') {
      reservation = JSON.parse(body);
      response.writeHead(201, {'content-type': 'application/json'}).end('{"cacheId":1}');
    } else if (request.method === 'PATCH' && url.pathname === '/_apis/artifactcache/caches/1') {
      uploaded = body;
      response.writeHead(204).end();
    } else if (request.method === 'POST' && url.pathname === '/_apis/artifactcache/caches/1') {
      response.writeHead(204).end();
    } else if (request.method === 'GET' && url.pathname === '/_apis/artifactcache/cache') {
      response.writeHead(200, {'content-type': 'application/json'}).end(JSON.stringify({
        cacheKey: reservation.key, archiveLocation: `${base}download`,
      }));
    } else if (request.method === 'POST' && url.pathname.endsWith('/GetCacheEntryDownloadURL')) {
      const query = JSON.parse(body);
      response.writeHead(200, {'content-type': 'application/json'}).end(JSON.stringify({
        ok: query.version === reservation.version && (query.key === reservation.key
          || (query.restore_keys ?? []).some((prefix) => reservation.key.startsWith(prefix))),
        matchedKey: reservation.key,
        signedDownloadUrl: `${base}download`,
      }));
    } else if (request.method === 'GET' && url.pathname === '/download') {
      response.writeHead(200, {'content-length': uploaded.length}).end(uploaded);
    } else if (request.method === 'GET' && url.pathname === '/chunked') {
      response.writeHead(200);
      response.write('12345');
      response.end('67890');
    } else if (request.method === 'GET' && url.pathname === '/stall') {
      response.writeHead(200);
      response.write('1');
    } else {
      response.writeHead(404).end();
    }
  });
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  base = `http://127.0.0.1:${server.address().port}/`;
});

test.after(async () => {
  for (const key of Object.keys(process.env)) if (!(key in originalEnv)) delete process.env[key];
  Object.assign(process.env, originalEnv);
  server.closeAllConnections();
  await new Promise((resolve, reject) => server.close((error) => (error ? reject(error) : resolve())));
  await rm(root, {recursive: true, force: true});
});

for (const format of ['gzip', 'zstd']) {
  const skip = windows
    ? 'the real toolkit round trip is proven on Linux and macOS only'
    : format === 'zstd' && !hasZstd() && 'zstd and zstdmt are required';
  test(`a toolkit ${format} archive unpacks to the same bytes, times and private modes`, {skip}, async (t) => {
    preventDownloadTimeout(t);
    const work = await mkdtemp(path.join(root, `${format}-`));
    const workspace = path.join(work, 'workspace', 'repo');
    const runnerTemp = path.join(work, 'temp');
    const store = path.join(runnerTemp, 'stoop', 'store');
    await mkdir(path.join(store, 'proofs'), {recursive: true});
    await mkdir(workspace, {recursive: true});
    const proof = path.join(store, 'proofs', 'item');
    await writeFile(proof, 'a real toolkit archive');
    await mkdir(path.join(store, 'proofs', 'metrics'));
    await writeFile(path.join(store, 'proofs', 'metrics', 'kept'), 'nested-proof');
    await mkdir(path.join(store, 'metrics', 'v1'), {recursive: true});
    await writeFile(path.join(store, 'metrics', 'v1', 'days.json'), 'local-metrics-must-not-be-uploaded');
    const timestamp = new Date('2023-11-14T22:13:20Z');
    await utimes(proof, timestamp, timestamp);
    Object.assign(process.env, {RUNNER_TEMP: runnerTemp, GITHUB_WORKSPACE: workspace,
      CACHE_UPLOAD_CONCURRENCY: '1', CACHE_UPLOAD_CHUNK_SIZE: '32'});
    delete process.env.COPYFILE_DISABLE;
    useService('v1');
    process.env.PATH = originalEnv.PATH;
    if (format === 'gzip') {
      // With no zstd on PATH the toolkit chooses gzip, so this case is the same on every runner.
      const fake = path.join(work, 'no-zstd');
      await mkdir(fake);
      await writeFile(path.join(fake, 'zstd'), '#!/bin/sh\nexit 1\n', {mode: 0o755});
      process.env.PATH = `${fake}${path.delimiter}${originalEnv.PATH}`;
    }
    uploaded = undefined;
    const key = `test-${format}`;
    const backend = cacheBackend();
    assert.equal(await backend.save(cachePaths(store), key), 1);
    assert.equal(process.env.COPYFILE_DISABLE, undefined, 'the save restores the caller environment');
    assert.deepEqual([...uploaded.subarray(0, format === 'gzip' ? 2 : 4)],
      format === 'gzip' ? [0x1f, 0x8b] : [0x28, 0xb5, 0x2f, 0xfd]);
    const found = await backend.resolve({key, prefix: `test-${format}-`}, cachePaths(store));
    assert.equal(found.key, key);
    const archive = path.join(work, 'archive');
    await backend.download(found.location, archive, {maxBytes: 300 * 1024 * 1024, timeoutMs: 2000});
    const contents = format === 'gzip' ? gunzipSync(uploaded) : zstdDecompressSync(uploaded);
    assert.equal(contents.includes(Buffer.from('local-metrics-must-not-be-uploaded')), false);
    const storePrefix = path.relative(workspace, store).split(path.sep).join('/');
    assert.equal(contents.includes(Buffer.from(`${storePrefix}/metrics/`)), false);
    assert.equal(contents.includes(Buffer.from(`${storePrefix}/metrics\0`)), false);
    const stage = path.join(work, 'stage');
    await unpack(archive, stage, store, workspace);
    const restored = path.join(stage, 'proofs', 'item');
    assert.equal(await readFile(restored, 'utf8'), 'a real toolkit archive');
    assert.equal(await readFile(path.join(stage, 'proofs', 'metrics', 'kept'), 'utf8'), 'nested-proof');
    await assert.rejects(readFile(path.join(stage, 'metrics', 'v1', 'days.json')));
    assert.equal((await stat(restored)).mtimeMs, timestamp.getTime());
    assert.equal((await stat(restored)).mode & 0o777, 0o600);
    assert.equal((await stat(path.dirname(restored))).mode & 0o777, 0o700);
  });
}

test('a top-level file named metrics remains in the toolkit archive', {skip: windows}, async (t) => {
  preventDownloadTimeout(t);
  const work = await mkdtemp(path.join(root, 'metrics-file-'));
  const workspace = path.join(work, 'workspace');
  const runnerTemp = path.join(work, 'temp');
  const store = path.join(runnerTemp, 'stoop', 'store');
  await mkdir(store, {recursive: true});
  await mkdir(workspace);
  await writeFile(path.join(store, 'metrics'), 'ordinary metrics file');
  Object.assign(process.env, {RUNNER_TEMP: runnerTemp, GITHUB_WORKSPACE: workspace});
  process.env.PATH = originalEnv.PATH;
  useService('v1');
  uploaded = undefined;
  const backend = cacheBackend();
  const key = 'test-metrics-file';
  assert.equal(await backend.save(cachePaths(store), key), 1);
  const archive = path.join(work, 'archive');
  await writeFile(archive, uploaded);
  const stage = path.join(work, 'stage');
  await unpack(archive, stage, store, workspace);
  assert.equal(await readFile(path.join(stage, 'metrics'), 'utf8'), 'ordinary metrics file');
});

test('download enforces the compressed limit for declared and streamed lengths', async (t) => {
  preventDownloadTimeout(t);
  const backend = cacheBackend();
  uploaded = Buffer.from('1234567890');
  for (const [name, route] of [['declared', 'download'], ['streamed', 'chunked']]) {
    await assert.rejects(backend.download(`${base}${route}`, path.join(root, name),
      {maxBytes: 4, timeoutMs: 2000}), /compressed size limit/);
  }
});

test('a stalled download is aborted at its deadline', async () => {
  const backend = cacheBackend();
  await assert.rejects(backend.download(`${base}stall`, path.join(root, 'stalled'),
    {maxBytes: 100, timeoutMs: 50}));
});

test('verified releases reuse the same generation through setup and post', {skip: windows}, async () => {
  const work = await realpath(await mkdtemp(path.join(root, 'generation-')));
  const workspace = path.join(work, 'workspace');
  await mkdir(workspace);
  Object.assign(process.env, {RUNNER_TEMP: work, GITHUB_WORKSPACE: workspace, PATH: originalEnv.PATH});
  const actionDir = fileURLToPath(new URL('..', import.meta.url));
  const scope = originalEnv.E1_SCOPE || 'e1-a';
  const env = {RUNNER_TEMP: work, RUNNER_OS: 'Linux', RUNNER_ARCH: 'X64', PATH: originalEnv.PATH,
    GITHUB_WORKSPACE: workspace, GITHUB_RUN_ID: '123', GITHUB_RUN_ATTEMPT: '1', STOOP_REPORT: 'off',
    STOOP_OUTPUTS_STORE: path.join(work, 'outputs'),
    GITHUB_REPOSITORY: originalEnv.GITHUB_REPOSITORY || 'fixture/repo',
    GITHUB_REPOSITORY_ID: originalEnv.GITHUB_REPOSITORY_ID || '1',
    GITHUB_REPOSITORY_OWNER_ID: originalEnv.GITHUB_REPOSITORY_OWNER_ID || '2',
    E1_BINARY: originalEnv.E1_BINARY, STUB_NODE: process.execPath,
    STUB_PATH: path.join(actionDir, 'fixtures', 'stoop-stub.cjs'), STUB_VERIFY_REQUIRE_ATTEST: '1'};
  const saved = new Map();
  const coreApi = {saveState: (name, value) => saved.set(name, value), getState: (name) => saved.get(name),
    addPath() {}, exportVariable() {}, notice: console.log, warning: assert.fail};
  const options = {actionDir, coreApi, cacheApi: cacheBackend(), inputMode: 'on', inputRelay: 'off',
    inputScope: scope, testBaseUrl: base};
  const generation = 'g0123456789abcdef';
  function release(version) {
    // Only the version is synthetic. E1 exercises the branch binary against a real attested store.
    const data = `#!/bin/sh
if [ "$1" = --version ]; then echo "stoop ${version}"; exit 0; fi
if [ -n "$E1_BINARY" ]; then exec "$E1_BINARY" "$@"; fi
exec "$STUB_NODE" "$STUB_PATH" "$@"
`;
    const bytes = tarArchive([{name: 'stoop', data}]);
    const target = 'x86_64-unknown-linux-musl';
    releases.set(`/v${version}/stoop-${version}-${target}.tar.gz`, bytes);
    return {v: 1, version, cacheGeneration: generation, assets: {[target]: createHash('sha256').update(bytes).digest('hex')}};
  }
  const first = release('0.4.0');
  const next = release('0.4.1');
  useService('v1');
  const producer = {...options, manifest: first, env: {...env, ACTIONS_CACHE_MODE: 'write-only'}};
  const recorded = await setup(producer);
  assert.equal(recorded.shim, false);
  assert.equal(recorded.key, `stoop.${generation}-Linux-X64-${scope}.123-1`);
  await mkdir(recorded.store, {recursive: true});
  const witness = path.join(recorded.store, 'witness');
  await writeFile(witness, 'from 0.4.0');
  await finish(producer);
  assert.equal(reservation.key, recorded.key);

  useService('v2');
  const reader = {...options, manifest: next, env: {...env, GITHUB_RUN_ID: '456', ACTIONS_CACHE_MODE: 'read'}};
  const writer = {...reader, env: {...reader.env, ACTIONS_CACHE_MODE: 'write'}};
  const hit = await setup(writer);
  assert.equal(hit.version, '0.4.1');
  assert.equal(hit.storeState, 'restored');
  assert.equal(hit.restoredKey, recorded.key);
  assert.equal(await readFile(witness, 'utf8'), 'from 0.4.0');
  for (const other of [
    {inputScope: `${scope}-docs`},
    {manifest: {...next, cacheGeneration: 'g0123456789abcdee'}},
    {manifest: {v: 1, version: first.version, assets: first.assets}},
    {binary: recorded.file},
  ]) {
    const miss = await setup({...reader, ...other});
    assert.equal(miss.storeState, 'cold');
    assert.equal(miss.restoredKey, undefined);
    await assert.rejects(stat(miss.store), {code: 'ENOENT'});
  }
  const refused = await setup(reader);
  assert.equal(refused.restoredKey, recorded.key);
  assert.equal(refused.storeState, 'untrusted', 'a read-only job cannot use the unattested store');
  await assert.rejects(stat(refused.store), {code: 'ENOENT'});

  // A writer without OIDC may use an unsigned store, but cannot ignore an invalid signature.
  await mkdir(recorded.store, {recursive: true});
  await writeFile(witness, 'wrong scope');
  await writeFile(path.join(recorded.store, 'attest-v1.json'),
    JSON.stringify({v: 1, scope: `${scope}-other`, digest: '0'.repeat(64), token: ''}));
  useService('v1');
  assert.equal(await options.cacheApi.save(cachePaths(recorded.store), recorded.key), 1);
  useService('v2');
  for (const [job, expected] of [[writer, 'cold'], [reader, 'untrusted']]) {
    const bad = await setup(job);
    assert.equal(bad.restoredKey, recorded.key);
    assert.equal(bad.storeState, expected);
    await assert.rejects(stat(bad.store), {code: 'ENOENT'});
  }

  if (originalEnv.E1_STORE) {
    assert.ok(originalEnv.E1_BINARY && originalEnv.E1_SCOPE);
    // Repack a copy, leaving the original E1 store intact for its tamper check.
    await cp(originalEnv.E1_STORE, recorded.store, {recursive: true});
    useService('v1');
    assert.equal(await options.cacheApi.save(cachePaths(recorded.store), recorded.key), 1);
    useService('v2');
    const verified = await setup(reader);
    assert.equal(verified.storeState, 'verified');
    assert.equal(verified.restoredKey, recorded.key);
    assert.ok((await stat(path.join(verified.store, 'attest-v1.json'))).isFile());
    const wrongRepo = await setup({...reader, env: {...reader.env, GITHUB_REPOSITORY_ID: 'wrong-repo'}});
    assert.equal(wrongRepo.storeState, 'untrusted');
    await assert.rejects(stat(wrongRepo.store), {code: 'ENOENT'});
  }
});

test('a v2 lookup finds the entry a save stored under the same key and path', {skip: windows && 'the toolkit save is proven on Linux and macOS only'}, async () => {
  const work = await mkdtemp(path.join(root, 'v2-'));
  const store = path.join(work, 'store');
  await mkdir(store);
  await writeFile(path.join(store, 'proof'), 'v2 lookup');
  Object.assign(process.env, {RUNNER_TEMP: work, GITHUB_WORKSPACE: work});
  process.env.PATH = originalEnv.PATH;
  useService('v1');
  const backend = cacheBackend();
  const key = 'v2-lookup';
  assert.equal(await backend.save([store], key), 1);
  useService('v2');
  const found = await backend.resolve({key, prefix: 'v2-'}, [store]);
  assert.equal(found.key, key);
  assert.equal(found.location, `${base}download`);
});
