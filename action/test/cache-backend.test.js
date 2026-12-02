import test from 'node:test';
import assert from 'node:assert/strict';
import {spawnSync} from 'node:child_process';
import {createServer} from 'node:http';
import {mkdir, mkdtemp, readFile, rm, stat, utimes, writeFile} from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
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
    if (request.method === 'POST' && url.pathname === '/_apis/artifactcache/caches') {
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
        ok: query.version === reservation.version && query.key === reservation.key,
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
