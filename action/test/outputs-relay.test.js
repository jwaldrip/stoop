import test from 'node:test';
import assert from 'node:assert/strict';
import {execFile} from 'node:child_process';
import {createServer} from 'node:http';
import net from 'node:net';
import {access, mkdir, mkdtemp, readdir, readFile, readlink, realpath, rm, writeFile} from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import {fileURLToPath} from 'node:url';
import {promisify} from 'node:util';
import {cacheBackend, CacheUnavailable} from '../src/lib/cache-backend.js';
import {bundleDirectory, bundleKey, bundlePaths, classify, fetchBundle, serveRelay} from '../src/lib/outputs-relay.js';
import {startRelay, stopRelay} from '../src/lib/relay-launch.js';
import {ArchiveRefusal} from '../src/lib/unpack.js';
import contract from '../shared/outputs-relay-frames.json' with {type: 'json'};

const run = promisify(execFile);
const windows = process.platform === 'win32';
const originalEnv = {...process.env};
const here = path.dirname(fileURLToPath(import.meta.url));
const relayScript = path.join(here, '..', 'src', 'relay.js');
const CONTENT = 'ab'.repeat(32);
let root;

test.before(async () => {
  root = await mkdtemp(path.join(os.tmpdir(), 'stoop-relay-'));
});
test.after(async () => {
  for (const key of Object.keys(process.env)) if (!(key in originalEnv)) delete process.env[key];
  Object.assign(process.env, originalEnv);
  await rm(root, {recursive: true, force: true});
});

/** Where a relay keeps its files, with `into` named the way the CLI names it. */
async function layout(name) {
  const dir = await mkdtemp(path.join(root, `${name}-`));
  const incoming = path.join(dir, 'relay', 'incoming');
  await mkdir(incoming, {recursive: true});
  return {dir, base: dir, work: path.join(dir, 'relay', 'work'), incoming, workspace: dir,
    into: path.join(incoming, 'fetch-1-0')};
}

/** A cache whose every call is recorded, with each step replaceable. */
function fakeCache(overrides = {}) {
  const calls = [];
  const api = {
    calls,
    async resolve(keys, paths) {
      calls.push('resolve');
      api.lastKeys = keys;
      api.lastPaths = paths;
      return {key: keys.key, location: 'https://cache.invalid/archive?sig=secret'};
    },
    async download(location, file) {
      calls.push('download');
      await writeFile(file, 'archive');
    },
    ...overrides,
  };
  return api;
}

async function fetchWith(env, request, cacheApi, extra = {}) {
  const order = [];
  const response = await fetchBundle({request, cacheApi, base: env.base, work: env.work, incoming: env.incoming,
    workspace: env.workspace, unpackArchive: async (archive, into) => {
      order.push('unpack');
      await mkdir(into);
      await writeFile(path.join(into, 'unpacked'), 'x');
    }, ...extra});
  return {response, order};
}

const good = (env) => ({op: 'fetch', content: CONTENT, into: env.into});

test('a hit resolves, downloads and unpacks in that order into the directory the CLI chose', async () => {
  const env = await layout('hit');
  const cache = fakeCache();
  const {response, order} = await fetchWith(env, good(env), cache);
  assert.deepEqual(response, {status: 'hit'});
  assert.deepEqual([...cache.calls, ...order], ['resolve', 'download', 'unpack']);
  assert.equal(cache.lastKeys.key, `stoop-outputs-v2-${CONTENT}`);
  assert.equal(cache.lastKeys.prefix, cache.lastKeys.key);
  assert.deepEqual(cache.lastPaths, bundlePaths(env.base));
  assert.equal(await readFile(path.join(env.into, 'unpacked'), 'utf8'), 'x');
  assert.deepEqual(await readdir(env.work), [], 'the download staging directory is removed');
});

test('a miss, including a longer key the cache offers instead, downloads nothing', async () => {
  const env = await layout('miss');
  for (const found of [null, undefined, {key: `${bundleKey(CONTENT)}-other`, location: 'x'}]) {
    const cache = fakeCache({async resolve() { cache.calls.push('resolve'); return found; }});
    const {response, order} = await fetchWith(env, good(env), cache);
    assert.deepEqual(response, {status: 'miss'});
    assert.deepEqual([...cache.calls, ...order], ['resolve']);
  }
});

test('forbidden, unavailable, timeout and refused are four different answers, never a miss or a hit', async () => {
  const env = await layout('errors');
  const cases = [
    [fakeCache({async resolve() { throw new Error('Failed request: (403) Forbidden: cache read denied: token has no readable scopes'); }}),
      undefined, 'forbidden'],
    [fakeCache({async resolve() { throw new CacheUnavailable('cache service is unavailable'); }}), undefined, 'unavailable'],
    [fakeCache({async resolve() { throw new Error('HTTP 503 from https://results.invalid/twirp/x?sig=secret'); }}), undefined, 'unavailable'],
    [fakeCache({async download() { throw new Error('cache download failed or timed out'); }}), undefined, 'timeout'],
    [fakeCache(), async () => { throw new ArchiveRefusal('a member is outside the store'); }, 'refused'],
  ];
  for (const [cache, unpackArchive, kind] of cases) {
    const {response} = await fetchWith(env, good(env), cache, unpackArchive ? {unpackArchive} : {});
    assert.equal(response.status, 'error');
    assert.equal(response.kind, kind);
    assert.ok(contract.kinds.includes(response.kind));
    assert.equal(typeof response.message, 'string');
    assert.doesNotMatch(response.message, /secret|https?:/, 'no signed URL reaches the CLI or the log');
    await assert.rejects(access(env.into), 'a failure leaves no staging directory behind');
  }
});

test('a request that does not name a fresh child of the incoming directory is refused before the cache is touched', async () => {
  const env = await layout('refused');
  await mkdir(path.join(env.incoming, 'fetch-2-0'));
  const requests = [
    {op: 'put', content: CONTENT, into: env.into},
    {op: 'fetch', content: 'AB'.repeat(32), into: env.into},
    {op: 'fetch', content: 'ab', into: env.into},
    {op: 'fetch', content: CONTENT, into: path.join(env.dir, 'elsewhere', 'fetch-1-0')},
    {op: 'fetch', content: CONTENT, into: `${env.incoming}/../incoming/fetch-9-9`},
    {op: 'fetch', content: CONTENT, into: path.join(env.incoming, 'objects')},
    {op: 'fetch', content: CONTENT, into: path.join(env.incoming, 'fetch-2-0')},
    {op: 'fetch', content: CONTENT, into: 'fetch-1-0'},
    {op: 'fetch', content: CONTENT},
    null,
  ];
  for (const request of requests) {
    const cache = fakeCache();
    const {response} = await fetchWith(env, request, cache);
    assert.equal(response.status, 'error', JSON.stringify(request));
    assert.deepEqual(cache.calls, [], JSON.stringify(request));
  }
});

test('a fetch whose caller has gone is aborted before it unpacks', async () => {
  const env = await layout('abort');
  const controller = new AbortController();
  const cache = fakeCache({async download() { controller.abort(); }});
  const {response, order} = await fetchWith(env, good(env), cache, {signal: controller.signal});
  assert.equal(response.status, 'error');
  assert.deepEqual(order, []);
  await assert.rejects(access(env.into));
});

test('classify keeps every message to one safe line without addresses', () => {
  const answer = classify(new Error(`line one\nline two ::notice:: ${'x'.repeat(500)} https://example.invalid/a?b=c`));
  assert.equal(answer.status, 'error');
  assert.ok(answer.message.length <= 200);
  assert.doesNotMatch(answer.message, /\n/);
});

/** One request and one response, the way the CLI sends them. */
function exchange(socket, request, {raw} = {}) {
  return new Promise((resolve, reject) => {
    const connection = net.connect(socket);
    const chunks = [];
    connection.on('data', (chunk) => chunks.push(chunk));
    connection.on('error', reject);
    connection.on('close', () => {
      const all = Buffer.concat(chunks);
      if (all.length === 0) return resolve(null);
      const length = all.readUInt32BE(0);
      assert.equal(all.length, 4 + length, 'exactly one frame');
      resolve(JSON.parse(all.subarray(4).toString('utf8')));
    });
    connection.on('connect', () => {
      if (raw) {
        connection.write(raw);
        return;
      }
      const body = Buffer.from(JSON.stringify(request));
      const prefix = Buffer.alloc(4);
      prefix.writeUInt32BE(body.length);
      connection.write(Buffer.concat([prefix, body]));
    });
  });
}

async function serve(name, handle) {
  const env = await layout(name);
  const socket = path.join(env.dir, 'relay.sock');
  const server = await serveRelay({socket, handle});
  return {env, socket, close: () => new Promise((resolve) => { server.close(resolve); server.closeAllConnections?.(); })};
}

test('the frames match the contract the CLI is tested against', {skip: windows}, async () => {
  let seen;
  const relay = await serve('contract', async (request) => { seen = request; return contract.responses[1].frame; });
  try {
    assert.deepEqual(await exchange(relay.socket, contract.request), contract.responses[1].frame);
    assert.deepEqual(seen, contract.request);
    for (const {frame} of contract.responses) {
      assert.ok(['hit', 'miss', 'error'].includes(frame.status));
      if (frame.status === 'error') assert.ok(contract.kinds.includes(frame.kind));
    }
  } finally {
    await relay.close();
  }
});

test('a malformed, oversized or silent peer gets no hit and cannot stop the relay', {skip: windows}, async () => {
  const relay = await serve('hostile', async () => ({status: 'hit'}));
  try {
    const bad = await exchange(relay.socket, null, {raw: Buffer.from('\0\0\0\x05hello')});
    assert.equal(bad.status, 'error');
    const huge = Buffer.alloc(4);
    huge.writeUInt32BE(10 * 1024 * 1024);
    assert.equal((await exchange(relay.socket, null, {raw: huge})).status, 'error');
    const zero = await exchange(relay.socket, null, {raw: Buffer.alloc(4)});
    assert.equal(zero.status, 'error');
    // A peer that connects and leaves, as a readiness probe does, is not answered.
    await new Promise((resolve) => net.connect(relay.socket).once('connect', function close() { this.destroy(); resolve(); }));
    assert.deepEqual(await exchange(relay.socket, contract.request), {status: 'hit'});
  } finally {
    await relay.close();
  }
});

test('a peer that disconnects mid-fetch aborts the fetch; at most two run at once', {skip: windows}, async () => {
  let active = 0;
  let peak = 0;
  let aborted;
  const release = [];
  const relay = await serve('limits', async (request, signal) => {
    active += 1;
    peak = Math.max(peak, active);
    try {
      await new Promise((resolve) => {
        release.push(resolve);
        signal.addEventListener('abort', () => { aborted = true; resolve(); }, {once: true});
      });
    } finally {
      active -= 1;
    }
    return {status: 'miss'};
  });
  try {
    const first = exchange(relay.socket, contract.request);
    const second = exchange(relay.socket, contract.request);
    const third = exchange(relay.socket, contract.request);
    for (let i = 0; i < 100 && release.length < 2; i += 1) await new Promise((resolve) => setTimeout(resolve, 10));
    assert.equal(release.length, 2, 'two fetches are running');
    assert.equal(active, 2, 'the third waits');
    release.shift()();
    release.shift()();
    for (let i = 0; i < 100 && release.length < 1; i += 1) await new Promise((resolve) => setTimeout(resolve, 10));
    release.shift()();
    assert.deepEqual(await Promise.all([first, second, third]), [{status: 'miss'}, {status: 'miss'}, {status: 'miss'}]);
    assert.equal(peak, 2);
    // A caller that hangs up: the handler's signal fires.
    const hangup = net.connect(relay.socket);
    await new Promise((resolve) => hangup.once('connect', resolve));
    const body = Buffer.from(JSON.stringify(contract.request));
    const prefix = Buffer.alloc(4);
    prefix.writeUInt32BE(body.length);
    hangup.write(Buffer.concat([prefix, body]));
    for (let i = 0; i < 100 && release.length < 1; i += 1) await new Promise((resolve) => setTimeout(resolve, 10));
    hangup.destroy();
    for (let i = 0; i < 100 && !aborted; i += 1) await new Promise((resolve) => setTimeout(resolve, 10));
    assert.equal(aborted, true);
  } finally {
    await relay.close();
  }
});

/** The cache service the toolkit talks to, on loopback, keeping what is uploaded. */
async function loopbackCache() {
  const entries = new Map();
  const authorizations = [];
  let next = 1;
  let base;
  const pending = new Map();
  const server = createServer(async (request, response) => {
    const chunks = [];
    for await (const chunk of request) chunks.push(chunk);
    const body = Buffer.concat(chunks);
    const url = new URL(request.url, base);
    authorizations.push(request.headers.authorization);
    if (request.method === 'POST' && url.pathname === '/_apis/artifactcache/caches') {
      const reservation = JSON.parse(body);
      const id = next++;
      pending.set(id, {key: reservation.key, data: Buffer.alloc(0)});
      response.writeHead(201, {'content-type': 'application/json'}).end(JSON.stringify({cacheId: id}));
    } else if (request.method === 'PATCH' && url.pathname.startsWith('/_apis/artifactcache/caches/')) {
      const entry = pending.get(Number(url.pathname.split('/').pop()));
      entry.data = Buffer.concat([entry.data, body]);
      response.writeHead(204).end();
    } else if (request.method === 'POST' && url.pathname.startsWith('/_apis/artifactcache/caches/')) {
      const id = Number(url.pathname.split('/').pop());
      entries.set(pending.get(id).key, {id, data: pending.get(id).data});
      response.writeHead(204).end();
    } else if (request.method === 'GET' && url.pathname === '/_apis/artifactcache/cache') {
      const keys = (url.searchParams.get('keys') ?? '').split(',');
      const hit = keys.find((key) => entries.has(key));
      if (!hit) return response.writeHead(204).end();
      response.writeHead(200, {'content-type': 'application/json'})
        .end(JSON.stringify({cacheKey: hit, archiveLocation: `${base}download/${entries.get(hit).id}`}));
    } else if (request.method === 'GET' && url.pathname.startsWith('/download/')) {
      const entry = [...entries.values()].find((item) => item.id === Number(url.pathname.split('/').pop()));
      response.writeHead(200, {'content-length': entry.data.length}).end(entry.data);
    } else {
      response.writeHead(404).end();
    }
  });
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  base = `http://127.0.0.1:${server.address().port}/`;
  return {base, entries, authorizations, close: async () => {
    server.closeAllConnections();
    await new Promise((resolve) => server.close(resolve));
  }};
}

function useService(cache, extra = {}) {
  Object.assign(process.env, {ACTIONS_RUNTIME_TOKEN: 'fixture-token', ACTIONS_CACHE_URL: cache.base,
    ACTIONS_CACHE_MODE: 'write', ...extra});
  delete process.env.ACTIONS_CACHE_SERVICE_V2;
  delete process.env.ACTIONS_RESULTS_URL;
}

test('a bundle saved through the real toolkit is fetched back, unpacked, with the layout the CLI imports', {skip: windows}, async () => {
  const cache = await loopbackCache();
  try {
    const env = await layout('toolkit');
    const workspace = path.join(env.dir, 'workspace');
    await mkdir(workspace);
    const base = path.join(env.dir, 'temp', 'stoop');
    Object.assign(env, {workspace, base, work: path.join(env.dir, 'relay', 'work')});
    useService(cache, {RUNNER_TEMP: path.join(env.dir, 'temp'), GITHUB_WORKSPACE: workspace});
    const bundle = bundleDirectory(base);
    await mkdir(path.join(bundle, 'manifests', CONTENT.slice(0, 2)), {recursive: true});
    await mkdir(path.join(bundle, 'objects', '01'), {recursive: true});
    await writeFile(path.join(bundle, 'manifests', CONTENT.slice(0, 2), `${CONTENT.slice(2)}.json`), '{"content":true}');
    await writeFile(path.join(bundle, 'objects', '01', 'cd'.repeat(31)), 'object bytes');
    const backend = cacheBackend();
    assert.equal(await backend.save(bundlePaths(base), bundleKey(CONTENT)), 1);
    await rm(bundle, {recursive: true, force: true});
    const response = await fetchBundle({request: good(env), cacheApi: backend, base, work: env.work,
      incoming: env.incoming, workspace});
    assert.deepEqual(response, {status: 'hit'});
    assert.equal(await readFile(path.join(env.into, 'manifests', CONTENT.slice(0, 2), `${CONTENT.slice(2)}.json`), 'utf8'), '{"content":true}');
    assert.equal(await readFile(path.join(env.into, 'objects', '01', 'cd'.repeat(31)), 'utf8'), 'object bytes');
    // Nothing stored under another content: a miss.
    const other = {op: 'fetch', content: 'cd'.repeat(32), into: path.join(env.incoming, 'fetch-1-1')};
    assert.deepEqual(await fetchBundle({request: other, cacheApi: backend, base, work: env.work,
      incoming: env.incoming, workspace}), {status: 'miss'});
  } finally {
    await cache.close();
  }
});

test('a relay started by a step that then exits keeps serving real frames, gets the token by pipe, and stops on request', {skip: windows}, async () => {
  const cache = await loopbackCache();
  const dir = await mkdtemp(path.join(root, 's-'));
  const workspace = await mkdtemp(path.join(root, 'checkout-'));
  const starter = `
    import {startRelay} from ${JSON.stringify(path.join(here, '..', 'src', 'lib', 'relay-launch.js'))};
    const started = await startRelay({env: process.env, base: ${JSON.stringify(dir)}, script: ${JSON.stringify(relayScript)},
      workspace: ${JSON.stringify(workspace)}});
    console.log(JSON.stringify(started));
    process.exit(0);
  `;
  let relay;
  try {
    const {stdout} = await run(process.execPath, ['--input-type=module', '-e', starter], {
      cwd: workspace,
      env: {...process.env, ACTIONS_RUNTIME_TOKEN: 'fixture-token', ACTIONS_CACHE_URL: cache.base,
        RUNNER_TEMP: dir, GITHUB_WORKSPACE: workspace, RUNNER_OS: process.platform === 'darwin' ? 'macOS' : 'Linux'},
    });
    relay = JSON.parse(stdout.trim().split('\n').pop());
    assert.ok(relay.pid > 0, stdout);
    // The starter has exited; the relay still answers, and it reaches the cache with the token it was given.
    const into = path.join(relay.dir, 'incoming', 'fetch-1-0');
    const answer = await exchange(relay.socket, {op: 'fetch', content: CONTENT, into});
    assert.deepEqual(answer, {status: 'miss'});
    assert.ok(cache.authorizations.includes('Bearer fixture-token'), `the token reached the cache: ${cache.authorizations}`);
    if (process.platform === 'linux') {
      assert.notEqual(await readlink(`/proc/${relay.pid}/cwd`), await realpath(workspace));
      const environ = await readFile(`/proc/${relay.pid}/environ`, 'utf8');
      assert.doesNotMatch(environ, /fixture-token/, 'the token is not in the relay environment');
      assert.doesNotMatch(environ, /ACTIONS_RUNTIME_TOKEN/);
    }
    await stopRelay(relay);
    await assert.rejects(access(relay.dir));
    assert.throws(() => process.kill(relay.pid, 0));
    relay = undefined;
  } finally {
    if (relay) await stopRelay(relay);
    await cache.close();
  }
});

test('a relay that cannot start is a reason, not an exception, and leaves nothing behind', {skip: windows}, async () => {
  const dir = await mkdtemp(path.join(root, 'f-'));
  const broken = path.join(dir, 'broken.js');
  await writeFile(broken, 'process.exit(3)');
  const failed = await startRelay({env: process.env, base: dir, script: broken, workspace: dir, timeoutMs: 2000});
  assert.match(failed.reason, /exited|did not start/);
  await assert.rejects(access(path.join(dir, 'relay')));
  const long = await startRelay({env: process.env, base: path.join(dir, 'x'.repeat(120)), script: broken, workspace: dir});
  assert.match(long.reason, /too long/);
});
