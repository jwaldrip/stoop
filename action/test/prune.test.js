import test from 'node:test';
import assert from 'node:assert/strict';
import {spawn} from 'node:child_process';
import {once} from 'node:events';
import {copyFile, mkdir, mkdtemp, rm, writeFile} from 'node:fs/promises';
import {createServer} from 'node:http';
import os from 'node:os';
import path from 'node:path';
import {planPrune, pruneCaches} from '../src/prune.js';

const now = Date.parse('2026-12-02T00:00:00Z');
const options = {version: '0.5.0', defaultBranch: 'main', keep: 2, now};
const entry = (id, key, ref = 'refs/heads/main', created_at = '2026-12-01T00:00:00Z', last_accessed_at = created_at) =>
  ({id, key, ref, created_at, last_accessed_at});
const key = (scope, run, version = '0.5.0', os = 'Linux', arch = 'X64') => `stoop-${version}-${os}-${arch}-${scope}.${run}-1`;

const fixture = [
  entry(1, key('old', 1, '0.4.9')),
  entry(2, 'stoop-v0.3.1-quality-9-1'),
  entry(3, key('e1-a', 3), undefined, '2026-11-26T00:00:00Z'),
  entry(4, key('e1-a', 4), undefined, '2026-11-27T00:00:00Z'),
  entry(5, key('e1-a', 5), undefined, '2026-11-28T00:00:00Z'),
  entry(6, key('e1-a', 6), undefined, '2026-11-28T00:00:00Z'),
  entry(7, key('e1-b', 7)),
  entry(8, key('e1-a', 8, '0.5.0', 'macOS')),
  entry(9, key('e1-a', 9, '0.5.0', 'Linux', 'ARM64')),
  entry(10, key('branch', 10), 'refs/heads/feature', '2026-11-20T00:00:00Z'),
  entry(11, key('branch', 11), 'refs/pull/1/merge', '2026-11-20T00:00:00Z', '2026-12-01T00:00:00Z'),
  entry(12, key('broken-date', 12), undefined, 'invalid'),
  entry(13, key('broken-date', 13)),
  entry(14, key('broken-date', 14)),
  entry(15, key('broken-date', 15)),
  entry(16, key('future', 16, '0.6.0')),
  entry(17, 'stoop-0.4.0-not-our-cache'),
  entry(18, key('recent', 18), 'refs/heads/feature', 'invalid'),
  entry(19, key('unknown-ref', 19), null),
];

test('prune selects exactly the old, stale and excess cache IDs', () => {
  assert.deepEqual(planPrune(fixture, options), [1, 2, 3, 4, 10]);
  assert.deepEqual(planPrune(fixture, {...options, keep: 1}), [1, 2, 3, 4, 5, 10]);
  assert.throws(() => planPrune(fixture, {...options, version: null}), /valid version/);
  assert.throws(() => planPrune(fixture, {...options, keep: -1}), /nonnegative integer/);
});

test('prune inventories every page before deletion and honors dry-run', async () => {
  const calls = [];
  const padded = [...fixture, ...Array.from({length: 100 - fixture.length}, (_, i) => entry(100 + i, 'other-cache'))];
  const fetcher = async (url, init) => {
    calls.push({url, method: init.method});
    if (url.endsWith('/repos/owner/repo')) return {ok: true, json: async () => ({default_branch: 'main'})};
    if (/[?&]page=1(?:&|$)/.test(url)) return {ok: true, json: async () => ({actions_caches: padded})};
    if (/[?&]page=2(?:&|$)/.test(url)) return {ok: true, json: async () => ({actions_caches: []})};
    if (init.method === 'DELETE') return {ok: true};
    throw new Error(`unexpected call ${url}`);
  };
  const args = {api: 'https://api.github.com', repository: 'owner/repo', token: 'test', version: options.version,
    keep: options.keep, now, fetcher};
  assert.deepEqual(await pruneCaches({...args, dryRun: true}), [1, 2, 3, 4, 10]);
  assert.deepEqual(calls.map((call) => call.method), ['GET', 'GET', 'GET']);
  calls.length = 0;
  assert.deepEqual(await pruneCaches({...args, dryRun: false}), [1, 2, 3, 4, 10]);
  assert.deepEqual(calls.slice(3).map((call) => Number(call.url.split('/').at(-1))), [1, 2, 3, 4, 10]);
  assert.ok(calls.slice(3).every((call) => call.method === 'DELETE'));
});

test('prune never deletes after an incomplete inventory or invalid inputs', async () => {
  const calls = [];
  const fetcher = async (url, init) => {
    calls.push(init.method);
    if (url.endsWith('/repos/owner/repo')) return {ok: true, json: async () => ({default_branch: 'main'})};
    return {ok: false, status: 403};
  };
  await assert.rejects(pruneCaches({api: 'https://api.github.com', repository: 'owner/repo', token: 'test',
    version: '0.5.0', keep: 2, dryRun: false, now, fetcher}), /HTTP 403/);
  assert.deepEqual(calls, ['GET', 'GET']);
  await assert.rejects(pruneCaches({api: 'https://api.github.com', repository: '../bad', token: 'test',
    version: '0.5.0', keep: 2, dryRun: false, now, fetcher}), /invalid GITHUB_REPOSITORY/);
});

test('bundled prune action lists and deletes only the selected IDs through the API', async () => {
  const root = await mkdtemp(path.join(os.tmpdir(), 'stoop-prune-test-'));
  const bundle = path.join(root, 'prune', 'dist', 'main.cjs');
  const deletes = [];
  const shift = (value) => Number.isFinite(Date.parse(value))
    ? new Date(Date.parse(value) + Date.now() - now).toISOString() : value;
  const liveFixture = fixture.map((item) => ({...item, created_at: shift(item.created_at), last_accessed_at: shift(item.last_accessed_at)}));
  const server = createServer((req, res) => {
    assert.equal(req.headers.authorization, 'Bearer fixture');
    res.setHeader('content-type', 'application/json');
    if (req.url === '/repos/owner/repo') return res.end(JSON.stringify({default_branch: 'main'}));
    if (req.url === '/repos/owner/repo/actions/caches?per_page=100&page=1') {
      return res.end(JSON.stringify({actions_caches: liveFixture}));
    }
    if (req.method === 'DELETE' && /^\/repos\/owner\/repo\/actions\/caches\/\d+$/.test(req.url)) {
      deletes.push(Number(req.url.split('/').at(-1)));
      res.statusCode = 204;
      return res.end();
    }
    res.statusCode = 404;
    res.end('{}');
  });
  server.listen(0, '127.0.0.1');
  await once(server, 'listening');
  try {
    await mkdir(path.dirname(bundle), {recursive: true});
    await mkdir(path.join(root, 'action'));
    await copyFile(new URL('../../prune/dist/main.cjs', import.meta.url), bundle);
    await writeFile(path.join(root, 'action', 'release.json'), JSON.stringify({version: '0.5.0'}));
    for (const dryRun of ['true', 'false']) {
      const env = {...process.env, GITHUB_API_URL: `http://127.0.0.1:${server.address().port}`,
        GITHUB_REPOSITORY: 'owner/repo', INPUT_TOKEN: 'fixture', INPUT_KEEP: '2', 'INPUT_DRY-RUN': dryRun};
      const child = spawn(process.execPath, [bundle], {env, stdio: ['ignore', 'pipe', 'pipe']});
      let output = '';
      child.stdout.on('data', (chunk) => { output += chunk; });
      child.stderr.on('data', (chunk) => { output += chunk; });
      const [status] = await once(child, 'close');
      assert.equal(status, 0, output);
      assert.deepEqual(deletes, dryRun === 'true' ? [] : [1, 2, 3, 4, 10]);
    }
  } finally {
    server.closeAllConnections();
    await new Promise((resolve) => server.close(resolve));
    await rm(root, {recursive: true, force: true});
  }
});
