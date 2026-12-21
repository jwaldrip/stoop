import test from 'node:test';
import assert from 'node:assert/strict';
import {spawn} from 'node:child_process';
import {once} from 'node:events';
import {copyFile, mkdir, mkdtemp, rm, writeFile} from 'node:fs/promises';
import {createServer} from 'node:http';
import os from 'node:os';
import path from 'node:path';
import {cacheKeys} from '../src/lib/key.js';
import {planPrune, pruneCaches} from '../src/prune.js';

const options = {version: '0.5.0', defaultBranch: 'main', keep: 2, keepRefs: 1,
  staleRefs: new Set(['refs/heads/deleted', 'refs/heads/merged', 'refs/heads/squashed', 'refs/pull/3/merge'])};
const entry = (id, key, ref = 'refs/heads/main', created_at = '2026-12-01T00:00:00Z') => ({id, key, ref, created_at});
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
  entry(10, key('branch', 10), 'refs/heads/deleted'),
  entry(11, key('branch', 11), 'refs/pull/1/merge', '2026-11-20T00:00:00Z'),
  entry(12, key('broken-date', 12), undefined, 'invalid'),
  entry(13, key('broken-date', 13)),
  entry(14, key('broken-date', 14)),
  entry(15, key('broken-date', 15)),
  entry(16, key('future', 16, '0.6.0')),
  entry(17, 'stoop-0.4.0-not-our-cache'),
  entry(18, key('recent', 18), 'refs/heads/feature', 'invalid'),
  entry(19, key('unknown-ref', 19), null),
  entry(20, key('shared', 20), 'refs/heads/feature', '2026-11-30T00:00:00Z'),
  entry(21, key('shared', 21), 'refs/pull/2/merge', '2026-11-29T00:00:00Z'),
  entry(22, key('shared', 22), 'refs/heads/main', '2026-11-28T00:00:00Z'),
  entry(23, key('shared', 23), 'refs/heads/feature', '2026-12-01T00:00:00Z'),
  entry(25, key('merged', 25), 'refs/heads/merged'),
  entry(26, key('closed', 26), 'refs/pull/3/merge'),
  entry(27, key('squashed', 27), 'refs/heads/squashed'),
  entry(28, key('e1-a', 28, '0.5.0', 'Linux', 'X86'), undefined, '2026-12-01T00:00:00Z'),
  entry(29, key('e1-a', 29, '0.5.0', 'Linux', 'X86'), undefined, '2026-11-30T00:00:00Z'),
  entry(30, key('e1-a', 30, '0.5.0', 'Linux', 'X86'), undefined, '2026-11-29T00:00:00Z'),
  entry(31, key('e1-a', 31, '0.5.0', 'Linux', 'ARM')),
];
const expected = [10, 20, 25, 26, 27, 1, 2, 3, 4, 30];

function apiResponse(url, entries = fixture) {
  const parsed = new URL(url, 'http://fixture');
  const pathname = parsed.pathname;
  const page = parsed.searchParams.get('page');
  if (pathname === '/repos/owner/repo') return {default_branch: 'main'};
  if (pathname.endsWith('/actions/caches')) return {actions_caches: page === '1' ? entries : []};
  if (pathname.endsWith('/branches')) return [
    {name: 'feature', commit: {sha: 'feature-tip'}},
    {name: 'merged', commit: {sha: 'merged-tip'}},
    {name: 'squashed', commit: {sha: 'squashed-tip'}},
  ];
  if (pathname.endsWith('/compare/main...feature')) return {status: 'ahead'};
  if (pathname.endsWith('/compare/main...merged')) return {status: 'behind'};
  if (pathname.endsWith('/compare/main...squashed')) return {status: 'diverged'};
  if (pathname.endsWith('/pulls') && parsed.searchParams.get('state') === 'closed') {
    const sha = parsed.searchParams.get('head') === 'owner:squashed' ? 'squashed-tip' : 'old-feature-tip';
    return [{merged_at: '2026-11-01T00:00:00Z', head: {sha}, base: {ref: 'main'}}];
  }
  if (pathname.endsWith('/pulls') && parsed.searchParams.get('state') === 'open') return [{number: 1}, {number: 2}];
  throw new Error(`unexpected API route: ${url}`);
}

test('prune selects the exact obsolete and excess entries with independent ref limits', () => {
  const ids = planPrune(fixture, options);
  assert.deepEqual(ids, expected);
  assert.equal(ids.includes(22), false, 'newer branch caches cannot displace the default branch');
  assert.equal(ids.includes(11), false, 'an old open pull request remains eligible for its own cache');
  assert.deepEqual(planPrune(fixture, {...options, keep: 1}), [10, 20, 25, 26, 27, 1, 2, 3, 4, 5, 29, 30]);
  assert.equal(planPrune(fixture, {...options, keepRefs: 2}).includes(20), false);
  assert.throws(() => planPrune(fixture, {...options, version: null}), /valid version/);
  assert.throws(() => planPrune(fixture, {...options, keepRefs: -1}), /nonnegative integer/);
});

test('prune keeps generations independent and applies ref limits only to exact keys', async () => {
  const generation = 'g0123456789abcdef';
  const generated = (id, overrides = {}, scope = 'e1-a', stamp = generation) => cacheKeys('0.4.0', {
    RUNNER_OS: 'Linux', RUNNER_ARCH: 'X64', GITHUB_RUN_ID: String(id), GITHUB_RUN_ATTEMPT: '1', ...overrides,
  }, scope, stamp).key;
  const entries = [
    entry(1, generated(1)),
    entry(2, generated(2)),
    entry(3, generated(3)),
    entry(4, generated(4, {}, 'e1-a', 'g0000000000000000')),
    entry(5, generated(5, {}, 'e1-a', 'gffffffffffffffff')),
    entry(6, generated(6, {RUNNER_OS: 'macOS'})),
    entry(7, generated(7, {RUNNER_ARCH: 'ARM64'})),
    entry(8, generated(8, {}, 'e1-b')),
    entry(9, generated(9), 'refs/heads/feature'),
    entry(10, generated(10), 'refs/heads/feature'),
    entry(11, generated(11), 'refs/heads/deleted'),
    entry(12, generated(12), 'refs/pull/3/merge'),
    entry(13, generated(13), 'refs/pull/2/merge'),
    entry(14, key('e1-a', 14)),
  ];
  const calls = [];
  const ids = await pruneCaches({api: 'https://api.github.com', repository: 'owner/repo', token: 'test',
    version: '9.9.9', keep: 2, keepRefs: 1, dryRun: true, fetcher: async (url, init) => {
      calls.push(init.method);
      return {ok: true, json: async () => apiResponse(url, entries)};
    }});
  assert.deepEqual(ids, [9, 11, 12, 1, 14]);
  assert.ok(calls.every((method) => method === 'GET'));
  assert.deepEqual(planPrune(entries, {...options, keep: 1, keepRefs: 2}), [11, 12, 1, 2]);

  const invalid = [
    generated(1, {}, 'e1-a', generation.slice(0, -1)), generated(1, {}, 'e1-a', `${generation}0`),
    generated(1, {}, 'e1-a', generation.toUpperCase()), generated(1).replace('stoop.', 'stoop-'),
    generated(1, {RUNNER_OS: 'Other'}), generated(1, {RUNNER_ARCH: 'X42'}), generated(1, {}, ''),
    generated(1, {}, 'a'.repeat(129)), generated(1, {}, 'e1.a'), `${generated(1)}\n`, `${generated(1)}-2`,
  ].map((key, i) => entry(100 + i, key, 'refs/heads/deleted'));
  assert.deepEqual(planPrune(invalid, {...options, keep: 0, keepRefs: 0}), []);
});

test('prune inventories caches and refs before deletion and honors dry-run', async () => {
  const calls = [];
  const padded = [...fixture, ...Array.from({length: 100 - fixture.length}, (_, i) => entry(100 + i, 'other-cache'))];
  const fetcher = async (url, init) => {
    calls.push({url, method: init.method});
    if (init.method === 'DELETE') return {ok: true};
    return {ok: true, json: async () => apiResponse(url, padded)};
  };
  const args = {api: 'https://api.github.com', repository: 'owner/repo', token: 'test',
    version: options.version, keep: options.keep, keepRefs: options.keepRefs, fetcher};
  assert.deepEqual(await pruneCaches({...args, dryRun: true}), expected);
  assert.ok(calls.every((call) => call.method === 'GET'));
  assert.ok(calls.some((call) => call.url.includes('/actions/caches?per_page=100&page=2')));
  calls.length = 0;
  assert.deepEqual(await pruneCaches({...args, dryRun: false}), expected);
  const firstDelete = calls.findIndex((call) => call.method === 'DELETE');
  assert.ok(firstDelete > 0);
  assert.ok(calls.slice(0, firstDelete).every((call) => call.method === 'GET'));
  assert.deepEqual(calls.slice(firstDelete).map((call) => Number(call.url.split('/').at(-1))), expected);
});

test('prune refuses incomplete cache or ref inventories before deleting', async () => {
  for (const refused of ['/actions/caches?', '/branches?', '/pulls?', '/compare/']) {
    const calls = [];
    const fetcher = async (url, init) => {
      calls.push(init.method);
      if (url.includes(refused)) return {ok: false, status: 403};
      return {ok: true, json: async () => apiResponse(url)};
    };
    await assert.rejects(pruneCaches({api: 'https://api.github.com', repository: 'owner/repo', token: 'test',
      version: '0.5.0', keep: 2, dryRun: false, fetcher}), /HTTP 403/, refused);
    assert.ok(calls.every((method) => method === 'GET'), refused);
  }
  await assert.rejects(pruneCaches({api: 'https://api.github.com', repository: '../bad', token: 'test',
    version: '0.5.0', keep: 2, dryRun: false}), /invalid GITHUB_REPOSITORY/);
});

test('bundled prune action lists and deletes the selected IDs through the API', async () => {
  const root = await mkdtemp(path.join(os.tmpdir(), 'stoop-prune-test-'));
  const bundle = path.join(root, 'prune', 'dist', 'main.cjs');
  const deletes = [];
  let requests = 0;
  const server = createServer((req, res) => {
    requests++;
    assert.equal(req.headers.authorization, 'Bearer fixture');
    res.setHeader('content-type', 'application/json');
    if (req.method === 'DELETE' && /^\/repos\/owner\/repo\/actions\/caches\/\d+$/.test(req.url)) {
      deletes.push(Number(req.url.split('/').at(-1)));
      res.statusCode = 204;
      return res.end();
    }
    try { res.end(JSON.stringify(apiResponse(req.url))); }
    catch { res.statusCode = 404; res.end('{}'); }
  });
  server.listen(0, '127.0.0.1');
  await once(server, 'listening');
  try {
    await mkdir(path.dirname(bundle), {recursive: true});
    await mkdir(path.join(root, 'action'));
    await copyFile(new URL('../../prune/dist/main.cjs', import.meta.url), bundle);
    for (const [dryRun, cacheGeneration] of [['true', undefined], ['false', 'g0123456789abcdef'], ['false', 'bad']]) {
      await writeFile(path.join(root, 'action', 'release.json'), JSON.stringify({version: '0.5.0', cacheGeneration}));
      const before = requests;
      const env = {...process.env, GITHUB_API_URL: `http://127.0.0.1:${server.address().port}`,
        GITHUB_REPOSITORY: 'owner/repo', INPUT_TOKEN: 'fixture', INPUT_KEEP: '2', 'INPUT_KEEP-REFS': '1', 'INPUT_DRY-RUN': dryRun};
      const child = spawn(process.execPath, [bundle], {env, stdio: ['ignore', 'pipe', 'pipe']});
      let output = '';
      child.stdout.on('data', (chunk) => { output += chunk; });
      child.stderr.on('data', (chunk) => { output += chunk; });
      const [status] = await once(child, 'close');
      if (cacheGeneration === 'bad') {
        assert.equal(status, 1, output);
        assert.match(output, /invalid release cache generation/);
        assert.equal(requests, before);
      } else {
        assert.equal(status, 0, output);
        assert.deepEqual(deletes, dryRun === 'true' ? [] : expected);
      }
    }
  } finally {
    server.closeAllConnections();
    await new Promise((resolve) => server.close(resolve));
    await rm(root, {recursive: true, force: true});
  }
});
