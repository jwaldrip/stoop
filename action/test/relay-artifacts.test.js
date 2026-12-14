import test from 'node:test';
import assert from 'node:assert/strict';
import {access, mkdir, mkdtemp, readdir, readFile, rm, symlink, writeFile} from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import {
  buildPayload, checkPayload, commandScope, fetchShared, keyHash, mayPublish, mayPublishPass,
  passArtifactName, pickCandidates, pickPassCandidates, proofsDigest, relayName, rateLine, RELAY_LIMITS,
  resolveShare, restoredRun, retentionDays, seedBundles, seedDirectory, unavailableMessage,
  validCliKey, validProofDigest,
} from '../src/lib/relay-artifacts.js';
import {fetchBundle} from '../src/lib/outputs-relay.js';
import {shareBackend} from '../src/lib/relay-client.js';

let root;
test.before(async () => { root = await mkdtemp(path.join(os.tmpdir(), 'stoop-relay-tests-')); });
test.after(async () => { await rm(root, {recursive: true, force: true}); });

const digest = (character) => character.repeat(64);
const env = {GITHUB_REPOSITORY: 'o/r', GITHUB_REPOSITORY_ID: '42', GITHUB_RUN_ID: '500', RUNNER_OS: 'Linux', RUNNER_ARCH: 'X64'};

function artifact(over = {}, run = {}) {
  return {
    id: 1, name: 'n', size_in_bytes: 1000, expired: false, created_at: '2026-12-12T10:00:00Z',
    expires_at: '2026-12-14T10:00:00Z',
    workflow_run: {id: 400, repository_id: 42, head_repository_id: 42, head_branch: 'a', ...run},
    ...over,
  };
}
const now = Date.parse('2026-12-12T12:00:00Z');
const pick = (listed, extra = {}) => pickCandidates(listed, {name: 'n', repositoryId: '42', currentRun: '500', now, ...extra});

test('the artifact name carries version, system, architecture and scope', () => {
  assert.equal(relayName('0.12.0', env, 'ci-test'), 'stoop-relay-v1-0.12.0-Linux-X64-ci-test');
});

test('per-command artifact names and scopes depend on command key hash, version, OS and arch only', () => {
  const key = 'cargo test --workspace';
  const expectedHash = keyHash(key);
  assert.match(expectedHash, /^[0-9a-f]{64}$/);
  assert.equal(commandScope(key), `pass-${expectedHash}`);
  const nameA = passArtifactName('0.14.0', {...env, GITHUB_JOB: 'job-a', GITHUB_REF: 'refs/heads/a', GITHUB_RUN_ID: '100'}, key);
  const nameB = passArtifactName('0.14.0', {...env, GITHUB_JOB: 'job-b', GITHUB_REF: 'refs/heads/main', GITHUB_RUN_ID: '999'}, key);
  assert.equal(nameA, nameB);
  assert.equal(nameA, `stoop-pass-v1-0.14.0-Linux-X64-${expectedHash}`);
  assert.notEqual(nameA, passArtifactName('0.14.0', env, 'cargo test --lib'));
  assert.notEqual(nameA, passArtifactName('0.14.0', {...env, RUNNER_OS: 'macOS'}, key));
  assert.equal(passArtifactName('0.14.0', env, key, 0), nameA);
  assert.equal(passArtifactName('0.14.0', env, key, 1), `${nameA}-1`);
  assert.equal(passArtifactName('0.14.0', env, key, 7), `${nameA}-7`);
  assert.throws(() => passArtifactName('0.14.0', env, key, -1), RangeError);
  assert.throws(() => passArtifactName('0.14.0', env, key, 1.5), RangeError);
});

test('common CLI keys and Proof::digest values are validated cleanly', () => {
  for (const ok of ['lint', 'sh-0123456789abcdef0123', 'cargo test --workspace', 'pkg/a:b_c-1', 'x'.repeat(200)]) {
    assert.equal(validCliKey(ok), true, ok);
  }
  for (const bad of ['', '   ', '\n', 'bad\0key', 'bad\nkey', 'x'.repeat(4097), null, 123]) {
    assert.equal(validCliKey(bad), false, String(bad));
  }
  assert.equal(validProofDigest(`p-${'a'.repeat(32)}`), true);
  for (const bad of ['', `p-${'a'.repeat(31)}`, `p-${'a'.repeat(33)}`, `p-${'A'.repeat(32)}`, 'a'.repeat(64), `r-${'a'.repeat(32)}`, null]) {
    assert.equal(validProofDigest(bad), false, String(bad));
  }
});

test('a private repository shares by default, a public or unknown one does not, and the user has the last word', () => {
  const on = (input, environment, payload) => resolveShare({input, env: environment, payload}).on;
  assert.equal(on('', {}, {repository: {private: true}}), true);
  assert.equal(on('', {}, {repository: {private: false}}), false);
  assert.equal(on('', {}, {repository: {}}), false);
  assert.equal(on('', {}, undefined), false);
  assert.equal(on('on', {}, {repository: {private: false}}), true);
  assert.equal(on('off', {}, {repository: {private: true}}), false);
  assert.equal(on('', {STOOP_RELAY: 'off'}, {repository: {private: true}}), false);
  assert.equal(on('', {STOOP_RELAY: 'on'}, {repository: {private: false}}), true);
  assert.equal(on(' ON ', {}, {repository: {private: false}}), true);
});

test('only runs whose proofs other refs can use publish', () => {
  const payload = {repository: {default_branch: 'main'}};
  const run = (event, ref) => mayPublish({GITHUB_EVENT_NAME: event, GITHUB_REF: ref}, payload);
  assert.equal(run('pull_request', 'refs/pull/7/merge'), true);
  assert.equal(run('merge_group', 'refs/heads/gh-readonly-queue/main/pr-7-abc'), true);
  assert.equal(run('push', 'refs/heads/feature'), true);
  assert.equal(run('workflow_dispatch', 'refs/heads/feature'), true);
  assert.equal(run('push', 'refs/heads/main'), false, 'the default branch cache already serves every ref');
  assert.equal(run('workflow_dispatch', 'refs/heads/main'), false);
  assert.equal(run('schedule', 'refs/heads/main'), false);
  assert.equal(run('pull_request_target', 'refs/heads/main'), false);
  assert.equal(run('issue_comment', 'refs/heads/main'), false);
  // Without a default branch to compare, a push is shared rather than lost.
  assert.equal(mayPublish({GITHUB_EVENT_NAME: 'push', GITHUB_REF: 'refs/heads/main'}, undefined), true);
});

test('peer pass publishing permits authorized record runs including main and schedules, and blocks read-only or forks', () => {
  const payload = {repository: {id: 42, full_name: 'o/r', default_branch: 'main'}};
  for (const [event, ref] of [
    ['push', 'refs/heads/main'],
    ['push', 'refs/heads/feature'],
    ['schedule', 'refs/heads/main'],
    ['workflow_dispatch', 'refs/heads/main'],
    ['pull_request', 'refs/pull/7/merge'],
    ['merge_group', 'refs/heads/gh-readonly-queue/main/pr-7'],
  ]) {
    assert.equal(mayPublishPass({GITHUB_EVENT_NAME: event, GITHUB_REF: ref}, payload, 'record'), true, `${event} ${ref}`);
    assert.equal(mayPublishPass({GITHUB_EVENT_NAME: event, GITHUB_REF: ref}, payload, 'check'), false, `${event} check`);
  }
  for (const event of ['pull_request_target', 'issue_comment']) {
    assert.equal(mayPublishPass({GITHUB_EVENT_NAME: event, GITHUB_REF: 'refs/heads/main'}, payload, 'record'), false, event);
  }
  const forkPayload = {...payload, pull_request: {head: {repo: {id: 99, full_name: 'fork/r'}}}};
  assert.equal(mayPublishPass({GITHUB_EVENT_NAME: 'pull_request', GITHUB_REF: 'refs/pull/7/merge'}, forkPayload, 'record'), false);
});

test('retention is whole days from one to ninety, one by default', () => {
  assert.equal(retentionDays('', undefined), 1);
  assert.equal(retentionDays('2'), 2);
  assert.equal(retentionDays('', '3'), 3);
  assert.equal(retentionDays('0', '91', 'x'), 1);
  assert.equal(retentionDays('90'), 90);
});

test('the run id of a restored cache key is read only from the exact scope prefix', () => {
  assert.equal(restoredRun('stoop-1-Linux-X64-s.', 'stoop-1-Linux-X64-s.123-2'), 123);
  assert.equal(restoredRun('stoop-1-Linux-X64-s.', 'stoop-1-Linux-X64-s.123-2-x'), 0);
  assert.equal(restoredRun('stoop-1-Linux-X64-s.', 'other.123-2'), 0);
  assert.equal(restoredRun('stoop-1-Linux-X64-s.', undefined), 0);
});

test('only this repository\'s own, unexpired, right-sized artifacts of the right name and newer runs are candidates', () => {
  const good = artifact({id: 10}, {id: 410});
  const list = [
    good,
    artifact({id: 11}, {head_repository_id: 99}), // a fork's pull request
    artifact({id: 12}, {repository_id: 99}),
    artifact({id: 13, name: 'other'}),
    artifact({id: 14, expired: true}),
    artifact({id: 15, expires_at: '2026-12-12T11:00:00Z'}),
    artifact({id: 16, size_in_bytes: 13 * 1024 * 1024}),
    artifact({id: 17}, {id: 500}), // this run
    artifact({id: 18}, {id: 300}), // older than the cache entry restored
    artifact({id: 19, workflow_run: null}),
    artifact({id: 20, size_in_bytes: 0}),
    {id: 'x'},
    null,
  ];
  assert.deepEqual(pick(list, {newerThanRun: 350}).map((item) => item.id), [10]);
  assert.deepEqual(pick('not a list'), []);
});

test('every candidate is checked, not only the first, and the newest come first up to the limit', () => {
  const make = (id, created, run, head = 42) => artifact({id, created_at: created}, {id: run, head_repository_id: head});
  const list = [
    make(1, '2026-12-12T08:00:00Z', 401),
    make(2, '2026-12-12T11:00:00Z', 402, 7),
    make(3, '2026-12-12T10:00:00Z', 403),
    make(4, '2026-12-12T09:00:00Z', 404),
    make(5, '2026-12-12T11:30:00Z', 405),
  ];
  assert.deepEqual(pick(list).map((item) => item.id), [5, 3, 4]);
  assert.deepEqual(pick(list, {limit: 1}).map((item) => item.id), [5]);
});

test('peer candidate picking includes active current-run siblings and runs older than restored cache, while skipping own publishes and forks', () => {
  const list = [
    artifact({id: 10, created_at: '2026-12-12T08:00:00Z'}, {id: 100, head_branch: 'other'}),
    artifact({id: 11, created_at: '2026-12-12T11:00:00Z'}, {id: 500, head_branch: 'sibling-in-same-run'}),
    artifact({id: 12, created_at: '2026-12-12T11:30:00Z'}, {id: 500, head_branch: 'own-publish'}),
    artifact({id: 13, created_at: '2026-12-12T11:45:00Z'}, {id: 600, head_repository_id: 99}),
    artifact({id: 14, created_at: '2026-12-12T10:00:00Z'}, {id: 400}),
    artifact({id: 15, created_at: '2026-12-12T09:00:00Z'}, {id: 300}),
  ];
  const picked = pickPassCandidates(list, {
    name: 'n',
    repositoryId: '42',
    currentRun: '500',
    skipIds: new Set([12]),
    seenIds: new Set([14]),
    now,
    maxBytes: 12 * 1024 * 1024,
  });
  assert.deepEqual(picked.map((item) => item.id), [11, 15, 10]);
  // Without own publish id in skipIds, skipNamesInCurrentRun only suppresses the same artifact name in currentRun.
  const byName = pickPassCandidates([
    artifact({id: 20, name: 'n'}, {id: 500}),
    artifact({id: 21, name: 'n'}, {id: 499}),
  ], {
    name: 'n',
    repositoryId: '42',
    currentRun: '500',
    skipNamesInCurrentRun: new Set(['n']),
    now,
    maxBytes: 12 * 1024 * 1024,
  });
  assert.deepEqual(byName.map((item) => item.id), [21]);
});

test('seedBundles returns newly seeded count, handles existing bundles cleanly, and stages atomically on failure', async () => {
  const base = path.join(root, 'seed-count');
  const payloadDir = await payloadDirectory('seed-src', {
    'proofs/a.json': '{}',
    [`bundles/${digest('e')}/objects/m`]: 'one',
    [`bundles/${digest('f')}/objects/m`]: 'two',
  });
  assert.equal(await seedBundles(payloadDir, [digest('e'), digest('f')], base), 2);
  assert.equal(await seedBundles(payloadDir, [digest('e'), digest('f')], base), 0);
  assert.deepEqual((await readdir(seedDirectory(base))).filter((n) => n.startsWith('.stage-')), []);

  // Failed second bundle leaves zero partial seeds and fetchBundle sees a miss.
  const failBase = path.join(root, 'seed-fail');
  const badPayload = await payloadDirectory('seed-bad', {
    'proofs/a.json': '{}',
    [`bundles/${digest('a')}/objects/m`]: 'first-ok',
  });
  await assert.rejects(seedBundles(badPayload, [digest('a'), digest('b')], failBase));
  await assert.rejects(access(path.join(seedDirectory(failBase), digest('a'))));
  assert.deepEqual(await readdir(seedDirectory(failBase)), []);
  const incoming = path.join(root, 'seed-fail-incoming');
  await mkdir(incoming, {recursive: true});
  const fetchRes = await fetchBundle({
    request: {op: 'fetch', content: digest('a'), into: path.join(incoming, 'fetch-1-0')},
    cacheApi: {async resolve() { return null; }},
    base: failBase,
    work: path.join(root, 'seed-fail-work'),
    incoming,
    workspace: root,
    seed: seedDirectory(failBase),
  });
  assert.deepEqual(fetchRes, {status: 'miss'});
});

async function payloadDirectory(name, files) {
  const directory = path.join(root, name);
  for (const [relative, content] of Object.entries(files)) {
    await mkdir(path.dirname(path.join(directory, relative)), {recursive: true});
    await writeFile(path.join(directory, relative), content);
  }
  await mkdir(directory, {recursive: true});
  return directory;
}

test('a payload is proofs, bundles named by digests, and an attestation, and nothing else', async () => {
  const good = await payloadDirectory('good', {
    'proofs/a.json': '{}', [`bundles/${digest('a')}/objects/x`]: 'x', 'attest-v1.json': 'token',
  });
  assert.deepEqual(await checkPayload(good), {proofs: 1, bundles: [digest('a')]});
  assert.deepEqual(await checkPayload(await payloadDirectory('empty', {})), {proofs: 0, bundles: []});

  await assert.rejects(checkPayload(await payloadDirectory('stray', {'proofs/a.json': '{}', 'run.sh': 'x'})), /unexpected entry/);
  await assert.rejects(checkPayload(await payloadDirectory('named', {'bundles/not-a-digest/x': 'x'})), /not named by a digest/);

  const linked = await payloadDirectory('linked', {'proofs/a.json': '{}'});
  await symlink('/etc/passwd', path.join(linked, 'proofs', 'b.json'));
  await assert.rejects(checkPayload(linked), /not a file or directory/);

  const many = await payloadDirectory('many', {'proofs/a.json': '{}', 'proofs/b.json': '{}', 'proofs/c.json': '{}'});
  await assert.rejects(checkPayload(many, {entries: 3, payloadBytes: 1024}), /too many entries/);
  const big = await payloadDirectory('big', {'proofs/a.json': 'x'.repeat(300)});
  await assert.rejects(checkPayload(big, {entries: 10, payloadBytes: 100}), /larger than the limit/);
});

test('the proofs digest follows the proofs and nothing around them', async () => {
  const one = await payloadDirectory('digest-1', {'proofs/a.json': 'one', 'proofs/b.json': 'two'});
  const same = await payloadDirectory('digest-2', {'proofs/b.json': 'two', 'proofs/a.json': 'one', 'attest-v1.json': 'x', [`bundles/${digest('b')}/x`]: 'y'});
  const changed = await payloadDirectory('digest-3', {'proofs/a.json': 'one', 'proofs/b.json': 'TWO'});
  assert.equal(await proofsDigest(one), await proofsDigest(same));
  assert.notEqual(await proofsDigest(one), await proofsDigest(changed));
  assert.equal(await proofsDigest(path.join(root, 'nothing-here')), await proofsDigest(await payloadDirectory('digest-empty', {})));
});

function fakeApi({listed, files = {'proofs/a.json': '{}'}, fail}) {
  const calls = {list: 0, download: []};
  return {
    calls,
    async list(request) {
      calls.list += 1;
      assert.equal(request.token, 'tok');
      if (fail) throw fail;
      return listed;
    },
    async download({artifact: item, into}) {
      calls.download.push(item.id);
      for (const [relative, content] of Object.entries(files)) {
        await mkdir(path.dirname(path.join(into, relative)), {recursive: true});
        await writeFile(path.join(into, relative), content);
      }
    },
  };
}

async function capture(operation) {
  const original = console.log;
  const lines = [];
  console.log = (...args) => lines.push(args.join(' '));
  try { return {value: await operation(), lines}; } finally { console.log = original; }
}

const sharedOptions = (api, over = {}) => ({
  api, env, token: 'tok', name: 'n', store: path.join(root, 'store'), base: path.join(root, 'base'), scope: 's', file: 'stoop',
  prefix: 'stoop-1-Linux-X64-s.', restoredKey: undefined, now: () => now,
  run: async (args) => `stoop: merged 2 new proofs under 1 commands; refused 0 (${args[0]})`,
  verify: async () => true, ...over,
});

test('proof sets other refs shared are checked, merged, and their bundles set aside', async () => {
  const base = path.join(root, 'base-merge');
  const api = fakeApi({listed: [artifact({id: 10}, {id: 410}), artifact({id: 11}, {id: 411})],
    files: {'proofs/a.json': '{}', [`bundles/${digest('c')}/objects/m`]: 'member'}});
  const merges = [];
  const {value, lines} = await capture(() => fetchShared(sharedOptions(api, {base, run: async (args) => {
    merges.push(args);
    return 'stoop: merged 2 new proofs under 1 commands; refused 0';
  }})));
  assert.deepEqual(value, {merged: 4, fetched: 2});
  assert.deepEqual(api.calls.download.sort(), [10, 11]);
  assert.deepEqual(merges.map((args) => args.slice(0, 3)), [['store', 'merge', '--store'], ['store', 'merge', '--store']]);
  assert.match(lines.join('\n'), /used 2 proof sets from other refs \(runs 411, 410\), 4 new proofs/);
  assert.equal(await readFile(path.join(seedDirectory(base), digest('c'), 'objects', 'm'), 'utf8'), 'member');
});

test('a proof set that does not verify is not used and the next one is tried', async () => {
  const api = fakeApi({listed: [
    artifact({id: 10, created_at: '2026-12-12T11:00:00Z'}, {id: 410}),
    artifact({id: 11, created_at: '2026-12-12T09:00:00Z'}, {id: 409}),
  ]});
  let seen = 0;
  const {value, lines} = await capture(() => fetchShared(sharedOptions(api, {
    base: path.join(root, 'base-verify'),
    verify: async () => (seen += 1) > 1,
  })));
  assert.deepEqual(value, {merged: 2, fetched: 1});
  assert.match(lines.join('\n'), /run 410 is not trusted; not used/);
  assert.match(lines.join('\n'), /used 1 proof set from other refs \(runs 409\)/);
});

test('a payload the checks refuse reaches nothing', async () => {
  const api = fakeApi({listed: [artifact({id: 10}, {id: 410})], files: {'proofs/a.json': '{}', 'extra.sh': 'x'}});
  let merged = 0;
  const {value, lines} = await capture(() => fetchShared(sharedOptions(api, {
    base: path.join(root, 'base-refuse'), run: async () => { merged += 1; return ''; },
  })));
  assert.deepEqual(value, {merged: 0, fetched: 0});
  assert.equal(merged, 0);
  assert.match(lines.join('\n'), /run 410 was refused: the payload holds an unexpected entry: extra.sh/);
});

test('an unreadable listing says how to fix it and costs the job nothing', async () => {
  const denied = Object.assign(new Error('artifact listing returned HTTP 403'), {status: 403});
  const {value, lines} = await capture(() => fetchShared(sharedOptions(fakeApi({fail: denied}), {base: path.join(root, 'base-403')})));
  assert.deepEqual(value, {merged: 0, fetched: 0});
  assert.match(lines.join('\n'), /relay unavailable \(HTTP 403\): give this job `permissions: actions: read`/);
  assert.match(unavailableMessage(Object.assign(new Error('x'), {status: 404})), /actions: read/);
  assert.match(unavailableMessage(new Error('boom')), /relay unavailable: boom/);

  const none = await capture(() => fetchShared(sharedOptions(fakeApi({listed: []}), {token: '', base: path.join(root, 'base-none')})));
  assert.match(none.lines.join('\n'), /no token/);
  const empty = await capture(() => fetchShared(sharedOptions(fakeApi({listed: []}), {base: path.join(root, 'base-empty')})));
  assert.match(empty.lines.join('\n'), /nothing newer from other refs/);
});

test('a listing that does not answer in time ends the lookup', async () => {
  const api = {async list() { return new Promise(() => {}); }};
  const {value, lines} = await capture(() => fetchShared(sharedOptions(api, {
    base: path.join(root, 'base-slow'), limits: {lookupMs: 20},
  })));
  assert.deepEqual(value, {merged: 0, fetched: 0});
  assert.match(lines.join('\n'), /relay unavailable: the artifact listing timed out/);
});

const RESET = 1797109200;
const resetAt = new Date(RESET * 1000).toISOString();
const withRate = (listed, rate) => Object.defineProperty(listed, 'rate', {value: rate});

test('a token that is nearly out of API requests lists and fetches nothing more, and logs the headers', async () => {
  const listed = withRate([artifact({id: 10}, {id: 410})], {limit: 1000, remaining: 150, used: 850, reset: RESET, resource: 'core'});
  const api = fakeApi({listed});
  const {value, lines} = await capture(() => fetchShared(sharedOptions(api, {base: path.join(root, 'base-quota')})));
  assert.deepEqual(value, {merged: 0, fetched: 0});
  assert.deepEqual(api.calls.download, []);
  assert.match(lines.join('\n'), /150 API requests left for this token this hour; not fetching proof sets/);
  assert.ok(lines.includes(`stoop: relay: rate limit limit=1000 remaining=150 used=850 reset=${resetAt} resource=core`), lines.join('\n'));

  // The control: with room to spare the same listing is fetched and nothing is said about the limit.
  const roomy = withRate([artifact({id: 10}, {id: 410})], {limit: 15000, remaining: 4000, used: 11000, reset: RESET, resource: 'core'});
  const fetching = fakeApi({listed: roomy});
  const quiet = await capture(() => fetchShared(sharedOptions(fetching, {base: path.join(root, 'base-roomy')})));
  assert.deepEqual(fetching.calls.download, [10]);
  assert.doesNotMatch(quiet.lines.join('\n'), /rate limit/);
});

test('a rate limited listing says so, logs the headers and does not blame the permissions', async () => {
  const rate = {limit: 1000, remaining: 0, used: 1000, reset: RESET, resource: 'core', retryAfter: 60};
  const limited = Object.assign(new Error('artifact listing returned HTTP 403'), {status: 403, rateLimited: true, rate});
  assert.match(unavailableMessage(limited), /rate limit of this repository is used up for now/);
  assert.doesNotMatch(unavailableMessage(limited), /actions: read/);
  const {value, lines} = await capture(() => fetchShared(sharedOptions(fakeApi({fail: limited}), {base: path.join(root, 'base-limited')})));
  assert.deepEqual(value, {merged: 0, fetched: 0});
  assert.match(lines.join('\n'), /relay unavailable: the API rate limit/);
  assert.ok(lines.includes(`stoop: relay: rate limit limit=1000 remaining=0 used=1000 reset=${resetAt} resource=core retry-after=60`), lines.join('\n'));
  assert.equal(rateLine(undefined), '');
  assert.equal(rateLine({remaining: 3}), 'remaining=3');
});

test('the listing reads the rate limit headers and tells a rate limit from a missing permission', async () => {
  const original = globalThis.fetch;
  const ask = () => shareBackend().list({env: {GITHUB_REPOSITORY: 'o/r'}, token: 'tok', name: 'n', timeoutMs: 1000});
  try {
    globalThis.fetch = async () => new Response(JSON.stringify({artifacts: [{id: 1}]}), {status: 200, headers: {
      'x-ratelimit-limit': '15000', 'x-ratelimit-remaining': '150', 'x-ratelimit-used': '14850', 'x-ratelimit-reset': String(RESET), 'x-ratelimit-resource': 'core'}});
    const listed = await ask();
    assert.deepEqual(listed.rate, {limit: 15000, remaining: 150, used: 14850, reset: RESET, resource: 'core'});
    assert.deepEqual([...listed], [{id: 1}]);

    globalThis.fetch = async () => new Response('{}', {status: 403, headers: {'x-ratelimit-limit': '1000', 'x-ratelimit-remaining': '0', 'retry-after': '60'}});
    await assert.rejects(ask, (error) => error.rateLimited === true && error.status === 403 && error.rate.retryAfter === 60 && error.rate.remaining === 0);
    globalThis.fetch = async () => new Response('{}', {status: 429});
    await assert.rejects(ask, (error) => error.rateLimited === true);
    // A 403 with requests to spare is a missing permission, not a rate limit.
    globalThis.fetch = async () => new Response('{}', {status: 403, headers: {'x-ratelimit-remaining': '4000'}});
    await assert.rejects(ask, (error) => error.rateLimited === false && error.status === 403);
  } finally {
    globalThis.fetch = original;
  }
});

test('the listing preserves total_count, validates next links safely, and supports numbered pages', async () => {
  const original = globalThis.fetch;
  const seenUrls = [];
  const backend = shareBackend();
  const listEnv = {GITHUB_REPOSITORY: 'o/r', GITHUB_REPOSITORY_ID: '42'};
  try {
    // Same-origin /repositories/<id>/actions/artifacts with matching name and advancing page is accepted.
    globalThis.fetch = async (url) => {
      seenUrls.push(String(url));
      return new Response(JSON.stringify({total_count: 150, artifacts: [{id: 1}]}), {
        status: 200,
        headers: {
          'x-ratelimit-remaining': '500',
          link: '<https://api.github.com/repositories/42/actions/artifacts?name=n&per_page=100&page=2>; rel="next"',
        },
      });
    };
    const p1 = await backend.list({env: listEnv, token: 'tok', name: 'n', timeoutMs: 1000});
    assert.equal(p1.totalCount, 150);
    assert.equal(p1.page, 1);
    assert.equal(p1.nextUrl, 'https://api.github.com/repositories/42/actions/artifacts?name=n&per_page=100&page=2');
    assert.equal(seenUrls.at(-1), 'https://api.github.com/repos/o/r/actions/artifacts?name=n&per_page=100');

    await backend.list({env: listEnv, token: 'tok', name: 'n', page: 2, nextUrl: p1.nextUrl, timeoutMs: 1000});
    assert.equal(seenUrls.at(-1), p1.nextUrl);

    await backend.list({env: listEnv, token: 'tok', name: 'n', page: 3, timeoutMs: 1000});
    assert.equal(seenUrls.at(-1), 'https://api.github.com/repos/o/r/actions/artifacts?name=n&per_page=100&page=3');

    // Unsafe Link headers are discarded: wrong origin, wrong endpoint, missing/different name, non-advancing page, oversized per_page.
    for (const badLink of [
      '<https://evil.example/repos/o/r/actions/artifacts?name=n&per_page=100&page=2>; rel="next"',
      '<https://api.github.com/repos/other/r/actions/artifacts?name=n&per_page=100&page=2>; rel="next"',
      '<https://api.github.com/repositories/99/actions/artifacts?name=n&per_page=100&page=2>; rel="next"',
      '<https://api.github.com/repos/o/r/actions/artifacts?per_page=100&page=2>; rel="next"',
      '<https://api.github.com/repos/o/r/actions/artifacts?name=other&per_page=100&page=2>; rel="next"',
      '<https://api.github.com/repos/o/r/actions/artifacts?name=n&per_page=100&page=1>; rel="next"',
      '<https://api.github.com/repos/o/r/actions/artifacts?name=n&per_page=500&page=2>; rel="next"',
    ]) {
      globalThis.fetch = async () => new Response(JSON.stringify({total_count: 1, artifacts: [{id: 1}]}), {
        status: 200,
        headers: {link: badLink},
      });
      const res = await backend.list({env: listEnv, token: 'tok', name: 'n', timeoutMs: 1000});
      assert.equal(res.nextUrl, undefined, badLink);
      await assert.rejects(
        backend.list({env: listEnv, token: 'tok', name: 'n', nextUrl: badLink.slice(1, badLink.indexOf('>')), timeoutMs: 1000}),
        /unsafe artifact pagination URL/,
      );
    }
  } finally {
    globalThis.fetch = original;
  }
});

test('a cache entry newer than every artifact leaves nothing to fetch', async () => {
  const api = fakeApi({listed: [artifact({id: 10}, {id: 410})]});
  const {value, lines} = await capture(() => fetchShared(sharedOptions(api, {
    base: path.join(root, 'base-newer'), restoredKey: 'stoop-1-Linux-X64-s.450-1',
  })));
  assert.deepEqual(value, {merged: 0, fetched: 0});
  assert.deepEqual(api.calls.download, []);
  assert.match(lines.join('\n'), /nothing newer/);
});

test('a bundle another ref shared is served before the cache is asked', async () => {
  const base = path.join(root, 'base-seed');
  const incoming = path.join(root, 'incoming');
  await mkdir(incoming, {recursive: true});
  const content = digest('d');
  await mkdir(path.join(seedDirectory(base), content, 'objects'), {recursive: true});
  await writeFile(path.join(seedDirectory(base), content, 'objects', 'm'), 'seeded');
  let asked = 0;
  const cacheApi = {async resolve() { asked += 1; return null; }};
  const into = path.join(incoming, 'fetch-1-1');
  const reply = await fetchBundle({request: {op: 'fetch', content, into}, cacheApi, base,
    work: path.join(root, 'work'), incoming, workspace: root, seed: seedDirectory(base)});
  assert.deepEqual(reply, {status: 'hit'});
  assert.equal(asked, 0);
  assert.equal(await readFile(path.join(into, 'objects', 'm'), 'utf8'), 'seeded');

  const missed = await fetchBundle({request: {op: 'fetch', content: digest('e'), into: path.join(incoming, 'fetch-1-2')},
    cacheApi, base, work: path.join(root, 'work'), incoming, workspace: root, seed: seedDirectory(base)});
  assert.deepEqual(missed, {status: 'miss'});
  assert.equal(asked, 1);
});

function fakeRun(over = {}) {
  const calls = [];
  const run = async (args, options = {}) => {
    calls.push({args, options});
    if (args[1] === 'pack') {
      const into = args[args.indexOf('--into') + 1];
      await mkdir(path.join(into, 'proofs'), {recursive: true});
      await writeFile(path.join(into, 'proofs', 'a.json'), over.proof ?? 'proof');
      const bundles = over.bundles ?? [];
      for (const {content, bytes} of bundles) {
        await mkdir(path.join(into, 'bundles', content, 'objects'), {recursive: true});
        await writeFile(path.join(into, 'bundles', content, 'objects', 'm'), 'x'.repeat(bytes));
      }
      const total = bundles.reduce((sum, bundle) => sum + bundle.bytes, 0);
      return `stoop: packed ${over.packed ?? 1} proofs under 1 commands; left out 0 shorter than 60 s and 0 the secret guard refused`
        + (bundles.length ? `\nstoop: packed ${bundles.length} bundles (${total} bytes); left out 0` : '');
    }
    if (args[1] === 'attest') {
      await writeFile(path.join(args[args.indexOf('--store') + 1], 'attest-v1.json'), 'token');
      return '';
    }
    throw new Error(`unexpected ${args.join(' ')}`);
  };
  return {run, calls};
}

const build = (run, over = {}) => buildPayload({run, store: 's', outputsStore: 'o', into: path.join(root, `out-${Math.random()}`),
  canAttest: false, scope: 's', ...over});

test('a payload is the proofs, the bundles store pack wrote, and an attestation when the job can mint one', async () => {
  const bundles = [{content: digest('1'), bytes: 10}, {content: digest('3'), bytes: 900}];
  const {run, calls} = fakeRun({bundles});
  const payload = await build(run, {limits: {payloadBytes: 1100}, canAttest: true});
  assert.equal(payload.proofs, 1);
  assert.equal(payload.bundles, 2);
  // The pack reads the bundles through the store the proofs were recorded with, never through the
  // packed copy, and within the budget the payload leaves it.
  const pack = calls[0].args;
  assert.deepEqual(pack.slice(0, 4), ['store', 'pack', '--store', 's']);
  assert.equal(pack[pack.indexOf('--outputs-store') + 1], 'o');
  assert.equal(pack[pack.indexOf('--max-bytes') + 1], '1100');
  assert.equal(calls.some((call) => call.args[0] === 'outputs'), false);
  assert.ok(payload.files.some((file) => file.includes(digest('3'))));
  assert.ok(calls.some((call) => call.args[1] === 'attest' && call.options.oidc === true));
  assert.ok(payload.files.some((file) => file.endsWith('attest-v1.json')));
  assert.ok(payload.files.some((file) => file.endsWith(path.join('proofs', 'a.json'))));

  const quiet = fakeRun();
  const without = await build(quiet.run);
  assert.equal(without.bundles, 0);
  assert.equal(without.files.some((file) => file.endsWith('attest-v1.json')), false);
  assert.equal(quiet.calls.some((call) => call.args[1] === 'attest'), false);
});

test('no bundles are asked for when the job has no outputs store, and --min-seconds is omitted except for legacy binaries', async () => {
  const {run, calls} = fakeRun();
  await build(run, {outputsStore: undefined});
  assert.equal(calls[0].args.includes('--outputs-store'), false);
  assert.equal(calls[0].args.includes('--max-bytes'), false);
  assert.equal(calls[0].args.includes('--min-seconds'), false);

  const legacy = fakeRun();
  await build(legacy.run, {legacyMinSeconds: true});
  const legacyPack = legacy.calls[0].args;
  assert.equal(legacyPack[legacyPack.indexOf('--min-seconds') + 1], '0');
});

test('a payload that is over the size limit once its bundles are in is not shared', async () => {
  const {run} = fakeRun({bundles: [{content: digest('2'), bytes: 4000}]});
  const payload = await build(run, {limits: {payloadBytes: 1100}});
  assert.equal(payload.over, true);
  assert.deepEqual(payload.files, []);
});

test('nothing is built when no proof ran long enough or the proofs are the ones the job started with', async () => {
  assert.equal(await build(fakeRun({packed: 0}).run), undefined);
  const first = await build(fakeRun().run);
  const again = await build(fakeRun().run, {baseline: first.digest});
  assert.equal(again.unchanged, true);
  assert.deepEqual(again.files, []);
  const changed = await build(fakeRun({proof: 'a new proof'}).run, {baseline: first.digest});
  assert.equal(changed.unchanged, undefined);
  assert.ok(changed.files.length > 0);
});

test('proofs over the size limit are not shared', async () => {
  const {run} = fakeRun({proof: 'x'.repeat(500)});
  const payload = await build(run, {limits: {payloadBytes: 100}});
  assert.equal(payload.over, true);
  assert.deepEqual(payload.files, []);
});

