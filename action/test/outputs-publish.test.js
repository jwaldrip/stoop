import test from 'node:test';
import assert from 'node:assert/strict';
import {access, mkdtemp, readdir, rm, writeFile} from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import {bundleDirectory, bundleKey, bundlePaths} from '../src/lib/outputs-relay.js';
import {parseList, publishBundles, PUBLISH_LIMITS} from '../src/lib/outputs-publish.js';

const hex = (digit) => digit.repeat(64);
const line = (content, objects, bytes) => `${content}\t${objects}\t${bytes}`;
let root;

test.before(async () => { root = await mkdtemp(path.join(os.tmpdir(), 'stoop-publish-')); });
test.after(async () => { await rm(root, {recursive: true, force: true}); });

/** Runs `operation` while collecting what it prints. */
async function printed(operation) {
  const lines = [];
  const original = console.log;
  console.log = (...parts) => { lines.push(parts.join(' ')); };
  try {
    return {result: await operation(), lines};
  } finally {
    console.log = original;
  }
}

/**
 * Everything a publish touches, recorded in order: the lookup, the stoop command that makes the
 * bundle (which fills the directory the way `stoop outputs bundle` does) and the save.
 */
async function fixture(listing, {cached = [], resolve, save, bundle, limits, now} = {}) {
  const base = await mkdtemp(path.join(root, 'base-'));
  const calls = [];
  const cacheApi = {
    async resolve(keys, paths) {
      calls.push(`resolve ${keys.key.slice(-4)}`);
      cacheApi.lookups.push({keys, paths});
      if (resolve) return resolve(keys);
      return cached.some((content) => keys.key === bundleKey(content)) ? {key: keys.key, location: 'https://cache.invalid/x'} : null;
    },
    async save(paths, key) {
      calls.push(`save ${key.slice(-4)}`);
      cacheApi.saves.push({paths, key, members: await readdir(bundleDirectory(base)).catch(() => null)});
      return save ? save(key) : 7;
    },
    lookups: [],
    saves: [],
  };
  const run = async (args) => {
    calls.push(`stoop ${args[0]} ${args[1].slice(-4)}`);
    if (bundle) await bundle(args);
    else await writeFile(path.join(args[args.indexOf('--into') + 1], 'member'), args[1]);
  };
  const options = {
    list: async () => (typeof listing === 'function' ? listing() : listing),
    bundleArgs: (content, directory) => ['bundle', content, '--into', directory],
    run, cacheApi, base, limits, now,
  };
  return {options, calls, cacheApi, base};
}

test('the list is read exactly: a line that is not content, objects, bytes is ignored, and the smallest bundle comes first', () => {
  const parsed = parseList([
    line(hex('b'), 2, 300), line(hex('a'), 1, 300), line(hex('c'), 1, 5), '',
    `${hex('d')}\t1`, `${hex('e')}\t1\t2\textra`, line('E'.repeat(64), 1, 2), line('f'.repeat(63), 1, 2),
    line(hex('0'), 'x', 2), line(hex('1'), 1, '-3'), line(hex('2'), 1, ''), ' ' + line(hex('3'), 1, 2),
  ].join('\n'));
  assert.deepEqual(parsed, [
    {content: hex('c'), objects: 1, bytes: 5},
    {content: hex('a'), objects: 1, bytes: 300},
    {content: hex('b'), objects: 2, bytes: 300},
  ]);
  assert.deepEqual(parseList(''), []);
  assert.deepEqual(parseList('stoop: something else\r\n'), []);
});

test('a bundle is looked up, made and saved in that order, under its content key, and the directory is gone afterwards', async () => {
  const f = await fixture([line(hex('a'), 1, 10), line(hex('b'), 2, 20)].join('\n'));
  const {result, lines} = await printed(() => publishBundles(f.options));
  assert.deepEqual(result, {saved: 2, cached: 0, skipped: 0, failed: 0});
  assert.deepEqual(f.calls, ['resolve aaaa', 'stoop bundle aaaa', 'save aaaa', 'resolve bbbb', 'stoop bundle bbbb', 'save bbbb']);
  assert.deepEqual(f.cacheApi.saves.map((save) => save.key), [bundleKey(hex('a')), bundleKey(hex('b'))]);
  for (const save of f.cacheApi.saves) {
    assert.deepEqual(save.paths, bundlePaths(f.base));
    assert.deepEqual(save.members, ['member'], 'the bundle was in the directory the cache archives when it was saved');
  }
  assert.deepEqual(f.cacheApi.lookups.map((lookup) => lookup.keys), [
    {key: bundleKey(hex('a')), prefix: bundleKey(hex('a'))}, {key: bundleKey(hex('b')), prefix: bundleKey(hex('b'))}]);
  await assert.rejects(access(bundleDirectory(f.base)));
  assert.ok(lines.some((text) => text.includes('2 saved, 0 already in the cache')), lines.join('\n'));
});

test('a bundle the cache already holds is neither made nor saved, but a longer key that merely starts the same way is not the bundle', async () => {
  const held = await fixture(line(hex('a'), 1, 10), {cached: [hex('a')]});
  const {result} = await printed(() => publishBundles(held.options));
  assert.deepEqual(result, {saved: 0, cached: 1, skipped: 0, failed: 0});
  assert.deepEqual(held.calls, ['resolve aaaa']);

  const longer = await fixture(line(hex('a'), 1, 10), {resolve: (keys) => ({key: `${keys.key}-and-more`, location: 'x'})});
  const again = await printed(() => publishBundles(longer.options));
  assert.deepEqual(again.result, {saved: 1, cached: 0, skipped: 0, failed: 0});
  assert.deepEqual(longer.calls, ['resolve aaaa', 'stoop bundle aaaa', 'save aaaa']);
});

test('a lookup that fails says nothing about the entry, so the save decides (a write-only cache refuses every lookup)', async () => {
  const f = await fixture(line(hex('a'), 1, 10), {resolve: () => { throw new Error('HTTP 403'); }});
  const {result} = await printed(() => publishBundles(f.options));
  assert.deepEqual(result, {saved: 1, cached: 0, skipped: 0, failed: 0});
  assert.deepEqual(f.calls, ['resolve aaaa', 'stoop bundle aaaa', 'save aaaa']);
});

test('the per-bundle and per-job budgets are refusals, not errors, and nothing is made for a bundle over budget', async () => {
  const limits = {bundleBytes: 100, jobBytes: 150};
  const f = await fixture([line(hex('a'), 1, 60), line(hex('b'), 1, 60), line(hex('c'), 1, 120), line(hex('d'), 1, 61)].join('\n'), {limits});
  const {result, lines} = await printed(() => publishBundles(f.options));
  // 60 and 60 fit; 61 would pass the job budget (60 + 60 + 61 > 150); 120 is over the bundle limit.
  assert.deepEqual(result, {saved: 2, cached: 0, skipped: 2, failed: 0});
  assert.deepEqual(f.calls.filter((call) => call.startsWith('save')), ['save aaaa', 'save bbbb']);
  assert.ok(!f.calls.some((call) => call.endsWith('cccc') || call.endsWith('dddd')));
  assert.ok(lines.some((text) => text.includes('over the 1 MiB limit for one bundle')), lines.join('\n'));
  assert.ok(lines.some((text) => text.includes('past 1 MiB')), lines.join('\n'));
  // The defaults are the conservative ones from the plan: the job token cannot read the repository's limit.
  assert.equal(PUBLISH_LIMITS.bundleBytes, 512 * 1024 * 1024);
  assert.equal(PUBLISH_LIMITS.jobBytes, 2 * 1024 * 1024 * 1024);
});

test('every failure is a note, never an exception, and the next bundle is still tried', async () => {
  const listing = [line(hex('a'), 1, 1), line(hex('b'), 1, 2), line(hex('c'), 1, 3), line(hex('d'), 1, 4), line(hex('e'), 1, 5)].join('\n');
  const f = await fixture(listing, {
    bundle: async (args) => { if (args[1].startsWith('a')) throw new Error('stoop exited 1'); },
    save: (key) => {
      if (key.endsWith('b'.repeat(64))) throw new Error('HTTP 429');
      if (key.endsWith('c'.repeat(64))) return -1;
      if (key.endsWith('d'.repeat(64))) return undefined;
      return 9;
    },
  });
  const {result, lines} = await printed(() => publishBundles(f.options));
  assert.deepEqual(result, {saved: 1, cached: 0, skipped: 0, failed: 4});
  assert.ok(lines.some((text) => text.includes('could not be made: stoop exited 1')), lines.join('\n'));
  assert.ok(lines.some((text) => text.includes('was not saved: HTTP 429')), lines.join('\n'));
  assert.equal(lines.filter((text) => text.includes('the cache may already hold it')).length, 2, lines.join('\n'));
  assert.ok(f.calls.includes('save eeee'), 'a failure does not stop the bundles after it');
  await assert.rejects(access(bundleDirectory(f.base)));
});

test('a list that cannot be read publishes nothing and does not throw', async () => {
  const f = await fixture(() => { throw new Error('stoop exited 1'); });
  const {result, lines} = await printed(() => publishBundles(f.options));
  assert.deepEqual(result, {saved: 0, cached: 0, skipped: 0, failed: 0});
  assert.deepEqual(f.calls, []);
  assert.ok(lines.some((text) => text.includes('could not publish bundles: stoop exited 1')), lines.join('\n'));
  const empty = await fixture('');
  assert.deepEqual((await printed(() => publishBundles(empty.options))).lines, [], 'nothing to publish is not news');
});

test('a cache that does not answer ends the publishing, and a late failure from it is not an unhandled rejection', async (t) => {
  const unhandled = [];
  const record = (error) => unhandled.push(error);
  process.on('unhandledRejection', record);
  try {
    const saving = Promise.withResolvers();
    const cache = Promise.withResolvers();
    const f = await fixture([line(hex('a'), 1, 1), line(hex('b'), 1, 2)].join('\n'), {
      limits: {saveMs: 30},
      save: () => { saving.resolve(); return cache.promise; },
    });
    // Exercise the save timer, not the time to create and read a directory on the host.
    t.mock.timers.enable({apis: ['setTimeout']});
    const publishing = printed(() => publishBundles(f.options));
    await saving.promise;
    t.mock.timers.tick(30);
    const {result, lines} = await publishing;
    t.mock.timers.reset();
    assert.equal(result.failed, 1);
    assert.equal(result.saved, 0);
    assert.ok(!f.calls.includes('resolve bbbb'), 'no further bundle after a timeout');
    assert.ok(lines.some((text) => text.includes('no more bundles are saved by this job')), lines.join('\n'));
    cache.reject(new Error('late'));
    await new Promise((resolve) => setImmediate(resolve));
    assert.deepEqual(unhandled, []);

    const lookup = await fixture(line(hex('a'), 1, 1), {limits: {probeMs: 20}, resolve: () => new Promise(() => {})});
    const probed = await printed(() => publishBundles(lookup.options));
    assert.equal(probed.result.failed, 1);
    assert.deepEqual(lookup.calls, ['resolve aaaa'], 'no bundle is made for a cache that never answered');
  } finally {
    process.off('unhandledRejection', record);
  }
});

test('the time budget of the whole job is respected', async () => {
  let clock = 0;
  const f = await fixture([line(hex('a'), 1, 1), line(hex('b'), 1, 2)].join('\n'), {
    limits: {totalMs: 1000},
    now: () => clock,
    save: () => { clock += 2000; return 3; },
  });
  const {result, lines} = await printed(() => publishBundles(f.options));
  assert.deepEqual(result, {saved: 1, cached: 0, skipped: 1, failed: 0});
  assert.ok(!f.calls.includes('resolve bbbb'));
  assert.ok(lines.some((text) => text.includes('out of time')), lines.join('\n'));
});
