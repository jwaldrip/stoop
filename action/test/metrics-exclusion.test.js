import test from 'node:test';
import assert from 'node:assert/strict';
import {create} from '@actions/glob';
import {lstat, mkdir, mkdtemp, readFile, rm, symlink, writeFile} from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import contract from '../shared/metrics-exclusion.json' with {type: 'json'};
import {cachePaths, fingerprint, isLocalMetricsDirectory, validateCacheMetrics} from '../src/lib/store.js';

async function fixture() {
  const base = await mkdtemp(path.join(os.tmpdir(), 'stoop-metrics-[fixture]-'));
  const store = path.join(base, 'store');
  await mkdir(store);
  return {base, store};
}

async function resolved(store) {
  const globber = await create(cachePaths(store).join('\n'), {implicitDescendants: false});
  return new Set(await globber.glob());
}

test('the shared exclusion vectors match the predicate', async () => {
  const sameFile = JSON.parse(await readFile(new URL('../shared/metrics-exclusion.json', import.meta.url), 'utf8'));
  assert.deepEqual(contract, sameFile);
  assert.equal(contract.v, 1);
  assert.ok(contract.cases.length >= 7);
  for (const entry of contract.cases) {
    assert.equal(isLocalMetricsDirectory(entry.path, entry.kind), entry.excluded, `${entry.path} ${entry.kind}`);
  }
});

test('fingerprint and cache selection exclude only the real top-level directory', async () => {
  const {base, store} = await fixture();
  try {
    await mkdir(path.join(store, 'proofs', 'metrics'), {recursive: true});
    await writeFile(path.join(store, 'proofs', 'metrics', 'kept'), 'nested');
    await writeFile(path.join(store, '.gitignore'), '*\n');
    const before = await fingerprint(store);
    await mkdir(path.join(store, 'metrics', 'v1'), {recursive: true});
    await writeFile(path.join(store, 'metrics', 'v1', 'days.json'), 'local');
    assert.equal(await fingerprint(store), before);
    await writeFile(path.join(store, 'metrics', 'v1', 'days.json'), 'changed');
    assert.equal(await fingerprint(store), before);
    const paths = await resolved(store);
    assert.ok(paths.has(path.join(store, 'proofs')));
    assert.ok(paths.has(path.join(store, '.gitignore')));
    assert.equal(paths.has(path.join(store, 'metrics')), false);
    await rm(path.join(store, 'metrics'), {recursive: true});
    await writeFile(path.join(store, 'metrics'), 'ordinary file');
    assert.notEqual(await fingerprint(store), before);
    assert.ok((await resolved(store)).has(path.join(store, 'metrics')));
    await validateCacheMetrics(store);
    await rm(path.join(store, 'metrics'));
    if (process.platform !== 'win32') {
      await symlink('proofs', path.join(store, 'metrics'));
      assert.equal((await lstat(path.join(store, 'metrics'))).isSymbolicLink(), true);
      assert.notEqual(await fingerprint(store), before);
      await assert.rejects(validateCacheMetrics(store), /symlink/);
    }
  } finally {
    await rm(base, {recursive: true, force: true});
  }
});
