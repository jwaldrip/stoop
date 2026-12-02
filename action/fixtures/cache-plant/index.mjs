import * as core from '@actions/core';
import * as cache from '@actions/cache';
import * as utils from '../../node_modules/@actions/cache/lib/internal/cacheUtils.js';
import * as httpClient from '../../node_modules/@actions/cache/lib/internal/cacheHttpClient.js';
import * as twirp from '../../node_modules/@actions/cache/lib/internal/shared/cacheTwirpClient.js';
import {getCacheServiceVersion} from '../../node_modules/@actions/cache/lib/internal/config.js';
import {execFileSync} from 'node:child_process';
import {writeFile} from 'node:fs/promises';
import path from 'node:path';
import {fileURLToPath} from 'node:url';
import {cacheKeys} from '../../src/lib/key.js';
import {exitAfterDrain} from '../../src/lib/exit.js';
import {gzipTar} from '../tar-raw.mjs';

const cases = new Set(['forged', 'absolute', 'parent', 'link', 'oversize', 'unknown']);

export function archiveFor(kind, store, workspace) {
  const prefix = path.relative(workspace, store).split(path.sep).join('/');
  const sentinel = `e1-sentinel-${kind}`;
  const regular = {name: `${prefix}/accepted-before-refusal`, data: 'staging only'};
  const rejected = {
    absolute: [{name: path.join(path.dirname(store), sentinel), data: 'escaped'}],
    parent: [{name: `${prefix}/../${sentinel}`, data: 'escaped'}],
    link: [
      {name: `${prefix}/link`, type: '2', changeHeader: (header) => header.write('../', 157)},
      {name: `${prefix}/link/${sentinel}`, data: 'escaped'},
    ],
    oversize: [{name: `${prefix}/large`, headerSize: 1024 ** 3 + 1}],
    unknown: [{name: `${prefix}/unknown`, type: 'Z'}],
  }[kind];
  if (!rejected) throw new Error('unknown archive case');
  return gzipTar([regular, ...rejected]);
}

async function saveArchive(archive, store, key) {
  const archivePath = path.join(process.env.RUNNER_TEMP, 'e1-fixture.tar.gz');
  await writeFile(archivePath, archive, {mode: 0o600});
  const compressionMethod = await utils.getCompressionMethod();
  const version = utils.getCacheVersion([store], compressionMethod, false);
  if (getCacheServiceVersion() === 'v2') {
    const client = twirp.internalCacheTwirpClient();
    const reserved = await client.CreateCacheEntry({key, version});
    if (!reserved.ok || !reserved.signedUploadUrl) throw new Error('cache reservation failed');
    core.setSecret(reserved.signedUploadUrl);
    await httpClient.saveCache(-1, archivePath, reserved.signedUploadUrl, {
      useAzureSdk: true, archiveSizeBytes: archive.length, uploadConcurrency: 1,
    });
    const finalized = await client.FinalizeCacheEntryUpload({key, version, sizeBytes: String(archive.length)});
    if (!finalized.ok) throw new Error('cache finalization failed');
  } else {
    const reserved = await httpClient.reserveCache(key, [store], {
      compressionMethod, enableCrossOsArchive: false, cacheSize: archive.length,
    });
    const id = reserved.result?.cacheId;
    if (!id) throw new Error('cache reservation failed');
    await httpClient.saveCache(id, archivePath, '', {useAzureSdk: false});
  }
}

async function main() {
  const kind = core.getInput('case', {required: true});
  if (!cases.has(kind)) throw new Error('unknown fixture');
  const workspace = process.env.GITHUB_WORKSPACE;
  const store = path.join(process.env.RUNNER_TEMP, 'stoop', 'store');
  const binary = path.join(workspace, 'target', 'release', 'stoop');
  const output = execFileSync(binary, ['--version'], {encoding: 'utf8'});
  const match = /^stoop\s+(\S+)\s*$/.exec(output);
  if (!match) throw new Error('invalid stoop version');
  const version = match[1].replace(/[^A-Za-z0-9._-]/g, '_');
  const keys = cacheKeys(version, {...process.env, GITHUB_JOB: 'e1_check', STOOP_MATRIX: kind});
  if (kind === 'forged') {
    const id = await cache.saveCache([store], keys.key);
    if (!(id > 0)) throw new Error('proof cache was not saved');
  } else {
    await saveArchive(archiveFor(kind, store, workspace), store, keys.key);
  }
  console.log(`E1 fixture ${kind} saved under the check scope`);
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  let status = 0;
  await main().catch(() => {
    core.setFailed('E1 fixture could not be saved');
    status = 1;
  });
  await exitAfterDrain(status);
}
