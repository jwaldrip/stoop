import {createHash} from 'node:crypto';
import {lstat, readdir, rm} from 'node:fs/promises';
import path from 'node:path';
import contract from '../../shared/metrics-exclusion.json' with {type: 'json'};

/** @param {string} relative @param {string} kind */
export function isLocalMetricsDirectory(relative, kind) {
  return kind === 'directory' && relative === contract.directory;
}

/** The fixed patterns are also the cache-version input on restore. */
export function cachePaths(store) {
  const escaped = store.replace(/\\/g, process.platform === 'win32' ? '\\' : '\\\\')
    .replace(/\[/g, '[[]').replace(/\?/g, '[?]').replace(/\*/g, '[*]');
  const exclusion = isLocalMetricsDirectory(contract.directory, 'directory')
    ? `!${path.join(escaped, contract.directory)}${path.sep}`
    : '';
  return exclusion ? [path.join(escaped, '*'), exclusion] : [path.join(escaped, '*')];
}

/** A symlink must never be hidden by the directory-only archive pattern. */
export async function validateCacheMetrics(store) {
  try {
    const entry = await lstat(path.join(store, contract.directory));
    if (entry.isSymbolicLink()) throw new Error('metrics entry is a symlink');
  } catch (error) {
    if (error.code !== 'ENOENT') throw error;
  }
}

/** Archive members below metrics imply a real parent directory. */
export function isLocalMetricsMember(relative, isDirectory) {
  const parts = relative.split('/');
  return isLocalMetricsDirectory(parts[0], parts.length > 1 || isDirectory ? 'directory' : 'file');
}

/** Check the whole store, including local-only metrics, without following links. */
export async function exceedsStoreSize(store, limit) {
  try {
    if (!(await lstat(store)).isDirectory()) throw new Error('store is not a directory');
  } catch (error) {
    if (error.code === 'ENOENT') return false;
    throw error;
  }
  let total = 0;
  const directories = [store];
  while (directories.length) {
    const directory = directories.pop();
    for (const entry of await readdir(directory)) {
      const name = path.join(directory, entry);
      const info = await lstat(name);
      if (info.isDirectory()) {
        directories.push(name);
      } else {
        total += info.size;
        if (total > limit) return true;
        if (!info.isFile()) throw new Error('store contains an unsupported entry');
      }
    }
  }
  return false;
}

/** @param {string} store */
export async function fingerprint(store) {
  const files = [];
  async function visit(dir, relative) {
    let entries;
    try {
      entries = await readdir(dir, {withFileTypes: true});
    } catch (error) {
      if (error.code === 'ENOENT') return;
      throw error;
    }
    for (const entry of entries) {
      const rel = relative ? `${relative}/${entry.name}` : entry.name;
      if (isLocalMetricsDirectory(rel, entry.isDirectory() ? 'directory' : 'other')) continue;
      if (rel === 'attest-v1.json') continue;
      const name = path.join(dir, entry.name);
      if (entry.isDirectory()) {
        await visit(name, rel);
      } else {
        const info = await lstat(name);
        files.push([rel, info.size, info.mtimeMs]);
      }
    }
  }
  await visit(store, '');
  files.sort((a, b) => a[0] < b[0] ? -1 : a[0] > b[0] ? 1 : 0);
  return createHash('sha256').update(JSON.stringify(files)).digest('hex');
}

/** @param {string} store */
export async function clearStore(store) {
  await rm(store, {recursive: true, force: true});
}

/** @param {string | undefined} mode */
export function canReadCache(mode) {
  const normalized = (mode ?? '').trim().toLowerCase();
  return normalized !== 'write-only' && normalized !== 'none';
}

/** @param {string | undefined} mode */
export function canWriteCache(mode) {
  const normalized = (mode ?? '').trim().toLowerCase();
  return normalized !== 'read' && normalized !== 'none';
}
