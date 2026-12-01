import {createHash} from 'node:crypto';
import {lstat, readdir, rm} from 'node:fs/promises';
import path from 'node:path';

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
