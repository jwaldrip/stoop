import * as cache from '@actions/cache';
import * as core from '@actions/core';
import * as utils from '../../node_modules/@actions/cache/lib/internal/cacheUtils.js';
import * as httpClient from '../../node_modules/@actions/cache/lib/internal/cacheHttpClient.js';
import * as twirp from '../../node_modules/@actions/cache/lib/internal/shared/cacheTwirpClient.js';
import {getCacheServiceVersion} from '../../node_modules/@actions/cache/lib/internal/config.js';
import {open} from 'node:fs/promises';

export class CacheUnavailable extends Error {}

export function cacheBackend() {
  return {
    /** Whether the runner offers a cache service at all. */
    available() {
      return cache.isFeatureAvailable();
    },

    /** @param {{key: string, prefix: string}} keys @param {string[]} paths */
    async resolve(keys, paths) {
      if (!cache.isFeatureAvailable()) throw new CacheUnavailable('cache service is unavailable');
      const compressionMethod = await utils.getCompressionMethod();
      const version = getCacheServiceVersion();
      if (version === 'v1') {
        const entry = await httpClient.getCacheEntry([keys.key, keys.prefix], paths,
          {compressionMethod, enableCrossOsArchive: false});
        return entry?.archiveLocation ? {key: entry.cacheKey, location: entry.archiveLocation} : null;
      }
      if (version === 'v2') {
        const client = twirp.internalCacheTwirpClient();
        const entry = await client.GetCacheEntryDownloadURL({key: keys.key, restoreKeys: [keys.prefix],
          version: utils.getCacheVersion(paths, compressionMethod, false)});
        if (!entry.ok) return null;
        if (!entry.signedDownloadUrl) throw new Error('cache entry has no download location');
        core.setSecret(entry.signedDownloadUrl);
        return {key: entry.matchedKey, location: entry.signedDownloadUrl};
      }
      throw new CacheUnavailable(`unsupported cache service ${version}`);
    },

    /** @param {string} location @param {string} file @param {{maxBytes: number, timeoutMs: number, signal?: AbortSignal}} limits */
    async download(location, file, limits) {
      const timeout = AbortSignal.timeout(limits.timeoutMs);
      const signal = limits.signal ? AbortSignal.any([timeout, limits.signal]) : timeout;
      let response;
      try {
        response = await fetch(location, {signal, headers: {'accept-encoding': 'identity'}});
      } catch {
        throw new Error('cache download failed or timed out');
      }
      if (!response.ok || !response.body) throw new Error(`cache download returned HTTP ${response.status}`);
      const declared = response.headers.get('content-length');
      if (declared !== null && (!/^\d+$/.test(declared) || Number(declared) > limits.maxBytes)) {
        await response.body.cancel();
        throw new Error('cache archive exceeds compressed size limit');
      }
      const output = await open(file, 'wx', 0o600);
      let size = 0;
      try {
        for await (const chunk of response.body) {
          size += chunk.byteLength;
          if (size > limits.maxBytes) throw new Error('cache archive exceeds compressed size limit');
          await output.writeFile(chunk);
        }
        if (declared !== null && size !== Number(declared)) throw new Error('incomplete cache download');
      } finally {
        await output.close();
      }
    },

    /** @param {string[]} paths @param {string} key */
    async save(paths, key) {
      const previous = process.env.COPYFILE_DISABLE;
      process.env.COPYFILE_DISABLE = '1';
      try {
        return await cache.saveCache(paths, key);
      } finally {
        if (previous === undefined) delete process.env.COPYFILE_DISABLE;
        else process.env.COPYFILE_DISABLE = previous;
      }
    },
  };
}
