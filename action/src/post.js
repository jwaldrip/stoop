import * as core from '@actions/core';
import {access, mkdir, rm, writeFile} from 'node:fs/promises';
import path from 'node:path';
import {cacheBackend} from './lib/cache-backend.js';
import {exitAfterDrain} from './lib/exit.js';
import {validScope} from './lib/key.js';
import {describe, echo, safe, warn} from './lib/log.js';
import {childEnv} from './lib/child-env.js';
import {runBinary} from './lib/install.js';
import {loadState} from './lib/state.js';
import {cachePaths, canWriteCache, clearStore, exceedsStoreSize, fingerprint, validateCacheMetrics} from './lib/store.js';

const COMMAND_TIMEOUT_MS = 30000;
const SAVE_TIMEOUT_MS = 300000;
const MAX_STORE_MIB = 256;
const MAX_STORE_BYTES = MAX_STORE_MIB * 1024 * 1024;

async function saveBounded(cacheApi, paths, key, coreApi, timeoutMs) {
  let timer;
  const operation = Promise.resolve().then(() => cacheApi.save(paths, key));
  try {
    const timeout = Symbol('save timed out');
    const saved = await Promise.race([
      operation,
      new Promise((resolve) => { timer = setTimeout(() => resolve(timeout), timeoutMs); }),
    ]);
    if (saved === timeout) {
      warn(coreApi, 'store save timed out after 300 s; not saved');
      return false;
    }
    if (typeof saved !== 'number' || !Number.isFinite(saved) || saved <= 0) {
      warn(coreApi, 'store save returned no positive id; not saved');
      return false;
    }
    return true;
  } finally {
    clearTimeout(timer);
  }
}

/**
 * Runs a stoop command and echoes its output. The child gets no runner credentials unless the
 * caller passes `oidc: true` for the one command that mints a token.
 */
async function run(file, args, env, {oidc = false} = {}) {
  try {
    const result = await runBinary(file, args, {env: childEnv(env, {oidc}), timeout: COMMAND_TIMEOUT_MS, windowsHide: true, maxBuffer: 4 * 1024 * 1024});
    echo(result);
    return result.stdout;
  } catch (error) {
    echo(error);
    throw error;
  }
}

/** Runs one post-step action. A failure is a warning, so the post step still exits 0. */
async function attempt(coreApi, label, action) {
  try {
    await action();
  } catch (error) {
    warn(coreApi, `stoop ${label} failed: ${describe(error)}`);
  }
}

async function exists(file) {
  try {
    await access(file);
    return true;
  } catch {
    return false;
  }
}

async function summarize(state, env, coreApi) {
  const output = await run(state.file, ['summary'], env);
  const line = output.split(/\r?\n/).find((text) => text.startsWith('stoop: totals '));
  if (!line) throw new Error('summary printed no totals');
  const totals = JSON.parse(line.slice('stoop: totals '.length));
  if (state.role === 'record' && Number.isSafeInteger(totals.failed) && totals.failed > 0) {
    coreApi.notice(`${totals.failed} commands failed on this record run. Re-running the failed jobs runs them without the tracer and records nothing.`, {title: 'stoop'});
  }
}

async function resetStore(store) {
  await clearStore(store);
  await mkdir(store, {recursive: true});
  await writeFile(path.join(store, '.gitignore'), '*\n', {flag: 'wx'});
}

async function saveStore(state, env, coreApi, cacheApi, timeoutMs) {
  await validateCacheMetrics(state.store);
  const resetIfOversized = async () => {
    if (!(await exceedsStoreSize(state.store, MAX_STORE_BYTES))) return false;
    await resetStore(state.store);
    warn(coreApi, `store exceeds ${MAX_STORE_MIB}M after pruning; replacing it with an empty store`);
    return true;
  };
  const oversized = await resetIfOversized();
  if (!oversized && (await fingerprint(state.store)) === state.fingerprint) {
    console.log('stoop: store unchanged; not saved');
    return;
  }
  if (!canWriteCache(env.ACTIONS_CACHE_MODE)) {
    console.log('stoop: cache is read-only for this job; not saved');
    return;
  }
  if (!oversized) {
    await rm(path.join(state.store, 'attest-v1.json'), {force: true});
    if (env.ACTIONS_ID_TOKEN_REQUEST_URL) {
      await attempt(coreApi, 'attest', () => run(state.file, ['store', 'attest', '--scope', state.scope], env, {oidc: true}));
    }
    await resetIfOversized();
  }
  await mkdir(state.store, {recursive: true});
  if (await saveBounded(cacheApi, cachePaths(state.store), state.key, coreApi, timeoutMs)) {
    console.log(`stoop: saved ${safe(state.store)} as ${safe(state.key)}`);
  }
}

/** A failed record-role shim run replaces this job's cached store with an empty one. */
async function finishShim(state, env, coreApi, cacheApi, timeoutMs) {
  console.log(`stoop: not installed (${safe(state.reason)})`);
  if (state.role !== 'record' || !canWriteCache(env.ACTIONS_CACHE_MODE)) return;
  if (!(await exists(path.join(state.base, 'shim-failed')))) return;
  await attempt(coreApi, 'save', async () => {
    await resetStore(state.store);
    if (await saveBounded(cacheApi, cachePaths(state.store), state.key, coreApi, timeoutMs)) {
      console.log(`stoop: saved ${safe(state.store)} as ${safe(state.key)}`);
    }
  });
}

/**
 * Summarizes the job, prunes and attests the store in record runs, and saves it when it changed.
 * It never throws: each failure is a warning.
 * @param {{env: NodeJS.ProcessEnv, coreApi: any, cacheApi: any, state?: object}} options
 */
export async function finish(options) {
  const {env, coreApi, cacheApi, saveTimeoutMs = SAVE_TIMEOUT_MS} = options;
  try {
    const state = options.state ?? loadState(coreApi);
    if (!state) {
      warn(coreApi, 'setup saved no state; the post step has nothing to report');
      return;
    }
    if (state.mode === 'off') {
      console.log('stoop: off for this job');
      return;
    }
    if (!validScope(state.scope)) {
      console.log('stoop: store not trusted: invalid cache scope');
      return;
    }
    if (state.shim) {
      await finishShim(state, env, coreApi, cacheApi, saveTimeoutMs);
      return;
    }
    await attempt(coreApi, 'summary', () => summarize(state, env, coreApi));
    if (state.role !== 'record') return;
    await attempt(coreApi, 'prune', () => run(state.file, ['prune', '--local', '--max-age', '7d', '--max-size', `${MAX_STORE_MIB}M`], env));
    await attempt(coreApi, 'prune outputs', () => run(state.file, ['prune', '--outputs'], env));
    await attempt(coreApi, 'save', () => saveStore(state, env, coreApi, cacheApi, saveTimeoutMs));
  } catch (error) {
    warn(coreApi, `stoop post failed: ${describe(error)}`);
  }
}

export function runPost(options) {
  return finish(options)
    .catch((error) => warn(options.coreApi, `stoop post failed: ${describe(error)}`))
    .finally(() => exitAfterDrain(0));
}

if (typeof require !== 'undefined' && require.main === module) {
  runPost({env: process.env, coreApi: core, cacheApi: cacheBackend()});
}
