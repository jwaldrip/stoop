import * as core from '@actions/core';
import {mkdtemp, readFile, rename, rm} from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import {cacheBackend, CacheUnavailable} from './lib/cache-backend.js';
import {describe, echo, warn} from './lib/log.js';
import {cacheKeys} from './lib/key.js';
import {install, installShim, runBinary} from './lib/install.js';
import {resolveMode} from './lib/mode.js';
import {resolveRole} from './lib/role.js';
import {saveState} from './lib/state.js';
import {canReadCache, clearStore, fingerprint} from './lib/store.js';
import {ArchiveRefusal, unpack} from './lib/unpack.js';

const COMMAND_TIMEOUT_MS = 30000;
const RESTORE_LIMITS = {timeoutMs: 120000, maxCompressedBytes: 300 * 1024 * 1024};

/** @param {NodeJS.ProcessEnv} env */
async function eventPayload(env) {
  if (!env.GITHUB_EVENT_PATH) return {};
  try {
    return JSON.parse(await readFile(env.GITHUB_EVENT_PATH, 'utf8'));
  } catch {
    return {};
  }
}

/**
 * Runs an operation for at most `timeoutMs`. Its signal aborts once the call settles, so a late
 * download or unpack stops instead of writing after the step has moved on.
 * @template T
 * @param {(signal: AbortSignal) => Promise<T>} operation
 * @param {number} timeoutMs
 * @returns {Promise<T>}
 */
export async function bounded(operation, timeoutMs) {
  const controller = new AbortController();
  let timer;
  try {
    return await Promise.race([
      Promise.resolve().then(() => operation(controller.signal)),
      new Promise((_, reject) => {
        timer = setTimeout(() => reject(new Error('cache operation timed out')), timeoutMs);
      }),
    ]);
  } finally {
    clearTimeout(timer);
    controller.abort();
  }
}

/**
 * A staged store is trusted only when `stoop store verify` accepts it.
 * @returns {Promise<boolean>}
 */
async function verified(file, env, staged) {
  try {
    echo(await runBinary(file, ['store', 'verify', '--store', staged], {env, timeout: COMMAND_TIMEOUT_MS, windowsHide: true}));
    return true;
  } catch (error) {
    echo(error);
    return false;
  }
}

/**
 * Restores the job's store. Resolving, downloading and unpacking share one deadline. The archive is
 * unpacked into a private staging directory, and it moves to the store path only once it is trusted:
 * any record run, or a check run that `stoop store verify` accepts. Every failure leaves the store absent.
 * @returns {Promise<{storeState: string, restoredKey?: string}>}
 */
async function restoreStore({cacheApi, coreApi, env, keys, store, base, role, file, limits, unpackArchive = unpack}) {
  let work;
  let restoredKey;
  try {
    await clearStore(store);
    work = await mkdtemp(path.join(base, 'restore-'));
    const archive = path.join(work, 'cache');
    const staged = path.join(work, 'store');
    const entry = await bounded(async (signal) => {
      const found = await cacheApi.resolve(keys, [store]);
      signal.throwIfAborted();
      if (!found) return null;
      restoredKey = found.key;
      await cacheApi.download(found.location, archive, {
        maxBytes: limits.maxCompressedBytes, timeoutMs: limits.timeoutMs, signal,
      });
      signal.throwIfAborted();
      await unpackArchive(archive, staged, store, env.GITHUB_WORKSPACE ?? process.cwd(), {...limits, signal});
      return found;
    }, limits.timeoutMs);
    if (!entry) return {storeState: 'cold'};
    if (role !== 'record' && !(await verified(file, env, staged))) return {storeState: 'untrusted', restoredKey};
    await rename(staged, store);
    return {storeState: role === 'record' ? 'restored' : 'verified', restoredKey};
  } catch (error) {
    await clearStore(store);
    if (error instanceof ArchiveRefusal) {
      console.log(`stoop: store archive refused: ${error.message}`);
      return {storeState: 'untrusted', restoredKey};
    }
    if (error instanceof CacheUnavailable) {
      console.log(`stoop: cache unavailable: ${error.message}`);
      return {storeState: 'none'};
    }
    warn(coreApi, `cache restore failed: ${describe(error)}`);
    return {storeState: 'cold'};
  } finally {
    if (work) {
      try {
        await rm(work, {recursive: true, force: true});
      } catch (error) {
        warn(coreApi, `cache staging cleanup failed: ${describe(error)}`);
      }
    }
  }
}

/** Exports the store, the switches, and the store state for the later steps of this job. */
function exportEnvironment(coreApi, env, state) {
  const set = (name, value) => {
    env[name] = value;
    coreApi.exportVariable(name, value);
  };
  set('STOOP_STORE', state.store);
  set('STOOP_LEARN_VOLATILE', '0');
  if (state.role === 'check') set('STOOP_NO_RECORD', '1');
  if (state.mode === 'shadow') set('STOOP_SHADOW', '1');
  if (state.mode === 'off') set('STOOP_OFF', '1');
  if (state.full) set('STOOP_FULL', '1');
  if (state.role === 'record' && state.mode !== 'off' && !state.shim) set('STOOP_DROP_ON_FAILURE', '1');
  set('STOOP_STORE_STATE', state.storeState);
}

/**
 * Installs stoop, restores the store, and records what the post step needs. An installation or
 * fingerprint failure falls back to the shim, preserving the installed version's cache scope.
 * @param {{env: NodeJS.ProcessEnv, coreApi: any, cacheApi: any, actionDir: string, inputMode: string,
 *          binary: string, manifest?: object, payload?: object, testBaseUrl?: string, limits?: object,
 *          unpackArchive?: Function}} options
 */
export async function setup(options) {
  const {env, coreApi, cacheApi, actionDir, inputMode, binary} = options;
  const base = path.join(env.RUNNER_TEMP || os.tmpdir(), 'stoop');
  const binDir = path.join(base, 'bin');
  const store = path.join(base, 'store');
  const resolved = resolveMode(inputMode, env.GITHUB_JOB ?? '');
  if (resolved.warning) warn(coreApi, resolved.warning);
  const role = resolveRole(env, options.payload ?? (await eventPayload(env)));
  const common = {mode: resolved.mode, ...role, base, binDir, store, storeState: 'none', fingerprint: ''};
  let state;
  try {
    const installed = await install({env, actionDir, binDir, binary, mode: resolved.mode,
      manifest: options.manifest, testBaseUrl: options.testBaseUrl});
    if (installed.shim && resolved.mode !== 'off') {
      const label = installed.version ? ` ${installed.version}` : '';
      warn(coreApi, `stoop${label} not installed: ${installed.reason}; commands run without stoop`);
    }
    const keys = cacheKeys(installed.version ?? 'unreleased', env);
    state = {...common, ...installed, ...keys};
    if (!installed.shim && resolved.mode !== 'off' && canReadCache(env.ACTIONS_CACHE_MODE)) {
      Object.assign(state, await restoreStore({cacheApi, coreApi, env, keys, store, base, role: role.role,
        file: installed.file, limits: {...RESTORE_LIMITS, ...options.limits}, unpackArchive: options.unpackArchive}));
    }
    state.fingerprint = await fingerprint(store);
  } catch (error) {
    warn(coreApi, `stoop not installed: ${describe(error)}; commands run without stoop`);
    const version = state?.version ?? null;
    const target = state?.target ?? 'unknown';
    const file = await installShim(actionDir, binDir, env.RUNNER_OS === 'Windows');
    state = {...common, shim: true, file, reason: describe(error), version, target,
      ...cacheKeys(version ?? 'unreleased', env)};
  }
  coreApi.addPath(binDir);
  exportEnvironment(coreApi, env, state);
  saveState(coreApi, state);
  console.log(`stoop: ${state.version ?? 'unreleased'} (${state.target}), mode ${state.mode}, ${state.role} role, store ${state.storeState}${state.restoredKey ? ` from ${state.restoredKey}` : ''}`);
  return state;
}

if (typeof require !== 'undefined' && require.main === module) {
  setup({env: process.env, coreApi: core, cacheApi: cacheBackend(), actionDir: path.resolve(__dirname, '..'),
    inputMode: core.getInput('mode'), binary: core.getInput('binary')}).catch((error) => {
    warn(core, `stoop not installed: ${describe(error)}; commands run without stoop`);
  });
}
