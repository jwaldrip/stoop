import * as core from '@actions/core';
import {renameSync} from 'node:fs';
import {access, chmod, lstat, mkdir, mkdtemp, readFile, rm} from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import {cacheBackend, CacheUnavailable} from './lib/cache-backend.js';
import {childEnv} from './lib/child-env.js';
import {exitAfterDrain} from './lib/exit.js';
import {describe, echo, safe, warn} from './lib/log.js';
import {cacheKeys, matchesCacheKey, validScope} from './lib/key.js';
import {install, installShim, runBinary} from './lib/install.js';
import {resolveMode} from './lib/mode.js';
import {ownRun} from './lib/own-run.js';
import {resolveRole} from './lib/role.js';
import {
  fetchShared, mayPublish, mayPublishPass, proofsDigest, relayName, resolveShare, retentionDays,
} from './lib/relay-artifacts.js';
import {shareBackend} from './lib/relay-client.js';
import {saveState} from './lib/state.js';
import {startRelay, stopRelay} from './lib/relay-launch.js';
import {cachePaths, canReadCache, canWriteCache, clearStore, fingerprint} from './lib/store.js';
import {ArchiveRefusal, unpack} from './lib/unpack.js';

const COMMAND_TIMEOUT_MS = 30000;
const RESTORE_LIMITS = {timeoutMs: 120000, maxCompressedBytes: 300 * 1024 * 1024};

/**
 * Runs an operation for at most `timeoutMs`. Its signal aborts once the call settles, so a late
 * download or unpack stops instead of writing after the step has moved on.
 * @template T
 * @param {(signal: AbortSignal) => Promise<T>} operation
 * @param {number} timeoutMs
 * @returns {Promise<T>}
 */
export async function bounded(operation, timeoutMs, onTimeout = () => true) {
  const controller = new AbortController();
  let timer;
  try {
    return await Promise.race([
      Promise.resolve().then(() => operation(controller.signal)),
      new Promise((_, reject) => {
        timer = setTimeout(() => {
          if (!onTimeout()) return;
          reject(new Error('cache operation timed out'));
          controller.abort();
        }, timeoutMs);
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
async function verified(file, env, staged, scope, signal) {
  try {
    const output = await runBinary(file, ['store', 'verify', '--store', staged, '--scope', scope],
      {env: childEnv(env), signal, timeout: COMMAND_TIMEOUT_MS, windowsHide: true});
    signal.throwIfAborted();
    echo(output);
    return true;
  } catch (error) {
    signal.throwIfAborted();
    echo(error);
    return false;
  }
}

/**
 * Restore under one deadline. Publication and the deadline compete on one state; the final rename
 * and transition to published run synchronously, so an abandoned store cannot appear afterwards.
 */
async function restoreStore({cacheApi, coreApi, env, keys, store, base, role, file, limits, unpackArchive = unpack, beforePublish = async () => {}}) {
  let work;
  let restoredKey;
  let status = 'pending';
  let timedOut = false;
  const check = (signal) => {
    if (status === 'abandoned') throw new Error('cache operation abandoned');
    signal.throwIfAborted();
  };
  try {
    const result = await bounded(async (signal) => {
      check(signal);
      await clearStore(store);
      check(signal);
      const created = await mkdtemp(path.join(base, 'restore-'));
      if (status === 'abandoned') {
        await rm(created, {recursive: true, force: true});
        check(signal);
      }
      work = created;
      check(signal);
      const archive = path.join(work, 'cache');
      const staged = path.join(work, 'store');
      let found = await cacheApi.resolve(keys, cachePaths(store));
      check(signal);
      if (!found) {
        found = await cacheApi.resolve(keys, [store]);
        check(signal);
      }
      if (!found || !matchesCacheKey(keys.prefix, found.key)) return {storeState: 'cold'};
      restoredKey = found.key;
      await cacheApi.download(found.location, archive, {
        maxBytes: limits.maxCompressedBytes, timeoutMs: limits.timeoutMs, signal,
      });
      check(signal);
      await unpackArchive(archive, staged, store, env.GITHUB_WORKSPACE ?? process.cwd(), {...limits, signal});
      check(signal);
      // An attested store must verify, whoever made it. An unattested one is used only by a job that
      // cannot attest itself, as before; a job that cannot write the cache always verifies.
      const attested = await access(path.join(staged, 'attest-v1.json')).then(() => true, () => false);
      check(signal);
      if ((role !== 'record' || env.ACTIONS_ID_TOKEN_REQUEST_URL !== undefined || attested)
        && !(await verified(file, env, staged, keys.scope, signal))) {
        check(signal);
        return {storeState: role === 'record' ? 'cold' : 'untrusted', restoredKey};
      }
      await beforePublish(staged);
      if (status !== 'pending') throw new Error('cache operation abandoned');
      try {
        renameSync(staged, store);
        status = 'published';
      } catch (error) {
        status = 'abandoned';
        throw error;
      }
      return {storeState: role === 'record' ? 'restored' : 'verified', restoredKey};
    }, limits.timeoutMs, () => {
      if (status !== 'pending') return false;
      status = 'abandoned';
      timedOut = true;
      return true;
    });
    return result;
  } catch (error) {
    await clearStore(store);
    if (timedOut) {
      console.log('stoop: store restore timed out after 120 s; running without a store');
      return {storeState: 'cold'};
    }
    if (error instanceof ArchiveRefusal) {
      console.log(`stoop: store archive refused: ${safe(error.message)}`);
      return {storeState: 'untrusted', restoredKey};
    }
    if (error instanceof CacheUnavailable) {
      console.log(`stoop: cache unavailable: ${safe(error.message)}`);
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

/**
 * Checks whether a custom binary supports per-command peer packing via `--help`.
 * Regular matching releases always support it.
 */
async function supportsPeerPack(file, env) {
  try {
    const {stdout} = await runBinary(file, ['--help'], {
      env: childEnv(env), timeout: COMMAND_TIMEOUT_MS, windowsHide: true,
    });
    return typeof stdout === 'string' && stdout.includes('store pack --key KEY --proof DIGEST');
  } catch {
    return false;
  }
}

/**
 * Starts the outputs relay: the process that holds the cache credentials and serves output bundles
 * (and, when enabled and capable, peer pass requests) to the stoop CLI. A job that cannot read
 * the cache, or whose runner has no cache service (without peer permission), or any failure to start,
 * gets no relay and runs as before; the CLI treats a missing relay as a miss.
 * @returns {Promise<{pid: number, socket: string, dir: string} | undefined>}
 */
async function outputsRelay({options, env, cacheApi, actionDir, base, peer, token}) {
  if (!options.outputsRelay || env.RUNNER_OS === 'Windows' || !canReadCache(env.ACTIONS_CACHE_MODE)) return undefined;
  const cacheReady = !cacheApi.available || cacheApi.available();
  if (!cacheReady && !peer?.enabled) return undefined;
  const script = options.relayScript ?? path.join(actionDir, 'dist', 'relay.cjs');
  const started = await (options.startRelay ?? startRelay)({
    env, base, script, workspace: env.GITHUB_WORKSPACE ?? process.cwd(),
    token, cacheEnabled: cacheReady, peer,
  });
  if ('reason' in started) {
    console.log(`stoop: no outputs relay (${safe(started.reason)}); outputs come only from the outputs store`);
    return undefined;
  }
  console.log(`stoop: outputs relay ready (${safe(path.basename(started.dir))})`);
  return started;
}

/**
 * Output bundles travel as their own cache entries, so the outputs store lives beside the proof
 * store and not inside it: otherwise every bundle would also ride in the 256 MiB proof entry. A job
 * that names its own outputs store keeps it and publishes nothing, and so does a job that can
 * neither read nor write the cache.
 * @returns {Promise<{store: string} | undefined>}
 */
async function outputsStore({options, env, cacheApi, base}) {
  if (!options.outputsPublish || env.RUNNER_OS === 'Windows' || env.STOOP_OUTPUTS_STORE) return undefined;
  if (!canReadCache(env.ACTIONS_CACHE_MODE) && !canWriteCache(env.ACTIONS_CACHE_MODE)) return undefined;
  if (cacheApi.available && !cacheApi.available()) return undefined;
  const store = path.join(base, 'outputs');
  await rm(store, {recursive: true, force: true});
  return {store};
}

/** The event payload GitHub wrote for this run, or nothing when it cannot be read. */
async function eventPayload(env) {
  try {
    return JSON.parse(await readFile(env.GITHUB_EVENT_PATH, 'utf8'));
  } catch {
    return undefined;
  }
}

function validManagedKey(key) {
  if (typeof key !== 'string' || !/^stoopsk1_[A-Za-z0-9_-]{43}$/.test(key)) return false;
  const encoded = key.slice(9);
  const bytes = Buffer.from(encoded, 'base64url');
  return bytes.length === 32 && bytes.toString('base64url') === encoded;
}

/**
 * Takes the proofs other refs shared into the store, and records what the post step needs to share
 * this job's. Every failure is a line in the log and nothing more: the job runs as it would without.
 * @returns {Promise<{on: boolean, merged?: number, name?: string, baseline?: string, publish?: boolean}>}
 */
async function shareProofs({options, env, installed, keys, store, base, role, payload, share, legacyMinSeconds}) {
  // Logs and output bundles, which a proof needs to skip, are Unix-only.
  if (!share.on || env.RUNNER_OS === 'Windows') return {on: false};
  const name = relayName(installed.version ?? 'unreleased', env, keys.scope);
  const api = options.shareApi ?? shareBackend();
  const stoop = async (args) => (await runBinary(installed.file, args, {env: childEnv(env), timeout: COMMAND_TIMEOUT_MS, windowsHide: true})).stdout;
  const verify = async (directory) => {
    const attested = await access(path.join(directory, 'attest-v1.json')).then(() => true, () => false);
    if (role === 'record' && env.ACTIONS_ID_TOKEN_REQUEST_URL === undefined && !attested) return true;
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), COMMAND_TIMEOUT_MS);
    try {
      return await verified(installed.file, env, directory, keys.scope, controller.signal);
    } finally {
      clearTimeout(timer);
    }
  };
  const fetched = await fetchShared({api, env, token: options.inputToken || env.GITHUB_TOKEN, name, store, base,
    scope: keys.scope, file: installed.file, restoredKey: options.restoredKey, prefix: keys.prefix,
    run: stoop, verify, limits: options.relayLimits});
  let baseline;
  try {
    const into = path.join(base, 'relay-baseline');
    await rm(into, {recursive: true, force: true});
    const packArgs = ['store', 'pack', '--store', store, '--into', into];
    if (legacyMinSeconds) packArgs.push('--min-seconds', '0');
    await stoop(packArgs);
    baseline = await proofsDigest(into);
    await rm(into, {recursive: true, force: true});
  } catch {
    baseline = undefined;
  }
  return {on: true, merged: fetched.merged, name, baseline, publish: mayPublish(env, payload), legacy: legacyMinSeconds};
}

// Preserve numeric lexemes, including integers beyond JavaScript's exact number range.
function matrixIdentity(raw) {
  const value = JSON.parse(raw);
  if (value === null || (typeof value === 'string' && !value.trim()) ||
      (Array.isArray(value) && value.length === 0) ||
      (typeof value === 'object' && !Array.isArray(value) && Object.keys(value).length === 0)) {
    throw new Error('empty matrix identity');
  }
  const pending = [value];
  while (pending.length) {
    const item = pending.pop();
    if (typeof item === 'number' && !Number.isFinite(item)) throw new Error('invalid matrix number');
    if (item && typeof item === 'object') pending.push(...Object.values(item));
  }
  let compact = '';
  let quoted = false;
  let escaped = false;
  for (const char of raw) {
    if (quoted) {
      compact += char;
      if (escaped) escaped = false;
      else if (char === '\\') escaped = true;
      else if (char === '"') quoted = false;
    } else if (char === '"') {
      quoted = true;
      compact += char;
    } else if (!/[\x20\t\r\n]/.test(char)) {
      compact += char;
    }
  }
  return compact;
}

function identityNames(raw) {
  const names = raw.split('\n').map((name) => name.trim()).filter(Boolean);
  if (!names.length || names.some((name) => !/^[A-Za-z_][A-Za-z0-9_]*$/.test(name) ||
      /^(?:CI$|CI_|GITHUB_|ACTIONS_|RUNNER_|NSC_|NAMESPACE_|STOOP_)/i.test(name))) {
    throw new Error('invalid identity names');
  }
  return [...new Set(names)].sort().join('\n');
}

async function exists(file) {
  return access(file).then(() => true, () => false);
}

/** Creates a directory only this job's user can read, refusing one somebody else made. */
async function privateDirectory(directory, supported) {
  await mkdir(directory, {mode: 0o700}).catch((error) => {
    if (error.code !== 'EEXIST') throw error;
  });
  if (!supported) return;
  const stat = await lstat(directory);
  if (!stat.isDirectory() || stat.isSymbolicLink() || stat.uid !== process.getuid()) {
    throw new Error('stoop managed directory is not owned by the runner');
  }
  await chmod(directory, 0o700);
}

/**
 * Starts the relay to the hosted pass service. A job with no key is admitted when the service
 * holds its project's key, and otherwise the relay says why in one line and starts nothing.
 * Nothing here fails the step. `--managed` is the hosted default by the name every released
 * binary understands.
 * @returns {Promise<boolean>} whether a relay is listening
 */
async function startHosted({file, env, key, base}) {
  const options = {timeout: COMMAND_TIMEOUT_MS, windowsHide: true, maxBuffer: 4 * 1024 * 1024};
  try {
    echo(await runBinary(file, ['relay', 'start', '--managed'], {
      ...options, env: {...childEnv(env, {oidc: true}), ...(key ? {STOOP_SECRET_KEY: key} : {})},
    }));
    if (await exists(path.join(base, 'relay.sock'))) return true;
  } catch (error) {
    // A binary that needs a key to start says so here; without one there is nothing to report.
    if (key) echo(error);
  }
  try {
    await runBinary(file, ['relay', 'stop'], {...options, env: childEnv(env)});
  } catch {}
  return false;
}

/** Exports the store, the switches, and the store state for the later steps of this job. */
function exportEnvironment(coreApi, env, state) {
  const set = (name, value) => {
    env[name] = value;
    coreApi.exportVariable(name, value);
  };
  if (state.managed) {
    const on = state.managedStarted || state.relayShared;
    set('STOOP_OUTPUTS_RELAY', '');
    set('STOOP_PEER_RELAY', '');
    // A job that shares through git keeps it beside the hosted service.
    set('STOOP_PASS_SEALED', state.gitSync ? '' : '1');
    set('STOOP_PASS_MODE', on ? 'on' : 'off');
    set('STOOP_PASS', on ? path.join(state.base, 'relay.sock') : '');
    // `stoop run` leaves the wait for its publications to the post step.
    set('STOOP_PASS_FINALIZER', on ? '1' : '');
  } else if (state.passOff) {
    // Later steps must not start a relay of their own after this step decided against one.
    set('STOOP_PASS_MODE', 'off');
  }
  set('STOOP_STORE', state.store);
  set('STOOP_SCOPE', state.scope);
  set('STOOP_LOOKUP_TIMEOUT', `${state.lookupTimeout}s`);
  set('STOOP_LEARN_VOLATILE', '0');
  if (state.role === 'check') set('STOOP_NO_RECORD', '1');
  if (state.mode === 'off') set('STOOP_OFF', '1');
  if (state.outputs) set('STOOP_OUTPUTS_STORE', state.outputs.store);
  if (state.relay) set('STOOP_OUTPUTS_RELAY', state.relay.socket);
  if (state.peerRelay) set('STOOP_PEER_RELAY', '1');
  if (state.matrix !== undefined) set('STOOP_MATRIX', state.matrix);
  if (state.identityEnv !== undefined) set('STOOP_IDENTITY_ENV', state.identityEnv);
  set('STOOP_STORE_STATE', state.storeState);
}

/**
 * Installs stoop, restores the store, and records what the post step needs. An installation or
 * fingerprint failure falls back to the shim, preserving the installed version's cache scope.
 * @param {{env: NodeJS.ProcessEnv, coreApi: any, cacheApi: any, actionDir: string, inputMode: string,
 *          inputScope: string, inputLookupTimeout?: string, inputDtrace?: string, binary: string,
 *          manifest?: object, testBaseUrl?: string, limits?: object, outputsRelay?: boolean, outputsPublish?: boolean,
 *          startRelay?: Function, relayScript?: string, unpackArchive?: Function,
 *          inputSharedPasses?: string, inputToken?: string}} options
 */
export async function setup(options) {
  const {env, coreApi, cacheApi, actionDir, inputMode, binary} = options;
  if (options.inputPlanProtectedFromGit === '1') {
    env.STOOP_PLAN_PROTECTED_FROM_GIT = '1';
    coreApi.exportVariable('STOOP_PLAN_PROTECTED_FROM_GIT', '1');
  }
  const managed = options.inputSharedPasses === 'managed';
  // An unset secret reaches the step as an empty variable.
  const key = env.STOOP_SECRET_KEY?.trim() ? env.STOOP_SECRET_KEY : undefined;
  delete env.STOOP_SECRET_KEY;
  // A job that already says how it shares is left alone.
  const passOff = !env.STOOP_PASS_MODE && !env.STOOP_PASS_URL;
  if (options.inputSharedPasses && !managed) {
    const error = new Error('shared-passes must be empty or managed');
    error.managedConfiguration = true;
    throw error;
  }
  if (managed) {
    // Inherited wiring must never redirect this job's private outputs or proofs.
    for (const name of ['STOOP_OUTPUTS_RELAY', 'STOOP_OUTPUTS_STORE', 'STOOP_PEER_RELAY',
      'STOOP_PASS', 'STOOP_PASS_MODE', 'STOOP_PASS_SEALED', 'STOOP_PASS_TOKEN', 'STOOP_PASS_ENV']) delete env[name];
  }
  const supported = env.RUNNER_OS !== 'Windows' && process.platform !== 'win32';
  const base = path.join(env.RUNNER_TEMP || os.tmpdir(), 'stoop');
  const managedDir = path.join(base, 'managed');
  const binDir = path.join(managed ? managedDir : base, 'bin');
  const store = path.join(managed ? managedDir : base, 'store');
  if (!managed && env.STOOP_OUTPUTS_STORE) {
    const relative = path.relative(managedDir, path.resolve(env.STOOP_OUTPUTS_STORE));
    if (relative === '' || (!relative.startsWith(`..${path.sep}`) && relative !== '..' && !path.isAbsolute(relative))) {
      delete env.STOOP_OUTPUTS_STORE;
      coreApi.exportVariable('STOOP_OUTPUTS_STORE', '');
    }
  }
  if (managed) {
    // Publish the fail-closed settings before installation or any other operation can fail.
    for (const [name, value] of Object.entries({
      STOOP_STORE: store, STOOP_OUTPUTS_STORE: path.join(managedDir, 'outputs'),
      STOOP_OUTPUTS_RELAY: '', STOOP_PEER_RELAY: '', STOOP_PASS: '',
      STOOP_PASS_MODE: 'off', STOOP_PASS_SEALED: '1', STOOP_PASS_TOKEN: '', STOOP_PASS_ENV: '',
    })) {
      env[name] = value;
      coreApi.exportVariable(name, value);
    }
  }
  const scope = options.inputScope || env.GITHUB_JOB || '';
  const resolved = resolveMode(inputMode, scope);
  if (resolved.warning) warn(coreApi, resolved.warning);
  let matrix, identityEnv;
  try {
    if (options.inputMatrix !== undefined && options.inputMatrix !== '') matrix = matrixIdentity(options.inputMatrix);
    if (options.inputIdentityEnv !== undefined && options.inputIdentityEnv !== '') identityEnv = identityNames(options.inputIdentityEnv);
  } catch {
    // Invalid identities must never reuse an unpartitioned proof, even if an old value was present.
    warn(coreApi, 'invalid matrix or identity-env input; stoop is off for this job');
    resolved.mode = 'off';
    matrix = undefined;
    identityEnv = undefined;
  }
  const lookupTimeout = options.inputLookupTimeout || '300';
  if (options.inputDtrace && options.inputDtrace !== 'off') {
    coreApi.notice('stoop: the dtrace input is ignored');
  }
  if (!/^\d+$/.test(lookupTimeout) || Number(lookupTimeout) < 1 || Number(lookupTimeout) > 300) {
    warn(coreApi, 'invalid lookup-timeout: expected an integer from 1 to 300; stoop is off for this job');
    resolved.mode = 'off';
  }
  const active = managed && supported && resolved.mode !== 'off';
  let payload = active ? (options.payload ?? await eventPayload(env)) : undefined;
  const trusted = active && ownRun(env, payload);
  if (trusted && key && !validManagedKey(key)) {
    const error = new Error('shared-passes: managed needs a valid STOOP_SECRET_KEY, or none at all');
    error.managedConfiguration = true;
    throw error;
  }
  const role = resolveRole(env);
  if (trusted) role.role = 'record';
  const common = {mode: resolved.mode, ...role, base, binDir, store, storeState: 'none', fingerprint: '',
    managed, managedStarted: false, relayShared: false, passOff, gitSync: false,
    matrix, identityEnv, postOutputsStore: env.STOOP_OUTPUTS_STORE || '',
    lookupTimeout: /^\d+$/.test(lookupTimeout) && Number(lookupTimeout) >= 1 && Number(lookupTimeout) <= 300 ? lookupTimeout : '300'};
  if (env.RUNNER_OS !== 'Windows' && process.platform !== 'win32') {
    await mkdir(base, {mode: 0o700}).catch((error) => {
      if (error.code !== 'EEXIST') throw error;
    });
    const stat = await lstat(base);
    if (!stat.isDirectory() || stat.isSymbolicLink() || stat.uid !== process.getuid()) {
      throw new Error('stoop temporary directory is not owned by the runner');
    }
    await chmod(base, 0o700);
    if (env.STOOP_REPORT === undefined && !env.DO_NOT_TRACK && resolved.mode !== 'off' &&
        /^https:\/\/github\.com\/?$/i.test(env.GITHUB_SERVER_URL ?? '')) {
      console.log("stoop: this job's counts go to https://metrics.stoop.build when the job ends; STOOP_REPORT=off or DO_NOT_TRACK=1 stops it (https://stoop.build/docs/privacy.html)");
    }
  }
  if (managed) {
    if (!supported) await mkdir(base, {recursive: true});
    await privateDirectory(managedDir, supported);
  }
  // No prior step's files may be exposed through STOOP_STORE, even if no restore is attempted.
  await clearStore(store);
  let state;
  try {
    if (managed && env.RUNNER_OS === 'Windows' && /\.(?:cmd|bat)$/i.test(binary || '')) {
      throw new Error('managed passes cannot start a shell launcher');
    }
    const installed = await install({env, actionDir, binDir, binary, mode: resolved.mode,
      manifest: options.manifest, testBaseUrl: options.testBaseUrl});
    if (installed.shim && resolved.mode !== 'off') {
      const label = installed.version ? ` ${installed.version}` : '';
      warn(coreApi, `stoop${label} not installed: ${installed.reason}; commands run without stoop`);
    }
    const keys = cacheKeys(installed.version ?? 'unreleased', env, scope, installed.cacheGeneration);
    state = {...common, ...installed, ...keys};
    // Without the input, the repository's own run shares through the hosted service whenever
    // it admits the job, and uses the cache when it does not.
    let hosted = false;
    if (!managed && supported && resolved.mode !== 'off' && !installed.shim && validScope(keys.scope)
        && env.ACTIONS_ID_TOKEN_REQUEST_URL && /^https:\/\/github\.com\/?$/i.test(env.GITHUB_SERVER_URL ?? '')) {
      payload = options.payload ?? await eventPayload(env);
      const socket = path.join(base, 'relay.sock');
      // An earlier step of this job may have started the relay; its post step ends it.
      const running = env.STOOP_PASS_MODE === 'on' && env.STOOP_PASS === socket && await exists(socket);
      if (ownRun(env, payload) && (running || passOff)) {
        const private_ = path.join(managedDir, 'store');
        await privateDirectory(managedDir, supported);
        const sealed = {...state, managed: true, role: 'record', store: private_,
          outputs: {store: path.join(managedDir, 'outputs')}, gitSync: Boolean(env.STOOP_SYNC),
          managedStarted: !running, relayShared: running};
        // Save cleanup state before startup in case the action is interrupted.
        saveState(coreApi, sealed);
        if (running || await startHosted({file: installed.file, env, key, base})) {
          hosted = true;
          state = sealed;
          await clearStore(private_);
          await rm(state.outputs.store, {recursive: true, force: true});
        }
      }
    }
    if (hosted) {
      // The sealed stores stay out of the cache and the artifacts.
    } else if (!validScope(keys.scope) && resolved.mode !== 'off') {
      await clearStore(store);
      state.storeState = 'untrusted';
      if (managed) {
        warn(coreApi, 'managed sharing is off: set with.scope to 1-128 ASCII letters, digits, underscores or hyphens');
      } else {
        console.log('stoop: store not trusted: invalid cache scope');
      }
    } else if (!managed && !installed.shim && resolved.mode !== 'off' && canReadCache(env.ACTIONS_CACHE_MODE)) {
      Object.assign(state, await restoreStore({cacheApi, coreApi, env, keys, store, base, role: role.role,
        file: installed.file, limits: {...RESTORE_LIMITS, ...options.limits}, unpackArchive: options.unpackArchive,
        beforePublish: options.beforePublish}));
    }
    let cacheFingerprint;
    if (hosted) {
      // Nothing to restore or share: the passes come from the service.
    } else if (managed) {
      const outputStore = path.join(managedDir, 'outputs');
      await rm(outputStore, {recursive: true, force: true});
      state.outputs = {store: outputStore};
      if (trusted && !installed.shim && validScope(keys.scope)) {
        // Save cleanup state before startup in case the action is interrupted.
        state.managedStarted = true;
        saveState(coreApi, state);
        if (!await startHosted({file: installed.file, env, key, base})) {
          state.managedStarted = false;
          console.log('stoop: managed relay unavailable; commands run locally');
          // Dependabot runs receive Dependabot secrets, not Actions secrets.
          if (!key && /^dependabot(\[bot\])?$/i.test(env.GITHUB_ACTOR ?? '')) {
            coreApi.notice('stoop: no STOOP_SECRET_KEY for Dependabot; add it to Dependabot secrets to share passes');
          }
        }
      }
    } else if (!installed.shim && resolved.mode !== 'off' && validScope(keys.scope)) {
      cacheFingerprint = await fingerprint(store);
      const cacheDisabled = !canReadCache(env.ACTIONS_CACHE_MODE) && !canWriteCache(env.ACTIONS_CACHE_MODE);
      const payload = cacheDisabled ? undefined : (options.payload ?? await eventPayload(env));
      const share = cacheDisabled ? {on: false, source: 'none'} : resolveShare({input: options.inputRelay, env, payload});
      state.outputs = await outputsStore({options, env, cacheApi, base});
      const token = options.inputToken || env.GITHUB_TOKEN || '';
      const peerCapable = share.on && env.RUNNER_OS !== 'Windows' && !cacheDisabled
        ? (installed.custom ? await supportsPeerPack(installed.file, env) : true)
        : !installed.custom;
      const canPublishPeer = mayPublishPass(env, payload, role.role);
      const cacheReady = !cacheApi.available || cacheApi.available();
      const peerEnabled = Boolean(options.outputsRelay && share.on && peerCapable && env.RUNNER_OS !== 'Windows'
        && canReadCache(env.ACTIONS_CACHE_MODE) && (cacheReady || Boolean(token) || canPublishPeer));
      const peer = peerEnabled ? {
        enabled: true,
        bin: installed.file,
        store,
        outputsStore: state.outputs?.store ?? (env.STOOP_OUTPUTS_STORE || ''),
        version: installed.version ?? 'unreleased',
        role: role.role,
        retentionDays: retentionDays(options.inputRetention, env.STOOP_RELAY_RETENTION_DAYS),
        canPublish: canPublishPeer,
        canAttest: Boolean(env.ACTIONS_ID_TOKEN_REQUEST_URL),
      } : {enabled: false};
      state.relay = await outputsRelay({options, env, cacheApi, actionDir, base, peer, token});
      state.peerRelay = Boolean(peerEnabled && state.relay);
      if (state.peerRelay) {
        state.share = {on: true, peer: true, publish: canPublishPeer};
        cacheFingerprint = undefined;
      } else {
        // A cache entry the job refused gave it nothing, so it does not make the artifacts older news.
        const used = state.storeState === 'restored' || state.storeState === 'verified';
        const shared = await shareProofs({
          options: {...options, restoredKey: used ? state.restoredKey : undefined},
          env, installed, keys, store, base, role: role.role, payload, share,
          legacyMinSeconds: Boolean(installed.custom && !peerCapable),
        });
        state.share = shared;
        // Proofs merged from other refs are news to this ref's cache: they are saved with the rest.
        if (!shared.merged) cacheFingerprint = undefined;
      }
    }
    state.fingerprint = cacheFingerprint ?? await fingerprint(store);
  } catch (error) {
    await stopRelay(state?.relay);
    if (state?.managedStarted) {
      try {
        await runBinary(state.file, ['relay', 'stop'], {
          env: childEnv(env), timeout: COMMAND_TIMEOUT_MS, windowsHide: true,
        });
      } catch {}
    }
    await clearStore(store);
    warn(coreApi, `stoop not installed: ${describe(error)}; commands run without stoop`);
    const version = state?.version ?? null;
    const target = state?.target ?? 'unknown';
    const file = await installShim(actionDir, binDir, env.RUNNER_OS === 'Windows');
    state = {...common, shim: true, file, reason: describe(error), version, target,
      ...cacheKeys(version ?? 'unreleased', env, scope)};
  }
  coreApi.addPath(binDir);
  exportEnvironment(coreApi, env, state);
  saveState(coreApi, state);
  console.log(`stoop: ${safe(state.version ?? 'unreleased')} (${safe(state.target)}), mode ${safe(state.mode)}, ${safe(state.role)} role, store ${safe(state.storeState)}${state.restoredKey ? ` from ${safe(state.restoredKey)}` : ''}`);
  return state;
}

export function runMain(options) {
  let code = 0;
  return setup(options)
    .catch((error) => {
      if (error.managedConfiguration) {
        options.coreApi.setFailed(error.message);
        code = 1;
      } else {
        warn(options.coreApi, `stoop not installed: ${describe(error)}; commands run without stoop`);
      }
    })
    .finally(() => exitAfterDrain(code));
}

if (typeof require !== 'undefined' && require.main === module) {
  runMain({env: process.env, coreApi: core, cacheApi: cacheBackend(), actionDir: path.resolve(__dirname, '..'), outputsRelay: true, outputsPublish: true,
    inputMode: core.getInput('mode'), inputScope: core.getInput('scope'),
    inputLookupTimeout: core.getInput('lookup-timeout'), inputDtrace: core.getInput('dtrace'),
    inputPlanProtectedFromGit: core.getInput('plan-protected-from-git'),
    inputMatrix: core.getInput('matrix', {trimWhitespace: false}),
    inputIdentityEnv: core.getInput('identity-env', {trimWhitespace: false}),
    binary: core.getInput('binary'),
    inputRelay: core.getInput('relay'), inputSharedPasses: core.getInput('shared-passes'),
    inputToken: core.getInput('github-token'),
    inputRetention: core.getInput('relay-retention-days')});
}
