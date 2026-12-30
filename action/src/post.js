import * as core from '@actions/core';
import {access, mkdir, readFile, rm, writeFile} from 'node:fs/promises';
import path from 'node:path';
import {cacheBackend} from './lib/cache-backend.js';
import {exitAfterDrain} from './lib/exit.js';
import {validScope} from './lib/key.js';
import {describe, echo, safe, warn} from './lib/log.js';
import {childEnv} from './lib/child-env.js';
import {extractMetrics} from './lib/metrics-line.js';
import {runBinary} from './lib/install.js';
import {publishBundles} from './lib/outputs-publish.js';
import {buildPayload, retentionDays} from './lib/relay-artifacts.js';
import {shareBackend} from './lib/relay-client.js';
import {stopRelay} from './lib/relay-launch.js';
import {loadState} from './lib/state.js';
import {cachePaths, clearStore, exceedsStoreSize, fingerprint, validateCacheMetrics} from './lib/store.js';

const COMMAND_TIMEOUT_MS = 30000;
const SAVE_TIMEOUT_MS = 300000;
const MAX_STORE_MIB = 256;
const MAX_STORE_BYTES = MAX_STORE_MIB * 1024 * 1024;
const RECORDER_ARTIFACT = 'stoop-signed-ci-v1';
const RECORDER_EVENTS = new Set(['push', 'schedule', 'workflow_dispatch']);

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
 * caller passes `oidc: true` for the one command that mints a token. `quiet` keeps a command whose
 * output is data, not news, out of the log.
 */
async function run(file, args, env, {oidc = false, timeout = COMMAND_TIMEOUT_MS, quiet = false} = {}) {
  try {
    const result = await runBinary(file, args, {env: childEnv(env, {oidc}), timeout, windowsHide: true, maxBuffer: 4 * 1024 * 1024});
    if (!quiet) echo(result);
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
    coreApi.notice(`${totals.failed} ${totals.failed === 1 ? 'command' : 'commands'} failed. Stoop checks each command's inputs separately on the next run.`, {title: 'stoop'});
  }
}

async function resetStore(store) {
  await clearStore(store);
  await mkdir(store, {recursive: true});
  await writeFile(path.join(store, '.gitignore'), '*\n', {flag: 'wx'});
}

/** @returns {Promise<boolean>} whether the cache now holds this job's proofs: saved, or already identical */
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
    return true;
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
    return true;
  }
  return false;
}

/**
 * Saves the output bundles of this job's proofs, each as its own cache entry. The stores are named
 * explicitly, so a later step that changes the environment cannot point these commands elsewhere.
 */
async function publishOutputs(state, env, cacheApi) {
  const stores = ['--store', state.store, '--outputs-store', state.outputs.store];
  await publishBundles({
    cacheApi, base: state.base,
    list: () => run(state.file, ['outputs', 'list', ...stores], env, {quiet: true}),
    bundleArgs: (content, directory) => ['outputs', 'bundle', content, '--into', directory, ...stores],
    run: (args, timeout) => run(state.file, args, env, {timeout}),
  });
}

/**
 * Hands the proofs of this job that ran long enough, and the logs and bundles they name, to jobs on
 * other refs as one workflow artifact. Nothing is uploaded when the proofs are the ones the job
 * started with, when nothing ran long enough, or when the payload is over its size.
 */
async function shareStore(state, env, options) {
  const share = state.share;
  if (!share?.on || share.peer || state.peerRelay || !share.name) return;
  if (!share.publish) {
    console.log('stoop: relay: not sharing proofs from a run of this kind');
    return;
  }
  const api = options.shareApi ?? shareBackend();
  const into = path.join(state.base, 'relay-out');
  try {
    const payload = await buildPayload({
      run: (args, {oidc = false, quiet = false} = {}) => run(state.file, args, env, {oidc, quiet}),
      store: state.store, outputsStore: state.outputs?.store, into, scope: state.scope,
      legacyMinSeconds: Boolean(share.legacy), canAttest: Boolean(env.ACTIONS_ID_TOKEN_REQUEST_URL),
      baseline: share.baseline, limits: options.relayLimits,
    });
    if (!payload) {
      console.log('stoop: relay: no proof to share; nothing to share');
    } else if (payload.unchanged) {
      console.log('stoop: relay: nothing new to share');
    } else if (payload.over) {
      console.log('stoop: relay: the proofs are over the size limit; not shared');
    } else {
      const uploaded = await api.upload({name: share.name, files: payload.files, root: into,
        retentionDays: retentionDays(options.inputRetention, env.STOOP_RELAY_RETENTION_DAYS)});
      const bundled = payload.bundles ? ` and ${payload.bundles} bundles` : '';
      console.log(`stoop: relay: shared ${payload.proofs} proofs${bundled} (${Math.max(1, Math.ceil(payload.bytes / 1024))} KiB) as ${safe(share.name)}${uploaded?.id ? ` (artifact ${uploaded.id})` : ''}`);
    }
  } catch (error) {
    const text = describe(error);
    console.log(/already exists|conflict/i.test(text)
      ? 'stoop: relay: another job of this run already shared this scope'
      : `stoop: relay: not shared: ${safe(text)}`);
  } finally {
    await rm(into, {recursive: true, force: true}).catch(() => {});
  }
}

/**
 * Publishes what `stoop pass record` cannot work out on a developer's machine: the recipient CI's
 * relay opens records for and the names of the runners' variables, which the plan step wrote. Only
 * a default-branch run of an event no outsider triggers publishes them.
 */
async function publishRecorderFacts(env, options) {
  if (!env.RUNNER_TEMP || !RECORDER_EVENTS.has(env.GITHUB_EVENT_NAME)) return;
  const root = path.join(env.RUNNER_TEMP, 'stoop');
  const file = path.join(root, 'signed-ci.json');
  if (!(await exists(file))) return;
  const event = JSON.parse(await readFile(env.GITHUB_EVENT_PATH, 'utf8'));
  if (env.GITHUB_REF !== `refs/heads/${event.repository?.default_branch}`) return;
  const api = options.shareApi ?? shareBackend();
  await api.upload({name: RECORDER_ARTIFACT, files: [file], root, retentionDays: 30});
}

/** A failed record-role shim run replaces this job's cached store with an empty one. */
async function finishShim(state, env, coreApi, cacheApi, timeoutMs) {
  console.log(`stoop: not installed (${safe(state.reason)})`);
  if (state.role !== 'record') return;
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
  const {coreApi, cacheApi, saveTimeoutMs = SAVE_TIMEOUT_MS} = options;
  let {env} = options;
  // A JavaScript action's post step can receive the main step's scoped environment.
  delete env.STOOP_SECRET_KEY;
  env = {...env};
  let state;
  try {
    state = options.state ?? loadState(coreApi);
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
      if (!state.managed) await finishShim(state, env, coreApi, cacheApi, saveTimeoutMs);
      return;
    }
    // Later setup steps cannot redirect this action's post commands into their stores.
    env = {...env, STOOP_STORE: state.store,
      STOOP_OUTPUTS_STORE: state.outputs?.store ?? state.postOutputsStore ?? ''};
    await attempt(coreApi, 'publish for recorders', () => publishRecorderFacts(env, options));
    await attempt(coreApi, 'summary', () => summarize(state, env, coreApi));
    if (env.STOOP_REPORT === undefined && env.RUNNER_OS !== 'Windows') {
      await attempt(coreApi, 'report', async () => {
        const result = await runBinary(state.file, ['report', '--quiet'], {
          env: childEnv(env, {oidc: true}), timeout: COMMAND_TIMEOUT_MS, windowsHide: true,
          maxBuffer: 4 * 1024 * 1024,
        });
        const report = extractMetrics(result.stdout);
        if (report) {
          console.log(`stoop: metrics-v1 ${report.base}`);
          if (report.timed) console.log(`stoop: metrics-v1-timed ${report.timed}`);
        }
        for (const line of result.stderr.split(/\r?\n/)) {
          if (line.startsWith('stoop: metrics: ')) echo({stderr: line});
        }
      });
    }
    if (state.managed || state.role !== 'record') return;
    await attempt(coreApi, 'prune', () => run(state.file, ['prune', '--local', '--max-age', '7d', '--max-size', `${MAX_STORE_MIB}M`], env));
    await attempt(coreApi, 'prune outputs', () => run(state.file, ['prune', '--outputs'], env));
    let stored = false;
    await attempt(coreApi, 'save', async () => { stored = await saveStore(state, env, coreApi, cacheApi, saveTimeoutMs); });
    // The proofs come first: a bundle no saved proof names would only take room in the cache.
    if (stored && state.outputs) await attempt(coreApi, 'publish outputs', () => publishOutputs(state, env, cacheApi));
    await attempt(coreApi, 'relay', () => shareStore(state, env, options));
  } catch (error) {
    warn(coreApi, `stoop post failed: ${describe(error)}`);
  } finally {
    if (state?.managedStarted && state.file) {
      // Only the post step can finalize the job. Older binaries still drain
      // the queue with the same arguments and ignore the extra variable.
      await attempt(coreApi, 'managed relay flush', () => run(state.file,
        ['relay', 'flush', '--deadline-ms', '60000'], {...env, STOOP_FINALIZE_JOB: '1'}, {timeout: 65000}));
      await attempt(coreApi, 'managed relay stop', () => run(state.file, ['relay', 'stop'], env, {quiet: true}));
    }
    await stopRelay(state?.relay);
  }
}

export function runPost(options) {
  return finish(options)
    .catch((error) => warn(options.coreApi, `stoop post failed: ${describe(error)}`))
    .finally(() => exitAfterDrain(0));
}

if (typeof require !== 'undefined' && require.main === module) {
  runPost({env: process.env, coreApi: core, cacheApi: cacheBackend(), inputRetention: core.getInput('relay-retention-days')});
}
