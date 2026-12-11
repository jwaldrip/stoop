import {mkdir, rm} from 'node:fs/promises';
import {bundleDirectory, bundleKey, bundlePaths} from './outputs-relay.js';
import {describe, safe} from './log.js';

const MIB = 1024 * 1024;

/**
 * What one job may spend on output bundles in the repository's Actions cache. The job token cannot
 * read the repository's cache limit (the API answers 403), so these are fixed rather than a share
 * of a limit stoop cannot see. Over budget is never an error: the proof is recorded and the outputs
 * are simply not saved, so a later run restores nothing and runs the command.
 */
export const PUBLISH_LIMITS = {
  bundleBytes: 512 * MIB,
  jobBytes: 2048 * MIB,
  totalMs: 10 * 60 * 1000,
  probeMs: 30 * 1000,
  exportMs: 5 * 60 * 1000,
  saveMs: 5 * 60 * 1000,
};

const short = (content) => content.slice(0, 12);
const mib = (bytes) => Math.max(1, Math.ceil(bytes / MIB));
const note = (text) => console.log(`stoop: outputs: ${safe(text)}`);

/**
 * Reads `stoop outputs list`: one `content<TAB>objects<TAB>bytes` line per bundle. A line that is
 * not exactly that is ignored, so garbage can only mean a bundle is not published. The smallest
 * come first, so a tight budget publishes the most bundles.
 * @param {string} text
 * @returns {{content: string, objects: number, bytes: number}[]}
 */
export function parseList(text) {
  const bundles = [];
  for (const line of text.split(/\r?\n/)) {
    const fields = line.split('\t');
    if (fields.length !== 3 || !/^[0-9a-f]{64}$/.test(fields[0]) || !/^\d{1,15}$/.test(fields[1]) || !/^\d{1,15}$/.test(fields[2])) continue;
    bundles.push({content: fields[0], objects: Number(fields[1]), bytes: Number(fields[2])});
  }
  return bundles.sort((a, b) => a.bytes - b.bytes || (a.content < b.content ? -1 : 1));
}

/**
 * Runs an operation for at most `ms`. It never rejects and never leaves a late rejection behind:
 * the result says whether it finished, and what it returned or threw.
 * @template T
 * @param {() => Promise<T>} operation
 * @param {number} ms
 * @returns {Promise<{timedOut?: boolean, value?: T, error?: unknown}>}
 */
function within(operation, ms) {
  let timer;
  const pending = Promise.resolve().then(operation).then((value) => ({value}), (error) => ({error}));
  const late = new Promise((resolve) => { timer = setTimeout(() => resolve({timedOut: true}), ms); });
  return Promise.race([pending, late]).finally(() => clearTimeout(timer));
}

/** @returns {Promise<'saved'|'cached'|'declined'|'failed'|'timeout'>} */
async function publishOne({bundle, bundleArgs, run, cacheApi, base, limits}) {
  const key = bundleKey(bundle.content);
  const directory = bundleDirectory(base);
  try {
    // One lookup says whether the entry is already there, which saves archiving and uploading it.
    // A lookup that fails says nothing about the entry; the save below finds out.
    const probe = await within(() => cacheApi.resolve({key, prefix: key}, bundlePaths(base)), limits.probeMs);
    if (probe.timedOut) return 'timeout';
    if (!probe.error && probe.value?.key === key) return 'cached';
    await rm(directory, {recursive: true, force: true});
    await mkdir(directory, {recursive: true, mode: 0o700});
    try {
      await run(bundleArgs(bundle.content, directory), limits.exportMs);
    } catch (error) {
      note(`bundle ${short(bundle.content)} could not be made: ${describe(error)}`);
      return 'failed';
    }
    const saved = await within(() => cacheApi.save(bundlePaths(base), key), limits.saveMs);
    if (saved.timedOut) return 'timeout';
    if (saved.error) {
      note(`bundle ${short(bundle.content)} was not saved: ${describe(saved.error)}`);
      return 'failed';
    }
    if (typeof saved.value !== 'number' || !Number.isFinite(saved.value) || saved.value <= 0) {
      note(`bundle ${short(bundle.content)} was not saved (the cache may already hold it, or refused it)`);
      return 'declined';
    }
    note(`saved bundle ${short(bundle.content)} (${mib(bundle.bytes)} MiB, ${bundle.objects} objects)`);
    return 'saved';
  } finally {
    await rm(directory, {recursive: true, force: true}).catch(() => {});
  }
}

/**
 * Saves each set of outputs the job's proofs name as its own cache entry, keyed by what is in it
 * (its content digest), not by the proof that recorded it, unless the cache already holds it. A
 * rebuild that changes no output is the same entry. It runs after the proof store is saved and never fails the job: whatever
 * goes wrong costs a later run a restore, never correctness.
 * @param {{list: () => Promise<string>, bundleArgs: (content: string, directory: string) => string[],
 *          run: (args: string[], timeoutMs: number) => Promise<unknown>, cacheApi: any, base: string,
 *          limits?: Partial<typeof PUBLISH_LIMITS>, now?: () => number}} options
 * @returns {Promise<{saved: number, cached: number, skipped: number, failed: number}>}
 */
export async function publishBundles(options) {
  const {list, bundleArgs, run, cacheApi, base, now = Date.now} = options;
  const limits = {...PUBLISH_LIMITS, ...options.limits};
  const result = {saved: 0, cached: 0, skipped: 0, failed: 0};
  try {
    const bundles = parseList(await list());
    if (bundles.length === 0) return result;
    const started = now();
    let spent = 0;
    for (const bundle of bundles) {
      if (now() - started > limits.totalMs) {
        note('out of time; the remaining bundles are not saved');
        result.skipped += 1;
        break;
      }
      if (bundle.bytes > limits.bundleBytes) {
        note(`bundle ${short(bundle.content)} is ${mib(bundle.bytes)} MiB, over the ${mib(limits.bundleBytes)} MiB limit for one bundle; not saved`);
        result.skipped += 1;
        continue;
      }
      if (spent + bundle.bytes > limits.jobBytes) {
        note(`bundle ${short(bundle.content)} would take this job past ${mib(limits.jobBytes)} MiB; not saved`);
        result.skipped += 1;
        continue;
      }
      const outcome = await publishOne({bundle, bundleArgs, run, cacheApi, base, limits});
      if (outcome === 'saved') {
        spent += bundle.bytes;
        result.saved += 1;
      } else if (outcome === 'cached') {
        result.cached += 1;
      } else {
        result.failed += 1;
        if (outcome === 'timeout') {
          note('the cache did not answer in time; no more bundles are saved by this job');
          break;
        }
      }
    }
    note(`${result.saved} saved, ${result.cached} already in the cache, ${result.skipped} over budget, ${result.failed} not saved`);
  } catch (error) {
    note(`could not publish bundles: ${describe(error)}`);
  }
  return result;
}
