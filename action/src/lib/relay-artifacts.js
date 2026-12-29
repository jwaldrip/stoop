import {createHash} from 'node:crypto';
import {cp, lstat, mkdir, mkdtemp, readdir, readFile, rename, rm} from 'node:fs/promises';
import path from 'node:path';
import {describe, safe} from './log.js';
import {WRITER_EVENTS} from './own-run.js';

/**
 * Proofs and their outputs travel between refs as workflow artifacts. A cache entry written on one
 * ref cannot be read from a sibling ref, an artifact of the same repository can: a job on any ref
 * lists them by name with the job token. One artifact per scope and run holds the proofs that ran
 * long enough to be worth sharing, and the log and output bundles those proofs name.
 */
export const RELAY_PREFIX = 'stoop-relay-v1-';
export const PASS_PREFIX = 'stoop-pass-v1-';
/** What a payload may hold: the proofs, the bundles they name, and an attestation of the whole. */
const PAYLOAD_ENTRIES = new Set(['proofs', 'bundles', 'attest-v1.json']);
export const RELAY_LIMITS = {
  /** Proofs and bundles together, before the zip. */
  payloadBytes: 8 * 1024 * 1024,
  /** What a listed artifact may weigh before it is downloaded: the payload and the zip around it. */
  artifactBytes: 12 * 1024 * 1024,
  /** Entries in one payload, directories included. */
  entries: 5000,
  /** Newest matching artifacts merged per lookup batch. */
  candidates: 3,
  /** Maximum candidate downloads attempted in one peer lookup (allows skipping >3 recent nonmatches). */
  maxAttempts: 16,
  /** The whole lookup, listing and downloads together. */
  lookupMs: 30000,
  /** Maximum time for one peer pack + attest + upload. */
  publishMs: 30000,
  /** Bound repeated name conflicts per publication, not signatures per command. */
  maxConflicts: 8,
  /** Maximum listing calls spent in a single `pass-find` request. */
  maxListCalls: 10,
  retentionDays: 1,
  /** Requests the job token must have left for the lookup to download anything. Every job of a repository spends the same hourly quota. */
  minRateRemaining: 200,
};
const BUNDLE_CONTENT = /^[0-9a-f]{64}$/;
const PROOF_DIGEST = /^p-[0-9a-f]{32}$/;
const AUTHORIZED_PEER_EVENTS = new Set([...WRITER_EVENTS, 'pull_request']);

/** The artifact that holds one scope's shared proofs for one stoop version, system and architecture. */
export function relayName(version, env, scope) {
  return `${RELAY_PREFIX}${version}-${env.RUNNER_OS}-${env.RUNNER_ARCH}-${scope}`;
}

/** Stable SHA-256 hex digest of a CLI proof key. */
export function keyHash(key) {
  return createHash('sha256').update(key, 'utf8').digest('hex');
}

/** Attestation scope bound to a single command key hash. */
export function commandScope(key) {
  return `pass-${keyHash(key)}`;
}

const cleanSegment = (value) => String(value ?? 'unknown').replace(/[":<>|*?\\/\r\n\s]/g, '_');

/** Per-command artifact name keyed by version, runner OS, runner arch, and key hash, with optional slot suffix for >0. */
export function passArtifactName(version, env, key, slot = 0) {
  if (!Number.isSafeInteger(slot) || slot < 0) {
    throw new RangeError('artifact slot must be a non-negative integer');
  }
  const baseName = `${PASS_PREFIX}${cleanSegment(version)}-${cleanSegment(env.RUNNER_OS)}-${cleanSegment(env.RUNNER_ARCH)}-${keyHash(key)}`;
  return slot === 0 ? baseName : `${baseName}-${slot}`;
}

/** Accepts any non-empty common CLI key without control characters or excessive length. */
export function validCliKey(key) {
  if (typeof key !== 'string' || key.length === 0 || key.trim().length === 0) return false;
  if (Buffer.byteLength(key, 'utf8') > 4096) return false;
  return !/[\u0000-\u001f\u007f-\u009f\u2028\u2029]/.test(key);
}

/** Accepts actual Proof::digest text (`p-` + 32 lowercase hex chars). */
export function validProofDigest(proof) {
  return typeof proof === 'string' && PROOF_DIGEST.test(proof);
}

/** Where a fetched payload's bundles wait for the outputs relay to hand them to the CLI. */
export function seedDirectory(base) {
  return path.join(base, 'relay-seed');
}

/**
 * Whether this job shares proofs. `on` and `off` are the user's word; otherwise a private repository
 * shares and a public one does not, because a payload is readable by everyone who can read the
 * repository's artifacts and carries command lines, paths and logs. A repository that cannot be
 * told apart is treated as public.
 * @param {{input?: string, env: NodeJS.ProcessEnv, payload?: any}} options
 * @returns {{on: boolean, source: 'input'|'environment'|'private'|'public'}}
 */
export function resolveShare({input, env, payload}) {
  const word = String(input || env.STOOP_RELAY || '').trim().toLowerCase();
  if (word === 'on' || word === 'off') return {on: word === 'on', source: input ? 'input' : 'environment'};
  return payload?.repository?.private === true ? {on: true, source: 'private'} : {on: false, source: 'public'};
}

/**
 * Whether a run may publish: runs on a pull request, in a merge queue, on a branch other than the
 * default, or started by hand. The default branch's own cache already serves every ref, a schedule
 * records nothing a file trace can see, and `pull_request_target` runs with the base's privileges.
 */
export function mayPublish(env, payload) {
  const event = env.GITHUB_EVENT_NAME;
  if (event === 'pull_request' || event === 'merge_group') return true;
  if (event !== 'push' && event !== 'workflow_dispatch') return false;
  const fallback = payload?.repository?.default_branch;
  return !(fallback && env.GITHUB_REF === `refs/heads/${fallback}`);
}

/**
 * Whether an authorized record run may share per-command passes live. Includes pushes to the
 * default branch and scheduled runs; excludes read-only roles, fork PRs, `pull_request_target`,
 * and comment triggers.
 */
export function mayPublishPass(env, payload, role) {
  if (role !== 'record') return false;
  const event = env.GITHUB_EVENT_NAME;
  if (!AUTHORIZED_PEER_EVENTS.has(event)) return false;
  if (event === 'pull_request') {
    const headRepo = payload?.pull_request?.head?.repo;
    const baseRepo = payload?.repository;
    if (headRepo?.id != null && baseRepo?.id != null && String(headRepo.id) !== String(baseRepo.id)) {
      return false;
    }
    if (headRepo?.full_name && baseRepo?.full_name && headRepo.full_name !== baseRepo.full_name) {
      return false;
    }
  }
  return true;
}

/** The number of whole days, one to ninety, or the default. */
export function retentionDays(...values) {
  for (const value of values) {
    const text = String(value ?? '').trim();
    if (/^\d{1,2}$/.test(text) && Number(text) >= 1 && Number(text) <= 90) return Number(text);
  }
  return RELAY_LIMITS.retentionDays;
}

/** The run id the cache entry that was restored belongs to, if any. */
export function restoredRun(prefix, key) {
  if (typeof key !== 'string' || !key.startsWith(prefix)) return 0;
  const match = /^(\d+)-\d+$/.exec(key.slice(prefix.length));
  return match ? Number(match[1]) : 0;
}

/**
 * The artifacts worth fetching, newest first. An artifact counts only when it is this repository's
 * own: its run belongs to this repository and its head is in it, so a pull request from a fork
 * never reaches a store. Each candidate is checked, not just the first.
 * @param {any[]} listed the `artifacts` of the list response
 * @param {{name: string, repositoryId: string, currentRun: string, newerThanRun?: number, now?: number,
 *          limit?: number, maxBytes?: number}} options
 */
export function pickCandidates(listed, options) {
  const {name, repositoryId, currentRun, newerThanRun = 0, now = Date.now(),
    limit = RELAY_LIMITS.candidates, maxBytes = RELAY_LIMITS.artifactBytes} = options;
  const mine = (id) => id !== undefined && id !== null && String(id) === String(repositoryId);
  return (Array.isArray(listed) ? listed : [])
    .filter((artifact) => artifact && artifact.name === name && artifact.expired !== true
      && Number.isSafeInteger(artifact.id) && artifact.id > 0
      && !(artifact.expires_at && Date.parse(artifact.expires_at) <= now)
      && Number.isSafeInteger(artifact.size_in_bytes) && artifact.size_in_bytes > 0 && artifact.size_in_bytes <= maxBytes
      && artifact.workflow_run && mine(artifact.workflow_run.repository_id) && mine(artifact.workflow_run.head_repository_id)
      && Number.isSafeInteger(artifact.workflow_run.id) && String(artifact.workflow_run.id) !== String(currentRun)
      && artifact.workflow_run.id > newerThanRun)
    .sort((a, b) => (Date.parse(b.created_at) || 0) - (Date.parse(a.created_at) || 0) || b.id - a.id)
    .slice(0, limit);
}

/**
 * Eligible per-command artifacts, newest first, without suppressing candidates by branch, restored
 * run age, or active sibling jobs in the current run. Skips only own publishes, already-inspected
 * ids, fork PRs, and expired or oversized artifacts.
 */
export function pickPassCandidates(listed, options) {
  const {name, repositoryId, currentRun, skipIds, skipNamesInCurrentRun, seenIds,
    now = Date.now(), maxBytes = RELAY_LIMITS.artifactBytes} = options;
  const mine = (id) => id !== undefined && id !== null && String(id) === String(repositoryId);
  return (Array.isArray(listed) ? listed : [])
    .filter((artifact) => {
      if (!artifact || artifact.name !== name || artifact.expired === true) return false;
      if (!Number.isSafeInteger(artifact.id) || artifact.id <= 0) return false;
      if (skipIds?.has(artifact.id) || seenIds?.has(artifact.id)) return false;
      if (artifact.expires_at && Date.parse(artifact.expires_at) <= now) return false;
      if (!Number.isSafeInteger(artifact.size_in_bytes) || artifact.size_in_bytes <= 0 || artifact.size_in_bytes > maxBytes) {
        return false;
      }
      const run = artifact.workflow_run;
      if (!run || !mine(run.repository_id) || !mine(run.head_repository_id)) return false;
      if (!Number.isSafeInteger(run.id) || run.id <= 0) return false;
      if (currentRun && String(run.id) === String(currentRun) && skipNamesInCurrentRun?.has(artifact.name)) {
        return false;
      }
      return true;
    })
    .sort((a, b) => (Date.parse(b.created_at) || 0) - (Date.parse(a.created_at) || 0) || b.id - a.id);
}

/** A failure to reach the artifacts that is not the job's fault. The message says what to do about it. */
export class ShareUnavailable extends Error {}

/**
 * What a payload on disk may hold. Anything that is not a plain file or directory, a name outside
 * the three the payload has, a bundle not named by a digest, or more than the bounds allow refuses
 * the whole payload: nothing in it reaches the store.
 * @returns {Promise<{proofs: number, bundles: string[]}>}
 */
export async function checkPayload(root, limits = RELAY_LIMITS) {
  let entries = 0;
  let bytes = 0;
  const walk = async (directory) => {
    for (const name of await readdir(directory)) {
      if (++entries > limits.entries) throw new Error('the payload has too many entries');
      const full = path.join(directory, name);
      const stat = await lstat(full);
      if (stat.isDirectory()) {
        await walk(full);
      } else if (stat.isFile()) {
        bytes += stat.size;
        if (bytes > limits.payloadBytes * 2) throw new Error('the payload is larger than the limit');
      } else {
        throw new Error(`the payload holds something that is not a file or directory: ${safe(name)}`);
      }
    }
  };
  const top = await readdir(root);
  for (const name of top) {
    if (!PAYLOAD_ENTRIES.has(name)) throw new Error(`the payload holds an unexpected entry: ${safe(name)}`);
  }
  await walk(root);
  const bundles = top.includes('bundles') ? await readdir(path.join(root, 'bundles')) : [];
  for (const content of bundles) {
    if (!BUNDLE_CONTENT.test(content)) throw new Error('a bundle is not named by a digest');
  }
  const proofs = top.includes('proofs') ? (await readdir(path.join(root, 'proofs'))).length : 0;
  return {proofs, bundles};
}

/** A digest of the proofs in a payload, so a job can tell whether it has anything the others lack. */
export async function proofsDigest(root) {
  const hash = createHash('sha256');
  let names = [];
  try {
    names = (await readdir(path.join(root, 'proofs'))).sort();
  } catch (error) {
    if (error?.code !== 'ENOENT') throw error;
  }
  for (const name of names) {
    hash.update(`${name}\0`);
    hash.update(await readFile(path.join(root, 'proofs', name)));
    hash.update('\0');
  }
  return hash.digest('hex');
}

const within = async (operation, ms, what) => {
  let timer;
  try {
    return await Promise.race([
      Promise.resolve().then(operation),
      new Promise((_, reject) => { timer = setTimeout(() => reject(new ShareUnavailable(`${what} timed out`)), ms); }),
    ]);
  } finally {
    clearTimeout(timer);
  }
};

/** The rate limit headers a response carried as one line a log search can find, or nothing. */
export function rateLine(rate) {
  if (!rate) return '';
  const reset = Number.isSafeInteger(rate.reset) ? new Date(rate.reset * 1000).toISOString() : rate.reset;
  return [['limit', rate.limit], ['remaining', rate.remaining], ['used', rate.used], ['reset', reset],
    ['resource', rate.resource], ['retry-after', rate.retryAfter]]
    .filter(([, value]) => value !== undefined)
    .map(([name, value]) => `${name}=${value}`)
    .join(' ');
}

/** The line a refused listing explains itself with. */
export function unavailableMessage(error) {
  if (error?.rateLimited) return 'relay unavailable: the API rate limit of this repository is used up for now';
  const status = Number(error?.status);
  if (status === 401 || status === 403 || status === 404) {
    return `relay unavailable (HTTP ${status}): give this job \`permissions: actions: read\` to read proofs from other refs`;
  }
  return `relay unavailable: ${describe(error)}`;
}

/**
 * Finds the proof sets other refs shared, checks each, and merges them into the store, with the
 * bundles they name set aside for the outputs relay. Never throws: a relay that cannot be reached
 * costs the job nothing it did not already have.
 * @param {{api: any, env: NodeJS.ProcessEnv, token: string, name: string, store: string, base: string,
 *          scope: string, file: string, restoredKey?: string, prefix: string,
 *          run: (args: string[], options?: object) => Promise<string>, limits?: object, now?: () => number,
 *          verify: (directory: string) => Promise<boolean>}} options
 * `verify` says whether a payload may be used: true when the job needs no proof of where it came from.
 * @returns {Promise<{merged: number, fetched: number}>}
 */
export async function fetchShared(options) {
  const {api, env, token, name, store, base, run, verify, now = Date.now} = options;
  const limits = {...RELAY_LIMITS, ...options.limits};
  const result = {merged: 0, fetched: 0};
  if (!token) {
    console.log('stoop: relay unavailable: the job has no token to list artifacts with');
    return result;
  }
  const started = now();
  const left = () => Math.max(1000, limits.lookupMs - (now() - started));
  let work;
  try {
    const listed = await within(() => api.list({env, token, name, timeoutMs: limits.lookupMs}), limits.lookupMs, 'the artifact listing');
    const remaining = listed?.rate?.remaining;
    if (Number.isFinite(remaining) && remaining < limits.minRateRemaining) {
      console.log(`stoop: relay: ${remaining} API requests left for this token this hour; not fetching proof sets`);
      console.log(`stoop: relay: rate limit ${safe(rateLine(listed.rate))}`);
      return result;
    }
    const found = pickCandidates(listed, {name, repositoryId: env.GITHUB_REPOSITORY_ID, currentRun: env.GITHUB_RUN_ID,
      newerThanRun: restoredRun(options.prefix, options.restoredKey), now: now(), limit: limits.candidates,
      maxBytes: limits.artifactBytes});
    if (found.length === 0) {
      console.log('stoop: relay: nothing newer from other refs');
      return result;
    }
    await mkdir(base, {recursive: true});
    work = await mkdtemp(path.join(base, 'relay-in-'));
    const runs = [];
    for (const artifact of found) {
      if (now() - started >= limits.lookupMs) {
        console.log('stoop: relay: out of time; the remaining proof sets are not fetched');
        break;
      }
      const into = path.join(work, String(artifact.id));
      try {
        await mkdir(into, {recursive: true});
        await within(() => api.download({env, token, artifact, into}), left(), 'the artifact download');
        const payload = await checkPayload(into, limits);
        if (!(await verify(into))) {
          console.log(`stoop: relay: proof set from run ${artifact.workflow_run.id} is not trusted; not used`);
          continue;
        }
        await seedBundles(into, payload.bundles, base);
        const output = await run(['store', 'merge', '--store', store, '--from', into]);
        const added = /merged (\d+) new proofs/.exec(output);
        result.fetched += 1;
        runs.push(artifact.workflow_run.id);
        result.merged += added ? Number(added[1]) : 0;
      } catch (error) {
        console.log(`stoop: relay: proof set from run ${artifact.workflow_run.id} was refused: ${safe(describe(error))}`);
      }
    }
    if (result.fetched > 0) {
      console.log(`stoop: relay: used ${result.fetched} proof set${result.fetched === 1 ? '' : 's'} from other refs (runs ${runs.join(', ')}), ${result.merged} new proofs`);
    }
  } catch (error) {
    console.log(`stoop: ${safe(unavailableMessage(error))}`);
    if (error?.rateLimited && error.rate) console.log(`stoop: relay: rate limit ${safe(rateLine(error.rate))}`);
  } finally {
    if (work) await rm(work, {recursive: true, force: true}).catch(() => {});
  }
  return result;
}

/**
 * Stages each missing bundle under a private temporary directory inside `seed` and atomically renames
 * complete bundles into `<content>`. If any bundle fails, none of the bundles from this call remain
 * in `seed`.
 * @returns {Promise<number>} number of newly seeded bundles
 */
export async function seedBundles(root, bundles, base) {
  if (!Array.isArray(bundles) || bundles.length === 0) return 0;
  const seed = seedDirectory(base);
  const missing = [];
  const unique = new Set();
  for (const content of bundles) {
    if (typeof content !== 'string' || !BUNDLE_CONTENT.test(content)) {
      throw new Error('a bundle is not named by a digest');
    }
    if (unique.has(content)) continue;
    unique.add(content);
    const target = path.join(seed, content);
    try {
      const stat = await lstat(target);
      if (!stat.isDirectory()) throw new Error('seed target is not a directory');
      continue;
    } catch (error) {
      if (error?.code !== 'ENOENT') throw error;
    }
    missing.push(content);
  }
  if (missing.length === 0) return 0;

  await mkdir(seed, {recursive: true, mode: 0o700});
  const stage = await mkdtemp(path.join(seed, '.stage-'));
  const promoted = [];
  let seeded = 0;
  try {
    for (const content of missing) {
      await cp(path.join(root, 'bundles', content), path.join(stage, content), {
        recursive: true, dereference: false, errorOnExist: true,
      });
    }
    try {
      for (const content of missing) {
        const target = path.join(seed, content);
        try {
          const stat = await lstat(target);
          if (stat.isDirectory()) continue;
          throw new Error('seed target is not a directory');
        } catch (error) {
          if (error?.code !== 'ENOENT') throw error;
        }
        try {
          await rename(path.join(stage, content), target);
          promoted.push(target);
          seeded += 1;
        } catch (error) {
          if (error?.code === 'EEXIST' || error?.code === 'ENOTEMPTY' || error?.code === 'EPERM' || error?.code === 'EACCES') {
            const stat = await lstat(target).catch(() => null);
            if (stat?.isDirectory()) continue;
          }
          throw error;
        }
      }
    } catch (error) {
      for (const target of promoted) {
        await rm(target, {recursive: true, force: true}).catch(() => {});
      }
      throw error;
    }
  } finally {
    await rm(stage, {recursive: true, force: true}).catch(() => {});
  }
  return seeded;
}

/**
 * Builds this job's payload under `into`: the shareable proofs, the bundles they name while the
 * payload stays under its size, and an attestation when the job can mint one. Resolves to nothing
 * when there is nothing to share.
 *
 * `store pack` does the choosing: it knows which proofs it kept, and it reads the bundles through
 * the proof store they were recorded with. A packed copy is another store, and the outputs store
 * refuses to be read through it.
 * A payload whose proofs equal `baseline` is not built further: the job has nothing the others lack.
 * @param {{run: (args: string[], options?: object) => Promise<string>, store: string, outputsStore?: string,
 *          into: string, legacyMinSeconds?: boolean, canAttest: boolean, scope: string, baseline?: string, limits?: object}} options
 * @returns {Promise<{files: string[], bytes: number, proofs: number, bundles?: number, digest: string, unchanged?: boolean, over?: boolean} | undefined>}
 */
export async function buildPayload(options) {
  const {run, store, outputsStore, into, scope, canAttest} = options;
  const limits = {...RELAY_LIMITS, ...options.limits};
  await rm(into, {recursive: true, force: true});
  const pack = ['store', 'pack', '--store', store, '--into', into];
  if (options.legacyMinSeconds) pack.push('--min-seconds', '0');
  if (outputsStore) pack.push('--outputs-store', outputsStore, '--max-bytes', String(limits.payloadBytes));
  const packed = await run(pack);
  const count = /packed (\d+) proofs/.exec(packed);
  if (!count || Number(count[1]) === 0) return undefined;
  const bundles = Number(/packed (\d+) bundles/.exec(packed)?.[1] ?? 0);
  const digest = await proofsDigest(into);
  if (options.baseline && options.baseline === digest) return {unchanged: true, files: [], bytes: 0, proofs: Number(count[1]), digest};
  const bytes = await directoryBytes(into);
  if (bytes > limits.payloadBytes) return {files: [], bytes, proofs: Number(count[1]), digest, over: true};
  if (canAttest) {
    try {
      await run(['store', 'attest', '--store', into, '--scope', scope], {oidc: true});
    } catch {
      // An unattested payload is still used by jobs that do not need one.
    }
  }
  const files = await listFiles(into);
  return {files, bytes: bytes + (await directoryBytes(path.join(into, 'attest-v1.json')).catch(() => 0)), proofs: Number(count[1]), bundles, digest};
}

export async function directoryBytes(target) {
  let stat;
  try {
    stat = await lstat(target);
  } catch (error) {
    if (error?.code === 'ENOENT') return 0;
    throw error;
  }
  if (!stat.isDirectory()) return stat.size;
  let total = 0;
  for (const name of await readdir(target)) total += await directoryBytes(path.join(target, name));
  return total;
}

export async function listFiles(root) {
  const files = [];
  const walk = async (directory) => {
    for (const name of await readdir(directory)) {
      const full = path.join(directory, name);
      if ((await lstat(full)).isDirectory()) await walk(full);
      else files.push(full);
    }
  };
  await walk(root);
  return files.sort();
}
