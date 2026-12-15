import {access, mkdir, mkdtemp, readdir, readFile, rm} from 'node:fs/promises';
import path from 'node:path';
import {childEnv} from './child-env.js';
import {runBinary} from './install.js';
import {describe} from './log.js';
import {
  checkPayload, commandScope, directoryBytes, keyHash, listFiles, passArtifactName, pickPassCandidates,
  RELAY_LIMITS, seedBundles, ShareUnavailable, validCliKey, validProofDigest,
} from './relay-artifacts.js';
import {validateArtifactNextUrl} from './relay-client.js';
import vocabulary from '../../shared/guard-vocabulary.json' with {type: 'json'};

const GUARD_KINDS = new Set(vocabulary.kinds);
const GUARD_CATEGORIES = new Set(vocabulary.categories);

const COMMAND_TIMEOUT_MS = 30000;
const MAX_SEEN_IDS = 4096;
const MAX_PARALLEL_TRANSFERS = 2;
const FORBIDDEN_REQUEST_FIELDS = new Set([
  'store', 'outputsStore', 'outputs_store', 'bin', 'into', 'base', 'workspace',
  'scope', 'dir', 'path', 'from', 'file', 'command', 'args',
  'token', 'runtimeToken', 'githubToken', 'oidcRequestToken', 'oidcRequestUrl',
]);

const reply = (status, extra = {}) => ({status, ...extra});
const failure = (kind, message) => ({status: 'error', kind, message});

function isPlainObject(value) {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function hasForbiddenField(request) {
  return Object.keys(request).some((field) => FORBIDDEN_REQUEST_FIELDS.has(field));
}

function abortError() {
  const error = new Error('operation aborted');
  error.name = 'AbortError';
  return error;
}

async function within(operation, ms, what, signal) {
  if (signal?.aborted) throw abortError();
  let timer;
  let onAbort;
  const pending = Promise.resolve().then(operation);
  pending.catch(() => {});
  try {
    return await Promise.race([
      pending,
      new Promise((_, reject) => {
        timer = setTimeout(() => reject(new ShareUnavailable(`${what} timed out`)), ms);
        if (signal) {
          onAbort = () => reject(abortError());
          signal.addEventListener('abort', onAbort, {once: true});
        }
      }),
    ]);
  } finally {
    clearTimeout(timer);
    if (signal && onAbort) signal.removeEventListener('abort', onAbort);
  }
}

function isMissingArtifactError(error) {
  const status = Number(error?.status);
  return error?.name === 'ArtifactNotFoundError' || status === 404 || status === 410
    || /\b(?:404|410)\b|artifact not found/i.test(describe(error));
}

function isRateLimitError(error) {
  const status = Number(error?.status);
  if (error?.rateLimited === true || status === 429) return true;
  if (status === 403) {
    const remaining = error?.rate?.remaining ?? error?.response?.headers?.['x-ratelimit-remaining'];
    if (remaining !== undefined && Number(remaining) === 0) return true;
  }
  return false;
}

function isForbiddenError(error) {
  if (isRateLimitError(error)) return false;
  const status = Number(error?.status);
  return status === 401 || status === 403
    || /\b403\b|forbidden|permission|read denied|unauthorized/i.test(describe(error));
}

function isListForbiddenError(error) {
  if (isRateLimitError(error)) return false;
  const status = Number(error?.status);
  return status === 401 || status === 403 || status === 404;
}

function isTimeoutError(error) {
  return error?.name === 'AbortError' || error?.name === 'TimeoutError'
    || (Boolean(error?.killed) && error?.code !== 'ERR_CHILD_PROCESS_STDIO_MAXBUFFER')
    || (error instanceof ShareUnavailable && /timed out/i.test(error.message))
    || /timed out|timeout/i.test(describe(error));
}

function isDuplicateUploadError(error) {
  return Number(error?.status) === 409 || /\(409\)|already exists|conflict/i.test(describe(error));
}

function createSlotGate(limit) {
  let active = 0;
  const waiting = [];
  const releaseOne = () => {
    const next = waiting.shift();
    if (next) next();
    else active -= 1;
  };
  return {
    acquire(ms, signal) {
      if (signal?.aborted) return Promise.reject(abortError());
      if (active < limit) {
        active += 1;
        let freed = false;
        return Promise.resolve(() => {
          if (!freed) {
            freed = true;
            releaseOne();
          }
        });
      }
      return new Promise((resolve, reject) => {
        let settled = false;
        let timer;
        let onAbort;
        const waiter = () => {
          if (settled) return;
          settled = true;
          cleanup();
          let freed = false;
          resolve(() => {
            if (!freed) {
              freed = true;
              releaseOne();
            }
          });
        };
        const cleanup = () => {
          clearTimeout(timer);
          if (signal && onAbort) signal.removeEventListener('abort', onAbort);
          const idx = waiting.indexOf(waiter);
          if (idx !== -1) waiting.splice(idx, 1);
        };
        timer = setTimeout(() => {
          if (settled) return;
          settled = true;
          cleanup();
          reject(new ShareUnavailable('transfer slot timed out'));
        }, Math.max(1, ms));
        if (signal) {
          onAbort = () => {
            if (settled) return;
            settled = true;
            cleanup();
            reject(abortError());
          };
          signal.addEventListener('abort', onAbort, {once: true});
        }
        waiting.push(waiter);
      });
    },
  };
}

function rateResetTime(error, currentMs) {
  const rate = error?.rate;
  if (Number.isSafeInteger(rate?.reset) && rate.reset > 0) {
    return Math.min(rate.reset * 1000, currentMs + 3600_000);
  }
  const retry = Number(rate?.retryAfter);
  if (Number.isFinite(retry) && retry > 0) {
    return Math.min(currentMs + retry * 1000, currentMs + 3600_000);
  }
  return currentMs + 60_000;
}

function classifyZeroPack(stdout) {
  const detail = /(\d+)\s+the\s+secret\s+guard\s+refused\s*\(\s*(\d+)\s+path,\s*(\d+)\s+text\s*\)/i.exec(stdout);
  if (detail) {
    const [, total, pathCount, textCount] = detail.map(Number);
    if (total > 0) {
      if (pathCount > 0 && textCount > 0) return 'refused by secret path and text guard';
      if (pathCount > 0) return 'refused by secret path guard';
      if (textCount > 0) return 'refused by secret text guard';
      return 'refused by secret guard';
    }
  }
  const pathHit = /([1-9]\d*)\s+(?:refused\s+by\s+)?path(?:\s+secret)?\s+guard/i.test(stdout) || /path_guard=([1-9]\d*)/i.test(stdout);
  const textHit = /([1-9]\d*)\s+(?:refused\s+by\s+)?text(?:\s+secret)?\s+guard/i.test(stdout) || /text_guard=([1-9]\d*)/i.test(stdout);
  if (pathHit && textHit) return 'refused by secret path and text guard';
  if (pathHit) return 'refused by secret path guard';
  if (textHit) return 'refused by secret text guard';
  if (/([1-9]\d*)\s+(?:the\s+)?secret\s+guard\s+refused/i.test(stdout)) {
    return 'refused by secret guard';
  }
  return 'proof not found or filtered';
}

/**
 * The counts `store pack` prints when the path guard refused the proof: how many names of each
 * rule class it held, and how. Every word must be on the shared lists and every count a number.
 * Anything else is dropped whole, so a line that carried a name never reaches the job log.
 * @returns {string | null} the validated list, or null
 */
export function guardCounts(stdout) {
  const line = /^stoop: guard path refusals: ([^\r\n]*)$/m.exec(stdout);
  if (!line) return null;
  const items = line[1].split(', ');
  if (items.length > GUARD_KINDS.size * GUARD_CATEGORIES.size) return null;
  const seen = new Set();
  for (const item of items) {
    const parts = /^([a-z]+(?:-[a-z]+)*)\/([a-z]+(?:-[a-z]+)*)=([1-9][0-9]{0,9})$/.exec(item);
    if (!parts || !GUARD_KINDS.has(parts[1]) || !GUARD_CATEGORIES.has(parts[2])) return null;
    if (Number(parts[3]) > 1_000_000_000) return null;
    const key = `${parts[1]}/${parts[2]}`;
    if (seen.has(key)) return null;
    seen.add(key);
  }
  return items.join(', ');
}

function withGuardCounts(reason, stdout) {
  if (reason !== 'refused by secret path guard' && reason !== 'refused by secret path and text guard') return reason;
  const counts = guardCounts(stdout);
  return counts ? `${reason} [${counts}]` : reason;
}

function classifyPackFailure(text) {
  if (/path\s*(?:secret\s*)?guard|path\s+refus/i.test(text)) return 'refused by secret path guard';
  if (/text\s*(?:secret\s*)?guard|content\s+guard|scanner/i.test(text)) return 'refused by secret text guard';
  if (/secret\s+guard|secret/i.test(text)) return 'refused by secret guard';
  if (/bundle|left out|did not fit/i.test(text)) return 'required bundles missing or invalid';
  if (/max-bytes|budget|size|too large/i.test(text)) return 'payload exceeds size limit';
  if (/not found|missing/i.test(text)) return 'proof not found';
  return 'pack failed';
}

function classifyCheckPayloadError(error) {
  const message = describe(error);
  if (/too many entries/i.test(message)) return 'payload has too many entries';
  if (/larger than the limit/i.test(message)) return 'payload exceeds size limit';
  if (/unexpected entry/i.test(message)) return 'payload holds unexpected entry';
  if (/not named by a digest/i.test(message)) return 'payload has invalid bundle name';
  if (/not a file or directory/i.test(message)) return 'payload holds unsupported entry';
  return 'invalid payload';
}

async function verifyPackedPayload(into, key, stdout, limits) {
  let payload;
  try {
    payload = await checkPayload(into, limits);
  } catch (error) {
    return classifyCheckPayloadError(error);
  }
  if (payload.proofs !== 1) return 'unexpected packed proof count';
  const bytes = await directoryBytes(into);
  if (bytes > limits.payloadBytes) return 'payload exceeds size limit';
  if (/stoop:\s*no bundles packed:/i.test(stdout)) return 'required bundles missing or unreadable';
  const bundlesLine = /stoop:\s*packed\s+\d+\s+bundles\s+\([^)]*\);\s*left out\s+(\d+)/.exec(stdout);
  if (bundlesLine && Number(bundlesLine[1]) > 0) return 'required bundles missing or over budget';

  const proofFiles = await readdir(path.join(into, 'proofs'));
  if (proofFiles.length !== 1 || !proofFiles[0].endsWith('.json')) return 'unexpected packed proof files';
  let parsed;
  try {
    parsed = JSON.parse(await readFile(path.join(into, 'proofs', proofFiles[0]), 'utf8'));
  } catch {
    return 'invalid packed proof format';
  }
  if (!isPlainObject(parsed) || parsed.key !== key || !Array.isArray(parsed.proofs) || parsed.proofs.length !== 1) {
    return 'packed proof key mismatch';
  }
  const entry = parsed.proofs[0];
  let expectedBundles = 0;
  if (typeof entry?.restore?.content === 'string' && entry.restore.content.length > 0) {
    expectedBundles += 1;
    const content = entry.restore.content.startsWith('o-') ? entry.restore.content.slice(2) : entry.restore.content;
    if (!payload.bundles.includes(content)) return 'required output bundle missing';
  }
  if (typeof entry?.log?.object === 'string' && entry.log.object.length > 0) {
    expectedBundles += 1;
  }
  if (payload.bundles.length < expectedBundles) return 'required bundles missing';
  return null;
}

async function verifyIncomingProofKeys(into, expectedKey) {
  const names = await readdir(path.join(into, 'proofs'));
  if (names.length === 0) return false;
  for (const name of names) {
    if (!name.endsWith('.json')) return false;
    let parsed;
    try {
      const raw = await readFile(path.join(into, 'proofs', name), 'utf8');
      parsed = JSON.parse(raw);
    } catch {
      return false;
    }
    if (isPlainObject(parsed) && typeof parsed.key === 'string' && parsed.key !== expectedKey) {
      return false;
    }
  }
  return true;
}

/**
 * Peer pass courier handling `pass-find` and `pass-publish` over the detached relay socket.
 * Fixed setup paths, binary, and stdin-provided credentials are bound at creation time; socket
 * requests supply only the operation, key, proof, continuation, and an optional recorded source.
 */
export function createPeerCourier(options) {
  const {
    api, env = process.env, base, work, peer = {enabled: false},
    tokens = {}, run, limits: limitOverrides, now = Date.now,
  } = options;
  const limits = {...RELAY_LIMITS, ...limitOverrides};
  const maxTransfers = Math.max(1, Number(limits.maxParallelTransfers) || MAX_PARALLEL_TRANSFERS);
  const transferGate = createSlotGate(maxTransfers);
  const publishedPairs = new Set();
  const publishedIds = new Set();
  const ownPublishedNamesWithoutId = new Set();
  const takenNames = new Set();
  const seenIds = new Set();
  const inFlightKeys = new Map();
  const cursors = new Map();
  let listingDeniedMessage = null;
  let rateBlockedUntil = 0;

  const markSeen = (id) => {
    if (!Number.isSafeInteger(id) || id <= 0) return;
    if (seenIds.has(id)) return;
    if (seenIds.size >= MAX_SEEN_IDS) {
      const oldest = seenIds.values().next().value;
      if (oldest !== undefined) seenIds.delete(oldest);
    }
    seenIds.add(id);
  };

  const invokeCli = (args, {oidc = false, signal, timeoutMs = COMMAND_TIMEOUT_MS} = {}) => {
    const effectiveTimeout = Math.max(1, Number(timeoutMs) || 1);
    const timeoutSignal = AbortSignal.timeout(effectiveTimeout);
    const cliSignal = signal ? AbortSignal.any([timeoutSignal, signal]) : timeoutSignal;
    let promise;
    try {
      if (run) {
        promise = Promise.resolve(run(peer.bin, args, {oidc, signal: cliSignal, timeoutMs: effectiveTimeout}));
      } else {
        const spawnEnv = childEnv(env);
        delete spawnEnv.GITHUB_TOKEN;
        if (oidc) {
          if (tokens.oidcRequestUrl) spawnEnv.ACTIONS_ID_TOKEN_REQUEST_URL = tokens.oidcRequestUrl;
          if (tokens.oidcRequestToken) spawnEnv.ACTIONS_ID_TOKEN_REQUEST_TOKEN = tokens.oidcRequestToken;
        }
        promise = runBinary(peer.bin, args, {
          env: spawnEnv, signal: cliSignal, windowsHide: true, maxBuffer: 4 * 1024 * 1024,
        });
      }
    } catch (error) {
      promise = Promise.reject(error);
    }
    const child = promise?.child;
    const closed = child && typeof child.once === 'function'
      ? new Promise((resolve) => child.once('close', resolve))
      : Promise.resolve();
    const settled = Promise.allSettled([promise, closed]);
    return {promise, settled};
  };

  const hasRuntimeToken = () => Boolean(tokens.runtimeToken || env.ACTIONS_RUNTIME_TOKEN);

  async function handlePublish(request, signal, retain) {
    if (!validProofDigest(request.proof)) return failure('refused', 'invalid proof digest');
    if (!peer.canPublish) return failure('forbidden', 'publishing is not permitted in this job');
    if (!hasRuntimeToken()) return failure('forbidden', 'missing artifact upload token');

    const kh = keyHash(request.key);
    const pairKey = `${kh}:${request.proof}`;
    if (publishedPairs.has(pairKey)) return reply('miss');

    const prevTurn = inFlightKeys.get(kh) ?? Promise.resolve();
    let resolveOwnTurn;
    const ownTurn = new Promise((resolve) => { resolveOwnTurn = resolve; });
    const queueEntry = Promise.allSettled([prevTurn, ownTurn]);
    inFlightKeys.set(kh, queueEntry);

    const started = now();
    const left = () => Math.max(1, limits.publishMs - (now() - started));
    let stage;
    let handedOff = false;
    const cleanupWaiters = [];

    const finishOwnTurn = () => {
      resolveOwnTurn();
      if (inFlightKeys.get(kh) === queueEntry) inFlightKeys.delete(kh);
    };

    try {
      try {
        await within(() => prevTurn.catch(() => {}), left(), 'publish queue', signal);
      } catch (error) {
        if (signal?.aborted || isTimeoutError(error)) return failure('timeout', 'publish timed out');
        return failure('unavailable', 'publish failed');
      }

      if (publishedPairs.has(pairKey)) return reply('miss');
      if (signal?.aborted) return failure('timeout', 'publish cancelled');
      if (now() - started >= limits.publishMs) return failure('timeout', 'publish timed out');

      await mkdir(work, {recursive: true, mode: 0o700});
      stage = await mkdtemp(path.join(work, 'publish-'));
      const into = path.join(stage, 'payload');
      const packArgs = [
        'store', 'pack', '--store', peer.store, '--into', into,
        '--key', request.key, '--proof', request.proof, '--max-bytes', String(limits.payloadBytes),
      ];
      if (peer.outputsStore) packArgs.push('--outputs-store', peer.outputsStore);

      let packOutput;
      const packCall = invokeCli(packArgs, {
        oidc: false, signal, timeoutMs: Math.min(COMMAND_TIMEOUT_MS, left()),
      });
      cleanupWaiters.push(packCall.settled);
      try {
        const res = await packCall.promise;
        await packCall.settled;
        packOutput = typeof res === 'string' ? res : String(res?.stdout ?? '');
      } catch (error) {
        if (signal?.aborted || isTimeoutError(error)) {
          handedOff = true;
          const settlement = Promise.allSettled(cleanupWaiters).finally(async () => {
            if (stage) await rm(stage, {recursive: true, force: true}).catch(() => {});
            finishOwnTurn();
          });
          retain?.(settlement);
          return failure('timeout', 'pack timed out');
        }
        await packCall.settled;
        const detail = `${error?.stdout ?? ''}\n${error?.stderr ?? ''}\n${describe(error)}`;
        return failure('refused', classifyPackFailure(detail));
      }

      const packed = /stoop:\s*packed\s+(\d+)\s+proofs\s+under\s+(\d+)\s+commands([^\r\n]*)/.exec(packOutput);
      if (!packed) return failure('refused', 'pack output unrecognized');
      const proofCount = Number(packed[1]);
      const keyCount = Number(packed[2]);
      if (proofCount === 0) return failure('refused', withGuardCounts(classifyZeroPack(packOutput), packOutput));
      if (proofCount !== 1 || keyCount !== 1) return failure('refused', 'unexpected packed proof count');

      const problem = await verifyPackedPayload(into, request.key, packOutput, limits);
      if (problem) return failure('refused', problem);

      if (peer.canAttest) {
        if (now() - started >= limits.publishMs) return failure('timeout', 'attestation timed out');
        const attestCall = invokeCli(['store', 'attest', '--store', into, '--scope', commandScope(request.key)], {
          oidc: true, signal, timeoutMs: Math.min(COMMAND_TIMEOUT_MS, left()),
        });
        cleanupWaiters.push(attestCall.settled);
        try {
          await attestCall.promise;
          await attestCall.settled;
          await access(path.join(into, 'attest-v1.json'));
        } catch (error) {
          if (signal?.aborted || isTimeoutError(error)) {
            handedOff = true;
            const settlement = Promise.allSettled(cleanupWaiters).finally(async () => {
              if (stage) await rm(stage, {recursive: true, force: true}).catch(() => {});
              finishOwnTurn();
            });
            retain?.(settlement);
            return failure('timeout', 'attestation timed out');
          }
          await attestCall.settled;
          return failure('unavailable', 'attestation failed');
        }
        if ((await directoryBytes(into)) > limits.payloadBytes) {
          return failure('refused', 'payload exceeds size limit');
        }
      }

      const files = await listFiles(into);
      let conflicts = 0;
      for (let slot = 0; conflicts < limits.maxConflicts; slot += 1) {
        const slotName = passArtifactName(peer.version, env, request.key, slot);
        if (takenNames.has(slotName)) continue;
        if (signal?.aborted) return failure('timeout', 'publish cancelled');
        if (now() - started >= limits.publishMs) return failure('timeout', 'artifact upload timed out');

        let releaseSlot;
        try {
          releaseSlot = await transferGate.acquire(left(), signal);
        } catch (error) {
          if (signal?.aborted || isTimeoutError(error)) return failure('timeout', 'artifact upload timed out');
          return failure('unavailable', 'artifact upload unavailable');
        }

        let uploadSettled = false;
        const uploadPromise = Promise.resolve().then(() => (
          api.upload({name: slotName, files, root: into, retentionDays: peer.retentionDays})
        ));
        uploadPromise.then(
          () => { uploadSettled = true; },
          () => { uploadSettled = true; },
        );

        try {
          const uploaded = await within(() => uploadPromise, left(), 'the artifact upload', signal);
          releaseSlot();
          takenNames.add(slotName);
          publishedPairs.add(pairKey);
          if (Number.isSafeInteger(uploaded?.id) && uploaded.id > 0) {
            publishedIds.add(uploaded.id);
            markSeen(uploaded.id);
          } else {
            ownPublishedNamesWithoutId.add(slotName);
          }
          return reply('hit');
        } catch (error) {
          if (!uploadSettled && (signal?.aborted || isTimeoutError(error))) {
            handedOff = true;
            const settlement = Promise.allSettled([
              ...cleanupWaiters,
              uploadPromise.then(
                (uploaded) => {
                  takenNames.add(slotName);
                  publishedPairs.add(pairKey);
                  if (Number.isSafeInteger(uploaded?.id) && uploaded.id > 0) {
                    publishedIds.add(uploaded.id);
                    markSeen(uploaded.id);
                  } else {
                    ownPublishedNamesWithoutId.add(slotName);
                  }
                },
                (uploadError) => {
                  if (isDuplicateUploadError(uploadError)) {
                    takenNames.add(slotName);
                  }
                },
              ),
            ]).finally(async () => {
              releaseSlot();
              if (stage) await rm(stage, {recursive: true, force: true}).catch(() => {});
              finishOwnTurn();
            });
            retain?.(settlement);
            return failure('timeout', signal?.aborted ? 'publish cancelled' : 'artifact upload timed out');
          }

          releaseSlot();
          if (isDuplicateUploadError(error)) {
            takenNames.add(slotName);
            conflicts += 1;
            continue;
          }
          if (isForbiddenError(error)) return failure('forbidden', 'artifact upload denied');
          if (isRateLimitError(error) || error?.name === 'UsageError' || /quota|insufficient usage/i.test(describe(error))) {
            return failure('unavailable', 'artifact upload quota or rate limit reached');
          }
          if (signal?.aborted || isTimeoutError(error)) return failure('timeout', 'artifact upload timed out');
          return failure('unavailable', 'artifact upload failed');
        }
      }

      return failure('unavailable', 'no free pass slot');
    } finally {
      if (!handedOff) {
        if (stage) await rm(stage, {recursive: true, force: true}).catch(() => {});
        finishOwnTurn();
      }
    }
  }

  async function handleFind(request, signal, retain) {
    if (request.more !== undefined && typeof request.more !== 'boolean') {
      return failure('refused', 'invalid more flag');
    }
    const source = request.source;
    if (source !== undefined && (
      !isPlainObject(source)
      || Object.keys(source).length !== 2
      || !Object.hasOwn(source, 'run_id') || !Object.hasOwn(source, 'arch')
      || !Number.isSafeInteger(source.run_id) || source.run_id <= 0
      || !['X64', 'ARM64'].includes(source.arch)
    )) {
      return failure('refused', 'invalid recorded source');
    }
    const token = tokens.githubToken;
    if (!token) return failure('forbidden', 'missing artifact listing token');
    if (listingDeniedMessage) return failure('forbidden', listingDeniedMessage);
    if (rateBlockedUntil && now() < rateBlockedUntil) {
      return failure('unavailable', 'API rate limit reserve reached');
    }

    const started = now();
    const left = () => Math.max(1, limits.lookupMs - (now() - started));
    const kh = `${keyHash(request.key)}:${source ? `${source.run_id}:${source.arch}` : 'any'}`;
    const scope = commandScope(request.key);
    // The caller's deadline and per-request budgets bound a scan, not an
    // arbitrary number of signatures or pages in the repository.
    const maxSlots = limits.maxSlots ?? Infinity;
    const maxPages = limits.maxPages ?? Infinity;
    const maxListCalls = Math.max(1, Number(limits.maxListCalls) || 1);
    const maxAttempts = Math.max(1, Number(limits.maxAttempts) || 1);

    const existing = cursors.get(kh);
    let cursor;
    if (request.more === true && existing && (now() - existing.updatedAt <= limits.lookupMs)) {
      cursor = existing;
    } else {
      cursor = {
        slot: 0,
        page: 1,
        listed: false,
        rawCount: 0,
        slotHadAny: false,
        totalCount: undefined,
        nextUrl: undefined,
        candidates: [],
        index: 0,
        visitedPages: new Set(),
        updatedAt: started,
      };
    }

    const canAdvancePage = (cur) => (
      cur.listed
      && cur.rawCount > 0
      && cur.page < maxPages
      && (Boolean(cur.nextUrl) || (Number.isSafeInteger(cur.totalCount) && cur.totalCount > cur.page * 100))
    );

    const canAdvanceSlot = (cur) => (
      cur.listed && cur.slotHadAny && cur.slot + 1 < maxSlots
    );

    const hasUnseenInPage = (cur) => (
      cur.listed
      && cur.candidates.slice(cur.index).some((candidate) => !seenIds.has(candidate.id) && !publishedIds.has(candidate.id))
    );

    const hasMoreWork = (cur) => (
      !cur.listed || hasUnseenInPage(cur) || canAdvancePage(cur) || canAdvanceSlot(cur)
    );

    let stage;
    let hits = 0;
    let attempts = 0;
    let listCalls = 0;
    let hadTimeout = false;
    let hadUnavailable = false;
    let forbidden = false;
    let rateLimited = false;
    let rateLimitReserve = false;
    let stoppedOnBudget = false;
    let handedOff = false;
    const cleanupWaiters = [];

    const handoffCleanup = (extraPromises) => {
      handedOff = true;
      const settlement = Promise.allSettled([...cleanupWaiters, ...extraPromises]).finally(async () => {
        if (stage) await rm(stage, {recursive: true, force: true}).catch(() => {});
      });
      retain?.(settlement);
    };

    try {
      while (!signal?.aborted) {
        if (hits >= 1) break;
        if (now() - started >= limits.lookupMs) {
          hadTimeout = true;
          break;
        }

        if (!cursor.listed) {
          if (listCalls >= maxListCalls) {
            stoppedOnBudget = true;
            break;
          }
          if (rateBlockedUntil && now() < rateBlockedUntil) {
            rateLimited = true;
            rateLimitReserve = true;
            break;
          }
          const pageKey = `${cursor.slot}:${cursor.page}`;
          if (cursor.visitedPages.has(pageKey)) break;
          cursor.visitedPages.add(pageKey);
          listCalls += 1;

          const slotName = passArtifactName(
            peer.version, source ? {...env, RUNNER_ARCH: source.arch} : env, request.key, cursor.slot,
          );
          const listController = new AbortController();
          const onParentAbort = () => listController.abort();
          signal?.addEventListener('abort', onParentAbort, {once: true});
          const listArgs = {
            env,
            token,
            name: slotName,
            timeoutMs: left(),
            signal: listController.signal,
          };
          if (cursor.page > 1) listArgs.page = cursor.page;
          if (cursor.nextUrl) {
            listArgs.nextUrl = cursor.nextUrl;
            cursor.nextUrl = undefined;
          }

          let listed;
          try {
            listed = await within(
              () => api.list(listArgs),
              left(), 'the artifact listing', signal,
            );
          } catch (error) {
            listController.abort();
            if (isRateLimitError(error)) {
              rateBlockedUntil = rateResetTime(error, now());
              rateLimited = true;
              break;
            }
            if (isListForbiddenError(error)) {
              listingDeniedMessage = 'artifact listing denied';
              forbidden = true;
              break;
            }
            if (signal?.aborted || isTimeoutError(error)) {
              hadTimeout = true;
              break;
            }
            hadUnavailable = true;
            break;
          } finally {
            signal?.removeEventListener('abort', onParentAbort);
          }

          const remaining = listed?.rate?.remaining;
          if (Number.isFinite(remaining) && remaining < limits.minRateRemaining) {
            if (Number.isSafeInteger(listed.rate.reset) && listed.rate.reset > 0) {
              rateBlockedUntil = Math.min(listed.rate.reset * 1000, now() + 3600_000);
            }
            rateLimited = true;
            rateLimitReserve = true;
            break;
          }

          const rawArray = Array.isArray(listed) ? listed : [];
          cursor.listed = true;
          cursor.rawCount = rawArray.length;
          if (rawArray.some((artifact) => artifact?.name === slotName)) cursor.slotHadAny = true;
          const totalCount = Number.isSafeInteger(listed?.totalCount)
            ? listed.totalCount
            : (Number.isSafeInteger(listed?.total_count) ? listed.total_count : undefined);
          cursor.totalCount = totalCount;
          if (rawArray.length > 0 && typeof listed?.nextUrl === 'string') {
            const checked = validateArtifactNextUrl(listed.nextUrl, {
              env, name: slotName, minPage: cursor.page + 1,
            });
            cursor.nextUrl = checked?.url;
          } else {
            cursor.nextUrl = undefined;
          }
          cursor.candidates = pickPassCandidates(rawArray, {
            name: slotName,
            repositoryId: env.GITHUB_REPOSITORY_ID,
            currentRun: env.GITHUB_RUN_ID,
            skipIds: publishedIds,
            skipNamesInCurrentRun: ownPublishedNamesWithoutId,
            seenIds,
            now: now(),
            maxBytes: limits.artifactBytes,
          }).filter((artifact) => !source || artifact.workflow_run.id === source.run_id);
          cursor.index = 0;
          cursor.updatedAt = now();
        }

        while (cursor.index < cursor.candidates.length) {
          if (signal?.aborted) break;
          if (now() - started >= limits.lookupMs) {
            hadTimeout = true;
            break;
          }
          const artifact = cursor.candidates[cursor.index];
          if (seenIds.has(artifact.id) || publishedIds.has(artifact.id)) {
            cursor.index += 1;
            continue;
          }
          if (attempts >= maxAttempts) {
            stoppedOnBudget = true;
            break;
          }

          if (!stage) {
            await mkdir(work, {recursive: true, mode: 0o700});
            stage = await mkdtemp(path.join(work, 'find-'));
          }
          const into = path.join(stage, String(artifact.id));
          await mkdir(into, {recursive: true, mode: 0o700});
          let releaseSlot;
          try {
            releaseSlot = await transferGate.acquire(left(), signal);
          } catch (error) {
            if (signal?.aborted || isTimeoutError(error)) hadTimeout = true;
            else hadUnavailable = true;
            break;
          }

          cursor.index += 1;
          cursor.updatedAt = now();
          attempts += 1;
          let keepIntoForPending = false;

          try {
            let downloadSettled = false;
            const downloadPromise = Promise.resolve().then(() => (
              api.download({env, token, artifact, into, signal})
            ));
            downloadPromise.then(
              () => { downloadSettled = true; },
              () => { downloadSettled = true; },
            );

            try {
              await within(() => downloadPromise, left(), 'the artifact download', signal);
              releaseSlot();
            } catch (error) {
              if (!downloadSettled && (signal?.aborted || isTimeoutError(error))) {
                keepIntoForPending = true;
                hadTimeout = true;
                handoffCleanup([downloadPromise.catch(() => {}).finally(() => releaseSlot())]);
                break;
              }
              releaseSlot();
              if (signal?.aborted) break;
              if (isMissingArtifactError(error)) {
                markSeen(artifact.id);
                continue;
              }
              if (isRateLimitError(error)) {
                rateBlockedUntil = rateResetTime(error, now());
                rateLimited = true;
                break;
              }
              if (isForbiddenError(error)) {
                forbidden = true;
                break;
              }
              if (isTimeoutError(error)) {
                hadTimeout = true;
                continue;
              }
              if (/digest/i.test(describe(error))) {
                markSeen(artifact.id);
                continue;
              }
              hadUnavailable = true;
              continue;
            }

            let payload;
            try {
              payload = await checkPayload(into, limits);
            } catch {
              markSeen(artifact.id);
              continue;
            }
            if (payload.proofs === 0 || (await directoryBytes(into)) > limits.payloadBytes) {
              markSeen(artifact.id);
              continue;
            }
            if (!(await verifyIncomingProofKeys(into, request.key))) {
              markSeen(artifact.id);
              continue;
            }

            const attested = await access(path.join(into, 'attest-v1.json')).then(() => true, () => false);
            if (peer.role !== 'record' || peer.canAttest || attested) {
              const verifyCall = invokeCli(['store', 'verify', '--store', into, '--scope', scope], {
                oidc: false, signal, timeoutMs: Math.min(COMMAND_TIMEOUT_MS, left()),
              });
              cleanupWaiters.push(verifyCall.settled);
              try {
                await verifyCall.promise;
                await verifyCall.settled;
              } catch (error) {
                if (signal?.aborted || isTimeoutError(error)) {
                  keepIntoForPending = true;
                  hadTimeout = true;
                  handoffCleanup([]);
                  break;
                }
                await verifyCall.settled;
                markSeen(artifact.id);
                continue;
              }
            }

            let seeded;
            try {
              seeded = await seedBundles(into, payload.bundles, base);
            } catch {
              markSeen(artifact.id);
              continue;
            }

            let mergeOutput;
            const mergeCall = invokeCli(
              ['store', 'merge', '--store', peer.store, '--from', into, '--key', request.key],
              {oidc: false, signal, timeoutMs: Math.min(COMMAND_TIMEOUT_MS, left())},
            );
            cleanupWaiters.push(mergeCall.settled);
            try {
              const res = await mergeCall.promise;
              await mergeCall.settled;
              mergeOutput = typeof res === 'string' ? res : String(res?.stdout ?? '');
            } catch (error) {
              if (signal?.aborted || isTimeoutError(error)) {
                keepIntoForPending = true;
                hadTimeout = true;
                handoffCleanup([]);
                break;
              }
              await mergeCall.settled;
              markSeen(artifact.id);
              continue;
            }

            const addedMatch = /merged\s+(\d+)\s+new proofs/.exec(mergeOutput);
            const added = addedMatch ? Number(addedMatch[1]) : 0;
            markSeen(artifact.id);
            if (added > 0 || seeded > 0) {
              hits += 1;
              break;
            }
          } finally {
            if (!keepIntoForPending) {
              await rm(into, {recursive: true, force: true}).catch(() => {});
            }
          }
        }

        if (hits >= 1 || signal?.aborted || hadTimeout || rateLimited || forbidden || stoppedOnBudget) break;

        if (canAdvancePage(cursor)) {
          cursor.page += 1;
          cursor.listed = false;
          cursor.candidates = [];
          cursor.index = 0;
          cursor.updatedAt = now();
          continue;
        }
        if (canAdvanceSlot(cursor)) {
          cursor.slot += 1;
          cursor.page = 1;
          cursor.listed = false;
          cursor.rawCount = 0;
          cursor.slotHadAny = false;
          cursor.totalCount = undefined;
          cursor.nextUrl = undefined;
          cursor.candidates = [];
          cursor.index = 0;
          cursor.updatedAt = now();
          continue;
        }
        break;
      }
    } finally {
      if (!handedOff && stage) {
        await Promise.allSettled(cleanupWaiters);
        await rm(stage, {recursive: true, force: true}).catch(() => {});
      }
    }

    if (signal?.aborted) return failure('timeout', 'artifact lookup cancelled');
    if (hits > 0) {
      if (hasMoreWork(cursor)) {
        cursor.updatedAt = now();
        cursors.set(kh, cursor);
        return reply('hit', {more: true});
      }
      cursors.delete(kh);
      return reply('hit');
    }
    if (rateLimited) {
      cursors.delete(kh);
      return failure('unavailable', rateLimitReserve ? 'API rate limit reserve reached' : 'API rate limit reached');
    }
    if (forbidden) {
      cursors.delete(kh);
      return failure('forbidden', listingDeniedMessage || 'artifact download denied');
    }
    if (hadTimeout) return failure('timeout', 'artifact lookup timed out');
    if (stoppedOnBudget && hasMoreWork(cursor)) {
      cursor.updatedAt = now();
      cursors.set(kh, cursor);
      return reply('miss', {more: true});
    }
    if (hadUnavailable) {
      cursors.delete(kh);
      return failure('unavailable', 'artifact download unavailable');
    }
    cursors.delete(kh);
    return reply('miss');
  }

  return async function handlePeerRequest(request, signal, retain) {
    if (!isPlainObject(request)) return failure('refused', 'invalid request');
    if (!peer?.enabled) return failure('refused', 'peer relay is disabled');
    if (!peer.bin || !peer.store) return failure('unavailable', 'peer relay is not configured');
    if (hasForbiddenField(request)) return failure('refused', 'unexpected request field');
    if (!validCliKey(request.key)) return failure('refused', 'invalid key');
    if (request.op === 'pass-find') return handleFind(request, signal, retain);
    if (request.op === 'pass-publish' && request.source === undefined) return handlePublish(request, signal, retain);
    return failure('refused', 'unknown peer operation');
  };
}
