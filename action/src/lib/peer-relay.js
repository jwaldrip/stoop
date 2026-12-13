import {access, mkdir, mkdtemp, readdir, readFile, rm} from 'node:fs/promises';
import path from 'node:path';
import {childEnv} from './child-env.js';
import {runBinary} from './install.js';
import {describe} from './log.js';
import {
  checkPayload, commandScope, directoryBytes, listFiles, passArtifactName, pickPassCandidates,
  RELAY_LIMITS, seedBundles, ShareUnavailable, validCliKey, validProofDigest,
} from './relay-artifacts.js';

const COMMAND_TIMEOUT_MS = 30000;
const MAX_SEEN_IDS = 4096;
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
    || (error instanceof ShareUnavailable && /timed out/i.test(error.message))
    || /timed out|timeout/i.test(describe(error));
}

function isDuplicateUploadError(error) {
  return Number(error?.status) === 409 || /already exists|conflict/i.test(describe(error));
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
 * requests supply only `op`, `key`, and `proof`.
 */
export function createPeerCourier(options) {
  const {
    api, env = process.env, base, work, peer = {enabled: false},
    tokens = {}, run, limits: limitOverrides, now = Date.now,
  } = options;
  const limits = {...RELAY_LIMITS, ...limitOverrides};
  const publishedNames = new Set();
  const publishedIds = new Set();
  const seenIds = new Set();
  const inFlightPublishes = new Map();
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

  const runCli = async (args, {oidc = false, signal, timeoutMs = COMMAND_TIMEOUT_MS} = {}) => {
    if (run) return run(peer.bin, args, {oidc, signal, timeoutMs});
    const spawnEnv = childEnv(env);
    delete spawnEnv.GITHUB_TOKEN;
    if (oidc) {
      if (tokens.oidcRequestUrl) spawnEnv.ACTIONS_ID_TOKEN_REQUEST_URL = tokens.oidcRequestUrl;
      if (tokens.oidcRequestToken) spawnEnv.ACTIONS_ID_TOKEN_REQUEST_TOKEN = tokens.oidcRequestToken;
    }
    return runBinary(peer.bin, args, {
      env: spawnEnv, signal, timeout: timeoutMs, windowsHide: true, maxBuffer: 4 * 1024 * 1024,
    });
  };

  const hasRuntimeToken = () => Boolean(tokens.runtimeToken || env.ACTIONS_RUNTIME_TOKEN);

  async function handlePublish(request, signal) {
    if (!validProofDigest(request.proof)) return failure('refused', 'invalid proof digest');
    if (!peer.canPublish) return failure('forbidden', 'publishing is not permitted in this job');
    if (!hasRuntimeToken()) return failure('forbidden', 'missing artifact upload token');

    const artifactName = passArtifactName(peer.version, env, request.key);
    if (publishedNames.has(artifactName)) return reply('miss');

    const active = inFlightPublishes.get(artifactName);
    if (active) {
      await active.catch(() => {});
      if (signal?.aborted) return failure('timeout', 'publish cancelled');
      if (publishedNames.has(artifactName)) return reply('miss');
    }

    const execute = async () => {
      const started = now();
      const left = () => Math.max(1000, limits.publishMs - (now() - started));
      let stage;
      try {
        await mkdir(work, {recursive: true, mode: 0o700});
        stage = await mkdtemp(path.join(work, 'publish-'));
        const into = path.join(stage, 'payload');
        const packArgs = [
          'store', 'pack', '--store', peer.store, '--into', into,
          '--key', request.key, '--proof', request.proof, '--max-bytes', String(limits.payloadBytes),
        ];
        if (peer.outputsStore) packArgs.push('--outputs-store', peer.outputsStore);

        let packOutput;
        try {
          const res = await runCli(packArgs, {oidc: false, signal, timeoutMs: Math.min(COMMAND_TIMEOUT_MS, left())});
          packOutput = typeof res === 'string' ? res : String(res?.stdout ?? '');
        } catch (error) {
          if (signal?.aborted || isTimeoutError(error)) return failure('timeout', 'pack timed out');
          const detail = `${error?.stdout ?? ''}\n${error?.stderr ?? ''}\n${describe(error)}`;
          return failure('refused', classifyPackFailure(detail));
        }

        const packed = /stoop:\s*packed\s+(\d+)\s+proofs\s+under\s+(\d+)\s+commands([^\r\n]*)/.exec(packOutput);
        if (!packed) return failure('refused', 'pack output unrecognized');
        const proofCount = Number(packed[1]);
        const keyCount = Number(packed[2]);
        if (proofCount === 0) return failure('refused', classifyZeroPack(packOutput));
        if (proofCount !== 1 || keyCount !== 1) return failure('refused', 'unexpected packed proof count');

        const problem = await verifyPackedPayload(into, request.key, packOutput, limits);
        if (problem) return failure('refused', problem);

        if (peer.canAttest) {
          try {
            await runCli(['store', 'attest', '--store', into, '--scope', commandScope(request.key)], {
              oidc: true, signal, timeoutMs: Math.min(COMMAND_TIMEOUT_MS, left()),
            });
            await access(path.join(into, 'attest-v1.json'));
          } catch (error) {
            if (signal?.aborted || isTimeoutError(error)) return failure('timeout', 'attestation timed out');
            return failure('unavailable', 'attestation failed');
          }
          if ((await directoryBytes(into)) > limits.payloadBytes) {
            return failure('refused', 'payload exceeds size limit');
          }
        }

        const files = await listFiles(into);
        try {
          const uploaded = await within(
            () => api.upload({name: artifactName, files, root: into, retentionDays: peer.retentionDays}),
            left(), 'the artifact upload', signal,
          );
          publishedNames.add(artifactName);
          if (Number.isSafeInteger(uploaded?.id) && uploaded.id > 0) {
            publishedIds.add(uploaded.id);
            markSeen(uploaded.id);
          }
          return reply('hit');
        } catch (error) {
          if (isDuplicateUploadError(error)) {
            publishedNames.add(artifactName);
            return reply('miss');
          }
          if (isForbiddenError(error)) return failure('forbidden', 'artifact upload denied');
          if (isRateLimitError(error) || error?.name === 'UsageError' || /quota|insufficient usage/i.test(describe(error))) {
            return failure('unavailable', 'artifact upload quota or rate limit reached');
          }
          if (signal?.aborted || isTimeoutError(error)) return failure('timeout', 'artifact upload timed out');
          return failure('unavailable', 'artifact upload failed');
        }
      } finally {
        if (stage) await rm(stage, {recursive: true, force: true}).catch(() => {});
      }
    };

    const pending = execute();
    inFlightPublishes.set(artifactName, pending);
    try {
      return await pending;
    } finally {
      if (inFlightPublishes.get(artifactName) === pending) inFlightPublishes.delete(artifactName);
    }
  }

  async function handleFind(request, signal) {
    const token = tokens.githubToken;
    if (!token) return failure('forbidden', 'missing artifact listing token');
    if (listingDeniedMessage) return failure('forbidden', listingDeniedMessage);
    if (rateBlockedUntil && now() < rateBlockedUntil) {
      return failure('unavailable', 'API rate limit reserve reached');
    }

    const started = now();
    const left = () => Math.max(1000, limits.lookupMs - (now() - started));
    const name = passArtifactName(peer.version, env, request.key);
    const scope = commandScope(request.key);

    let listed;
    try {
      listed = await within(
        () => api.list({env, token, name, timeoutMs: left(), signal}),
        left(), 'the artifact listing', signal,
      );
    } catch (error) {
      if (isRateLimitError(error)) {
        rateBlockedUntil = rateResetTime(error, now());
        return failure('unavailable', 'API rate limit reached');
      }
      if (isListForbiddenError(error)) {
        listingDeniedMessage = 'artifact listing denied';
        return failure('forbidden', listingDeniedMessage);
      }
      if (signal?.aborted || isTimeoutError(error)) return failure('timeout', 'artifact listing timed out');
      return failure('unavailable', 'artifact listing unavailable');
    }

    const remaining = listed?.rate?.remaining;
    if (Number.isFinite(remaining) && remaining < limits.minRateRemaining) {
      if (Number.isSafeInteger(listed.rate.reset) && listed.rate.reset > 0) {
        rateBlockedUntil = Math.min(listed.rate.reset * 1000, now() + 3600_000);
      }
      return failure('unavailable', 'API rate limit reserve reached');
    }

    const candidates = pickPassCandidates(listed, {
      name,
      repositoryId: env.GITHUB_REPOSITORY_ID,
      currentRun: env.GITHUB_RUN_ID,
      skipIds: publishedIds,
      skipNamesInCurrentRun: publishedNames,
      seenIds,
      now: now(),
      maxBytes: limits.artifactBytes,
    });
    if (candidates.length === 0) return reply('miss');

    let stage;
    let hits = 0;
    let attempts = 0;
    let nextIndex = 0;
    let hadTimeout = false;
    let hadUnavailable = false;
    let forbidden = false;
    let rateLimited = false;

    try {
      await mkdir(work, {recursive: true, mode: 0o700});
      stage = await mkdtemp(path.join(work, 'find-'));

      for (let i = 0; i < candidates.length; i += 1) {
        if (signal?.aborted) break;
        if (now() - started >= limits.lookupMs) {
          hadTimeout = true;
          break;
        }
        if (hits >= limits.candidates || attempts >= limits.maxAttempts) break;

        nextIndex = i + 1;
        attempts += 1;
        const artifact = candidates[i];
        const into = path.join(stage, String(artifact.id));

        try {
          await mkdir(into, {recursive: true, mode: 0o700});
          try {
            await within(
              () => api.download({env, token, artifact, into, signal}),
              left(), 'the artifact download', signal,
            );
          } catch (error) {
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
            try {
              await runCli(['store', 'verify', '--store', into, '--scope', scope], {
                oidc: false, signal, timeoutMs: Math.min(COMMAND_TIMEOUT_MS, left()),
              });
            } catch (error) {
              if (signal?.aborted || isTimeoutError(error)) {
                hadTimeout = true;
                break;
              }
              markSeen(artifact.id);
              continue;
            }
          }

          let mergeOutput;
          try {
            const res = await runCli(['store', 'merge', '--store', peer.store, '--from', into], {
              oidc: false, signal, timeoutMs: Math.min(COMMAND_TIMEOUT_MS, left()),
            });
            mergeOutput = typeof res === 'string' ? res : String(res?.stdout ?? '');
          } catch (error) {
            if (signal?.aborted || isTimeoutError(error)) {
              hadTimeout = true;
              break;
            }
            markSeen(artifact.id);
            continue;
          }

          const addedMatch = /merged\s+(\d+)\s+new proofs/.exec(mergeOutput);
          const added = addedMatch ? Number(addedMatch[1]) : 0;
          const seeded = await seedBundles(into, payload.bundles, base);
          markSeen(artifact.id);
          if (added > 0 || seeded > 0) hits += 1;
        } finally {
          await rm(into, {recursive: true, force: true}).catch(() => {});
        }
      }
    } finally {
      if (stage) await rm(stage, {recursive: true, force: true}).catch(() => {});
    }

    if (signal?.aborted) return failure('timeout', 'artifact lookup cancelled');
    const more = candidates.slice(nextIndex).some((candidate) => !seenIds.has(candidate.id));
    if (hits > 0) return more ? reply('hit', {more: true}) : reply('hit');
    if (rateLimited) return failure('unavailable', 'API rate limit reached');
    if (forbidden) return failure('forbidden', 'artifact download denied');
    if (hadTimeout) return failure('timeout', 'artifact lookup timed out');
    if (hadUnavailable) return failure('unavailable', 'artifact download unavailable');
    return reply('miss');
  }

  return async function handlePeerRequest(request, signal) {
    if (!isPlainObject(request)) return failure('refused', 'invalid request');
    if (!peer?.enabled) return failure('refused', 'peer relay is disabled');
    if (!peer.bin || !peer.store) return failure('unavailable', 'peer relay is not configured');
    if (hasForbiddenField(request)) return failure('refused', 'unexpected request field');
    if (!validCliKey(request.key)) return failure('refused', 'invalid key');
    if (request.op === 'pass-find') return handleFind(request, signal);
    if (request.op === 'pass-publish') return handlePublish(request, signal);
    return failure('refused', 'unknown peer operation');
  };
}
