import {cp, lstat, mkdir, mkdtemp, rm} from 'node:fs/promises';
import net from 'node:net';
import path from 'node:path';
import {CacheUnavailable} from './cache-backend.js';
import {safe} from './log.js';
import {createPeerCourier} from './peer-relay.js';
import {cachePaths} from './store.js';
import {ArchiveRefusal, unpack} from './unpack.js';

/** One cache entry per set of outputs, named by the digest of what is in it. */
export const BUNDLE_PREFIX = 'stoop-outputs-v2-';

const MAX_REQUEST_BYTES = 64 * 1024;
const REQUEST_TIMEOUT_MS = 10000;
const FETCH_LIMITS = {
  maxCompressedBytes: 5 * 1024 ** 3,
  maxUnpackedBytes: 4 * 1024 ** 3 + 64 * 1024 ** 2,
  maxEntries: 300000,
  timeoutMs: 600000,
};
const MAX_PARALLEL_FETCHES = 2;

/** @param {string} content 64 hex digits, the content digest of the outputs */
export function bundleKey(content) {
  return `${BUNDLE_PREFIX}${content}`;
}

/**
 * The directory that names a bundle's cache version and the member paths inside its archive. Nothing
 * lives here between operations: an upload fills it, saves it and empties it again.
 * @param {string} base
 */
export function bundleDirectory(base) {
  return path.join(base, 'outputs-bundle');
}

/** @param {string} base */
export function bundlePaths(base) {
  return cachePaths(bundleDirectory(base));
}

const reply = (status, extra = {}) => ({status, ...extra});

function failure(kind, message) {
  const text = safe(message).replace(/https?:\/\/\S+/gi, '<url>').replace(/\s+/g, ' ').trim().slice(0, 200);
  return reply('error', {kind, message: text || 'no detail'});
}

/** Every failure is one of four kinds; the CLI reports them apart from a miss and runs the command for each. */
export function classify(error) {
  const message = error instanceof Error ? error.message : String(error);
  if (error instanceof ArchiveRefusal) return failure('refused', message);
  if (/\b403\b|forbidden|read denied/i.test(message)) return failure('forbidden', message);
  if (error?.name === 'AbortError' || error?.name === 'TimeoutError' || /timed out|timeout/i.test(message)) {
    return failure('timeout', message);
  }
  if (error instanceof CacheUnavailable) return failure('unavailable', message);
  return failure('unavailable', message);
}

/**
 * Checks a request before anything is fetched. `into` must be a name the CLI chose under the
 * relay's own incoming directory and must not exist, so a request cannot aim an unpack elsewhere.
 * @returns {Promise<string | undefined>} the reason it is refused
 */
async function refusal(request, incoming) {
  if (typeof request !== 'object' || request === null || request.op !== 'fetch') return 'unknown operation';
  if (typeof request.content !== 'string' || !/^[0-9a-f]{64}$/.test(request.content)) return 'invalid content digest';
  const into = request.into;
  if (typeof into !== 'string' || !path.isAbsolute(into) || path.dirname(into) !== incoming
      || !/^fetch-\d+-\d+$/.test(path.basename(into))) {
    return 'the staging directory is not a fresh child of the incoming directory';
  }
  try {
    await lstat(into);
    return 'the staging directory already exists';
  } catch (error) {
    if (error?.code !== 'ENOENT') return 'the staging directory cannot be checked';
  }
  return undefined;
}

/**
 * Answers one fetch: the bundle for a set of outputs, unpacked into the directory the CLI chose. A hit
 * promises files, not trust: the CLI verifies every digest before any file enters its store.
 * A bundle another ref shared is answered from `seed`, a directory of unpacked bundles named by
 * digest, before the cache is asked.
 * @param {{request: any, cacheApi: any, base: string, work: string, incoming: string, workspace: string,
 *          seed?: string, signal?: AbortSignal, unpackArchive?: Function, limits?: object}} options
 */
export async function fetchBundle(options) {
  const {request, cacheApi, base, work, incoming, workspace, seed, signal = new AbortController().signal,
    unpackArchive = unpack, limits = {}} = options;
  const refused = await refusal(request, incoming);
  if (refused) return failure('unavailable', refused);
  if (seed) {
    const seeded = path.join(seed, request.content);
    let present = false;
    try {
      present = (await lstat(seeded)).isDirectory();
    } catch {
      // Not shared: the cache is next.
    }
    if (present) {
      try {
        await cp(seeded, request.into, {recursive: true, dereference: false, errorOnExist: true});
        return reply('hit');
      } catch {
        await rm(request.into, {recursive: true, force: true});
      }
    }
  }
  const {maxCompressedBytes, maxUnpackedBytes, maxEntries, timeoutMs} = {...FETCH_LIMITS, ...limits};
  const key = bundleKey(request.content);
  let staging;
  try {
    const found = await cacheApi.resolve({key, prefix: key}, bundlePaths(base));
    signal.throwIfAborted();
    // The cache may answer a longer key that starts with this one; only the entry itself is the bundle.
    if (!found || found.key !== key) return reply('miss');
    await mkdir(work, {recursive: true, mode: 0o700});
    staging = await mkdtemp(path.join(work, 'fetch-'));
    const archive = path.join(staging, 'archive');
    await cacheApi.download(found.location, archive, {maxBytes: maxCompressedBytes, timeoutMs, signal});
    signal.throwIfAborted();
    await unpackArchive(archive, request.into, bundleDirectory(base), workspace, {maxUnpackedBytes, maxEntries, signal});
    return reply('hit');
  } catch (error) {
    await rm(request.into, {recursive: true, force: true});
    return classify(error);
  } finally {
    if (staging) await rm(staging, {recursive: true, force: true});
  }
}

function frame(value) {
  const body = Buffer.from(JSON.stringify(value), 'utf8');
  const prefix = Buffer.alloc(4);
  prefix.writeUInt32BE(body.length);
  return Buffer.concat([prefix, body]);
}

/** Collects one length-prefixed JSON request; resolves null if the peer leaves without sending one. */
function readRequest(socket) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    let expected;
    const finish = (error, value) => {
      socket.off('data', onData);
      socket.off('end', onEnd);
      socket.off('close', onEnd);
      socket.off('error', onError);
      socket.off('timeout', onTimeout);
      socket.setTimeout(0);
      if (error) reject(error);
      else resolve(value);
    };
    const onData = (chunk) => {
      chunks.push(chunk);
      const all = Buffer.concat(chunks);
      if (expected === undefined && all.length >= 4) {
        expected = all.readUInt32BE(0);
        if (expected < 1 || expected > MAX_REQUEST_BYTES) return finish(new Error('invalid frame length'));
      }
      if (expected !== undefined && all.length >= 4 + expected) {
        try {
          finish(undefined, JSON.parse(all.subarray(4, 4 + expected).toString('utf8')));
        } catch {
          finish(new Error('invalid request'));
        }
      }
    };
    const onEnd = () => finish(undefined, null);
    const onError = (error) => finish(error);
    const onTimeout = () => finish(new Error('request timed out'));
    socket.setTimeout(REQUEST_TIMEOUT_MS);
    socket.on('data', onData);
    socket.once('end', onEnd);
    socket.once('close', onEnd);
    socket.once('error', onError);
    socket.once('timeout', onTimeout);
  });
}

/**
 * Serves fetch requests on a Unix socket. A connection that goes away mid-fetch aborts it, so a CLI
 * that gave up does not leave a download running. Handlers may pass unsettled background transfer
 * promises to `retain(promise)` so the concurrency slot stays held until those transfers settle.
 * @param {{socket: string, handle: (request: any, signal: AbortSignal, retain?: (promise: Promise<any>) => void) => Promise<object>}} options
 * @returns {Promise<net.Server>}
 */
export function serveRelay({socket, handle}) {
  let active = 0;
  const waiting = [];
  // A finishing fetch hands its slot straight to the next waiter, so the limit is never exceeded.
  const turn = async () => {
    if (active < MAX_PARALLEL_FETCHES) {
      active += 1;
      return;
    }
    await new Promise((resolve) => waiting.push(resolve));
  };
  const done = () => {
    const next = waiting.shift();
    if (next) next();
    else active -= 1;
  };
  const server = net.createServer(async (connection) => {
    const controller = new AbortController();
    let answered = false;
    connection.on('error', () => controller.abort());
    connection.on('close', () => {
      if (!answered) controller.abort();
    });
    let request;
    try {
      request = await readRequest(connection);
    } catch (error) {
      connection.end(frame(failure('unavailable', error.message)));
      return;
    }
    if (request === null) {
      connection.destroy();
      return;
    }
    await turn();
    const retained = [];
    const retain = (promise) => {
      if (promise && typeof promise.then === 'function') {
        retained.push(Promise.resolve(promise).catch(() => {}));
      }
    };
    let response;
    try {
      response = controller.signal.aborted ? undefined : await handle(request, controller.signal, retain);
    } catch (error) {
      response = classify(error);
    } finally {
      if (retained.length === 0) {
        done();
      } else {
        Promise.allSettled(retained).finally(done);
      }
    }
    answered = true;
    if (response && !connection.destroyed) connection.end(frame(response));
    else connection.destroy();
  });
  return new Promise((resolve, reject) => {
    server.once('error', reject);
    server.listen(socket, () => {
      server.off('error', reject);
      resolve(server);
    });
  });
}

/**
 * Creates the relay request dispatcher shared by the detached relay daemon and its tests.
 * Routes `fetch` to output bundle retrieval and `pass-find`/`pass-publish` to the peer courier.
 */
export function createRelayDispatcher(options) {
  const {
    cacheApi, shareApi, env = process.env, base, work, incoming, workspace, seed,
    cacheEnabled = true, peer = {enabled: false}, tokens = {}, run, limits, now, unpackArchive,
  } = options;
  const handlePeer = createPeerCourier({
    api: shareApi, env, base, work, peer, tokens, run, limits, now,
  });
  return async function dispatch(request, signal, retain) {
    if (typeof request !== 'object' || request === null || Array.isArray(request)) {
      return failure('refused', 'invalid request');
    }
    if (request.op === 'fetch') {
      if (!cacheEnabled) {
        const refused = await refusal(request, incoming);
        if (refused) return failure('unavailable', refused);
        if (seed) {
          const seeded = path.join(seed, request.content);
          let present = false;
          try {
            present = (await lstat(seeded)).isDirectory();
          } catch {
            // Not seeded.
          }
          if (present) {
            try {
              await cp(seeded, request.into, {recursive: true, dereference: false, errorOnExist: true});
              return reply('hit');
            } catch {
              await rm(request.into, {recursive: true, force: true});
            }
          }
        }
        return failure('unavailable', 'cache service is unavailable');
      }
      return fetchBundle({request, cacheApi, base, work, incoming, workspace, seed, signal, unpackArchive, limits});
    }
    if (request.op === 'pass-find' || request.op === 'pass-publish') {
      return handlePeer(request, signal, retain);
    }
    return failure('refused', 'unknown operation');
  };
}
