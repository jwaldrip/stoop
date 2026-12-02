import {createReadStream} from 'node:fs';
import {lstat, mkdir, open, rm} from 'node:fs/promises';
import path from 'node:path';
import {isLocalMetricsDirectory, isLocalMetricsMember} from './store.js';
import {constants, createGunzip, createZstdDecompress} from 'node:zlib';

/** Raised for every archive the unpacker refuses. Its message never echoes archive contents. */
export class ArchiveRefusal extends Error {}

const BLOCK = 512;
const CHUNK = 65536;
const MAX_METADATA_BYTES = 65536;
const DEFAULT_LIMITS = {maxUnpackedBytes: 1024 ** 3, maxEntries: 262144, maxPathBytes: 4096};
const GZIP_MAGIC = Buffer.from([0x1f, 0x8b]);
const ZSTD_MAGIC = Buffer.from([0x28, 0xb5, 0x2f, 0xfd]);
const USTAR_MAGIC = Buffer.from('ustar\0', 'ascii');
const TYPE_FILE = 0x00;
const TYPE_REGULAR = 0x30;
const TYPE_DIRECTORY = 0x35;
const TYPE_PAX = 0x78;
const TYPE_GLOBAL_PAX = 0x67;
const TYPE_LONG_NAME = 0x4c;
const decoder = new TextDecoder('utf-8', {fatal: true});

function refuse(reason) {
  throw new ArchiveRefusal(reason);
}

function decode(bytes) {
  try {
    return decoder.decode(bytes);
  } catch {
    return refuse('a name is not UTF-8');
  }
}

function field(header, start, length) {
  const bytes = header.subarray(start, start + length);
  const end = bytes.indexOf(0);
  return decode(end === -1 ? bytes : bytes.subarray(0, end));
}

function octal(header, start, length, label) {
  if ((header[start] & 0x80) !== 0) refuse(`invalid ${label}`);
  const text = field(header, start, length).trim();
  if (text === '') return 0;
  if (!/^[0-7]+$/.test(text)) refuse(`invalid ${label}`);
  const value = Number.parseInt(text, 8);
  if (!Number.isSafeInteger(value)) refuse(`invalid ${label}`);
  return value;
}

function isZero(block) {
  return block.every((byte) => byte === 0);
}

function padding(size) {
  return (BLOCK - (size % BLOCK)) % BLOCK;
}

function checkChecksum(header) {
  const expected = octal(header, 148, 8, 'header checksum');
  let actual = 0;
  for (let i = 0; i < BLOCK; i++) actual += i >= 148 && i < 156 ? 0x20 : header[i];
  if (actual !== expected) refuse('bad tar header checksum');
}

/**
 * Pax records read `LENGTH KEY=VALUE\n`. Only `path` and `size` are honored. `linkpath` and GNU sparse
 * keys refuse the archive, because they change what a member is or how its data is laid out.
 */
function parsePax(data) {
  const values = {};
  let position = 0;
  while (position < data.length) {
    const space = data.indexOf(0x20, position);
    if (space === -1) refuse('malformed pax record');
    const digits = data.subarray(position, space).toString('ascii');
    if (!/^[1-9][0-9]*$/.test(digits)) refuse('malformed pax record');
    const end = position + Number(digits);
    if (!Number.isSafeInteger(end) || end > data.length || end - 1 <= space || data[end - 1] !== 0x0a) {
      refuse('malformed pax record');
    }
    const record = data.subarray(space + 1, end - 1);
    const equals = record.indexOf(0x3d);
    if (equals < 1) refuse('malformed pax record');
    const key = record.subarray(0, equals).toString('ascii');
    if (key === 'linkpath') refuse('pax linkpath is not allowed');
    if (key.startsWith('GNU.sparse.')) refuse('pax sparse entries are not allowed');
    if (key === 'path' || key === 'size') values[key] = decode(record.subarray(equals + 1));
    position = end;
  }
  return values;
}

/** Reads exact byte counts from a decompressed stream. Every read stops once its signal is aborted. */
class ChunkReader {
  #chunks;
  #signal;
  #chunk = Buffer.alloc(0);
  #offset = 0;

  constructor(stream, signal) {
    this.#chunks = stream[Symbol.asyncIterator]();
    this.#signal = signal;
  }

  async take(length) {
    const out = Buffer.allocUnsafe(length);
    let filled = 0;
    while (filled < length) {
      this.#signal.throwIfAborted();
      if (this.#offset === this.#chunk.length) {
        const next = await this.#chunks.next();
        if (next.done) refuse('the archive ends early');
        this.#chunk = next.value;
        this.#offset = 0;
        continue;
      }
      const count = Math.min(length - filled, this.#chunk.length - this.#offset);
      this.#chunk.copy(out, filled, this.#offset, this.#offset + count);
      this.#offset += count;
      filled += count;
    }
    return out;
  }

  async finish() {
    for (;;) {
      this.#signal.throwIfAborted();
      if ((await this.#chunks.next()).done) return;
    }
  }
}

/** The member's name, from the pax path, a GNU long name, or the ustar name fields. */
function memberName(header, pax, longName, limits) {
  let name = pax.path ?? longName;
  if (name === undefined) {
    const prefix = header.subarray(257, 263).equals(USTAR_MAGIC) ? field(header, 345, 155) : '';
    const base = field(header, 0, 100);
    name = prefix ? `${prefix}/${base}` : base;
  }
  if (Buffer.byteLength(name, 'utf8') > limits.maxPathBytes) refuse('a member path is too long');
  if (/[\\\0:]/.test(name)) refuse('a member path has a forbidden character');
  return name;
}

/** The member's path inside the store. Returns '' for the store itself. */
function relativeMember(name, prefix, isDirectory) {
  const trimmed = isDirectory && name.endsWith('/') ? name.slice(0, -1) : name;
  if (trimmed === prefix) return '';
  if (!trimmed.startsWith(`${prefix}/`)) refuse('a member is outside the store');
  const relative = trimmed.slice(prefix.length + 1);
  if (relative.split('/').some((part) => part === '' || part === '.' || part === '..')) {
    refuse('a member path escapes the store');
  }
  return relative;
}

/** Creates each directory in `parts` under `stage` with mode 0700. Never follows a link: none is ever created. */
async function mkdirPrivate(stage, parts, signal) {
  let current = stage;
  for (const part of parts) {
    signal.throwIfAborted();
    current = path.join(current, part);
    try {
      await mkdir(current, {mode: 0o700});
    } catch (error) {
      if (error.code !== 'EEXIST') throw error;
      if (!(await lstat(current)).isDirectory()) refuse('a member conflicts with a file');
    }
  }
}

async function writeMember(reader, destination, size, mtime, signal) {
  signal.throwIfAborted();
  const file = await open(destination, 'wx', 0o600);
  try {
    for (let remaining = size; remaining > 0;) {
      signal.throwIfAborted();
      const chunk = await reader.take(Math.min(remaining, CHUNK));
      await file.writeFile(chunk);
      remaining -= chunk.length;
    }
    await file.utimes(mtime, mtime);
  } finally {
    await file.close();
  }
}

async function readEntries(reader, stage, prefix, limits, signal) {
  const seen = new Set();
  let entries = 0;
  let unpacked = 0;
  let pax = {};
  let longName;
  let metricsFile = false;
  let metricsDescendants = false;
  for (;;) {
    signal.throwIfAborted();
    const header = await reader.take(BLOCK);
    if (isZero(header)) {
      if (!isZero(await reader.take(BLOCK))) refuse('the archive has data after its end marker');
      return;
    }
    if (++entries > limits.maxEntries) refuse('the archive has too many entries');
    checkChecksum(header);
    const type = header[156];
    const declared = octal(header, 124, 12, 'entry size');
    if (type === TYPE_PAX || type === TYPE_GLOBAL_PAX || type === TYPE_LONG_NAME) {
      if (type === TYPE_GLOBAL_PAX) refuse('global pax headers are not allowed');
      if (declared > MAX_METADATA_BYTES) refuse('a metadata entry is too large');
      const data = await reader.take(declared);
      await reader.take(padding(declared));
      if (type === TYPE_PAX) pax = {...pax, ...parsePax(data)};
      if (type === TYPE_LONG_NAME) longName = decode(data).replace(/\0+$/, '');
      continue;
    }
    if (type !== TYPE_FILE && type !== TYPE_REGULAR && type !== TYPE_DIRECTORY) {
      refuse('an unsupported member type');
    }
    let size = declared;
    if (pax.size !== undefined) {
      if (!/^[0-9]+$/.test(pax.size)) refuse('malformed pax size');
      size = Number(pax.size);
      if (!Number.isSafeInteger(size)) refuse('malformed pax size');
    }
    const isDirectory = type === TYPE_DIRECTORY;
    const relative = relativeMember(memberName(header, pax, longName, limits), prefix, isDirectory);
    const mtime = octal(header, 136, 12, 'entry mtime');
    pax = {};
    longName = undefined;
    if (seen.has(relative)) refuse('a member appears twice');
    seen.add(relative);
    if (isDirectory && size !== 0) refuse('a directory has data');
    if (size > limits.maxUnpackedBytes - unpacked) refuse('the archive is too large when unpacked');
    unpacked += size;
    const metricsRoot = isLocalMetricsDirectory(relative, 'directory');
    const localMetrics = isLocalMetricsMember(relative, isDirectory);
    if (metricsRoot && !isDirectory) {
      if (metricsDescendants) refuse('a member conflicts with a file');
      metricsFile = true;
    } else if (localMetrics && !metricsRoot) {
      if (metricsFile) refuse('a member conflicts with a file');
      metricsDescendants = true;
    }
    if (localMetrics) {
      for (let remaining = size; remaining > 0;) {
        const count = Math.min(remaining, CHUNK);
        await reader.take(count);
        remaining -= count;
      }
      await reader.take(padding(size));
      continue;
    }
    const parts = relative === '' ? [] : relative.split('/');
    if (isDirectory) {
      await mkdirPrivate(stage, parts, signal);
    } else {
      if (parts.length === 0) refuse('the store itself is not a directory');
      await mkdirPrivate(stage, parts.slice(0, -1), signal);
      await writeMember(reader, path.join(stage, ...parts), size, mtime, signal);
    }
    await reader.take(padding(size));
  }
}

/** The store's path relative to the workspace, with forward slashes, which is how the toolkit names members. */
function memberPrefix(store, workspace) {
  const relative = path.relative(workspace, store);
  if (relative === '' || path.isAbsolute(relative)) refuse('the store is not under the workspace');
  return relative.split(path.sep).join('/');
}

async function compressionOf(archive) {
  const file = await open(archive, 'r');
  try {
    const magic = Buffer.alloc(4);
    const {bytesRead} = await file.read(magic, 0, 4, 0);
    if (bytesRead >= 2 && magic.subarray(0, 2).equals(GZIP_MAGIC)) return 'gzip';
    if (bytesRead === 4 && magic.equals(ZSTD_MAGIC)) return 'zstd';
    return refuse('the archive is neither gzip nor zstd');
  } finally {
    await file.close();
  }
}

/**
 * Unpacks a toolkit cache archive into `stage`, a directory this call creates. The archive is read as
 * data only: no tar binary, no links, and no member outside `store`. A refusal, or an aborted signal,
 * removes `stage`. The caller owns the deadline; this function only honors the signal.
 * @param {string} archive
 * @param {string} stage
 * @param {string} store
 * @param {string} workspace
 * @param {{maxUnpackedBytes?: number, maxEntries?: number, maxPathBytes?: number, signal?: AbortSignal}} [overrides]
 */
export async function unpack(archive, stage, store, workspace, overrides = {}) {
  const {signal = new AbortController().signal, ...options} = overrides;
  const limits = {...DEFAULT_LIMITS, ...options};
  let input;
  let decompressor;
  let created = false;
  const stop = () => {
    input?.destroy();
    decompressor?.destroy();
  };
  signal.addEventListener('abort', stop, {once: true});
  try {
    const prefix = memberPrefix(store, workspace);
    const compression = await compressionOf(archive);
    signal.throwIfAborted();
    await mkdir(stage, {mode: 0o700});
    created = true;
    signal.throwIfAborted();
    input = createReadStream(archive);
    decompressor = compression === 'gzip'
      ? createGunzip()
      : createZstdDecompress({params: {[constants.ZSTD_d_windowLogMax]: 30}});
    input.on('error', (error) => decompressor.destroy(error));
    input.pipe(decompressor);
    const reader = new ChunkReader(decompressor, signal);
    await readEntries(reader, stage, prefix, limits, signal);
    // The tar terminator can precede a truncated or corrupt compression trailer.
    await reader.finish();
    signal.throwIfAborted();
  } catch (error) {
    if (created) await rm(stage, {recursive: true, force: true});
    if (signal.aborted) throw new ArchiveRefusal('cache unpack was cancelled');
    if (error instanceof ArchiveRefusal) throw error;
    const code = error?.code;
    const suffix = typeof code === 'string' && /^[A-Za-z0-9_]{1,64}$/.test(code) ? `: ${code}` : '';
    throw new ArchiveRefusal(`cannot read the archive${suffix}`);
  } finally {
    signal.removeEventListener('abort', stop);
    input?.destroy();
    decompressor?.destroy();
  }
}
