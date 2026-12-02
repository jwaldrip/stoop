import test from 'node:test';
import assert from 'node:assert/strict';
import {existsSync, writeFileSync} from 'node:fs';
import {access, chmod, mkdtemp, readFile, rm, writeFile} from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import {fileURLToPath} from 'node:url';
import {constants, gzipSync, zstdCompressSync} from 'node:zlib';
import {setup} from '../src/main.js';
import {ArchiveRefusal, unpack} from '../src/lib/unpack.js';
import {pax} from '../fixtures/tar-fixture.mjs';
import {gzipTar, rawTar, zstdRawFrame} from '../fixtures/tar-raw.mjs';

const PREFIX = 'stoop/store';
const actionDir = fileURLToPath(new URL('..', import.meta.url));
let root;

const file = (name = 'file', data = '') => ({name: `${PREFIX}/${name}`, data});
const dir = (name = 'dir') => ({name: `${PREFIX}/${name}/`, type: '5'});
const paxHeader = (data) => ({name: 'PaxHeader', type: 'x', data});
const longHeader = (data) => ({name: 'LongName', type: 'L', data});

function fixedField(buffer, offset, length, value) {
  buffer.fill(0, offset, offset + length);
  Buffer.from(value).copy(buffer, offset);
}

function sizedPax(size) {
  const prefix = `${size} comment=`;
  return prefix + 'x'.repeat(size - Buffer.byteLength(prefix) - 1) + '\n';
}

async function fixture(archive) {
  const temp = await mkdtemp(path.join(root, 'case-'));
  const archivePath = path.join(temp, 'archive');
  await writeFile(archivePath, archive);
  return {archivePath, stage: path.join(temp, 'stage'), store: path.join(temp, 'stoop', 'store'), workspace: temp};
}

async function extract(archive, options = {}) {
  const ctx = await fixture(archive);
  await unpack(ctx.archivePath, ctx.stage, ctx.store, ctx.workspace, options);
  return ctx;
}

async function refused(archive, reason, options = {}) {
  const ctx = await fixture(archive);
  await assert.rejects(unpack(ctx.archivePath, ctx.stage, ctx.store, ctx.workspace, options), (error) => {
    assert.ok(error instanceof ArchiveRefusal, 'refusal is an ArchiveRefusal');
    assert.equal(error.message, reason, 'refusal reason');
    return true;
  });
  await assert.rejects(access(ctx.stage), {code: 'ENOENT'}, 'refused staging directory is removed');
}

test.before(async () => { root = await mkdtemp(path.join(os.tmpdir(), 'stoop-unpack-')); });
test.after(async () => { await rm(root, {recursive: true, force: true}); });

test('restore excludes only the top-level metrics directory', async () => {
  const ctx = await extract(gzipTar([
    dir('metrics'),
    file('metrics/v1/days.json', 'local'),
    file('proofs/metrics/kept', 'nested'),
  ]));
  await assert.rejects(access(path.join(ctx.stage, 'metrics')));
  assert.equal(await readFile(path.join(ctx.stage, 'proofs', 'metrics', 'kept'), 'utf8'), 'nested');
  const ordinary = await extract(gzipTar([file('metrics', 'ordinary')]));
  assert.equal(await readFile(path.join(ordinary.stage, 'metrics'), 'utf8'), 'ordinary');
  await refused(gzipTar([{name: `${PREFIX}/metrics`, type: '2', link: 'proofs'}]), 'an unsupported member type');
  await refused(gzipTar([file('metrics', 'ordinary'), file('metrics/v1/days.json', 'local')]),
    'a member conflicts with a file');
  await refused(gzipTar([file('metrics/v1/days.json', 'local'), file('metrics', 'ordinary')]),
    'a member conflicts with a file');
});

test('pax metadata is capped at 64 KiB', async () => {
  assert.equal(Buffer.byteLength(sizedPax(65536)), 65536);
  await extract(gzipTar([paxHeader(sizedPax(65536)), file()]));
  await refused(gzipTar([paxHeader(sizedPax(65537)), file()]), 'a metadata entry is too large');
});

test('GNU long-name metadata is capped at 64 KiB', async () => {
  const name = `${PREFIX}/file`;
  await extract(gzipTar([longHeader(name + '\0'.repeat(65536 - name.length)), file()]));
  await refused(gzipTar([longHeader(name + '\0'.repeat(65537 - name.length)), file()]), 'a metadata entry is too large');
});

test('pax size overrides a smaller header and observes the unpacked byte limit', async () => {
  const entry = {...file('file', '1234'), headerSize: 0};
  let ctx;
  await assert.doesNotReject(async () => { ctx = await extract(gzipTar([paxHeader(pax('size', '4')), entry]), {maxUnpackedBytes: 4}); },
    'pax size 4 overrides the zero-sized tar header');
  assert.equal(await readFile(path.join(ctx.stage, 'file'), 'utf8'), '1234');
  await refused(gzipTar([paxHeader(pax('size', '5')), {...entry, data: '12345'}]),
    'the archive is too large when unpacked', {maxUnpackedBytes: 4});
});

test('pax size accepts only safe decimal integers', async () => {
  await extract(gzipTar([paxHeader(pax('size', '0')), file()]));
  for (const value of ['1e3', '-1', '', '0x4', '9007199254740992']) {
    await refused(gzipTar([paxHeader(pax('size', value)), file()]), 'malformed pax size');
  }
});

test('tar numeric fields reject invalid octal and base-256', async () => {
  const entry = file('file', '1234');
  const valid = {...entry, changeHeader: (h) => fixedField(h, 124, 12, '  000000004 ')};
  const ctx = await extract(gzipTar([valid]));
  assert.equal(await readFile(path.join(ctx.stage, 'file'), 'utf8'), '1234');
  await refused(gzipTar([{...entry, changeHeader: (h) => fixedField(h, 124, 12, '12a')}]), 'invalid entry size');
  await refused(gzipTar([{...entry, changeHeader: (h) => fixedField(h, 136, 12, '8')}]), 'invalid entry mtime');
  await refused(gzipTar([{...entry, changeHeader: (h) => { h[124] = 0x80; }}]), 'invalid entry size');
});

test('tar header checksum must match the header bytes', async () => {
  const changeMtime = (h) => { h[136] = h[136] === 0x30 ? 0x31 : 0x30; };
  await extract(gzipTar([{...file(), changeHeader: changeMtime}]));
  await refused(gzipTar([{...file(), afterChecksum: changeMtime}]), 'bad tar header checksum');
});

for (const [label, invalid] of [
  ['missing separator', 'nospaces'], ['zero length', '0 a=b\n'], ['leading zero', '07 a=b\n'],
  ['oversized length', '99 x=y\n'], ['missing newline', '6 a=b!'],
  ['missing equals', '4 x\n'], ['empty key', '5 =x\n'],
]) {
  test(`pax records reject ${label}`, async () => {
    const ctx = await extract(gzipTar([paxHeader(pax('path', `${PREFIX}/actual`)), file()]));
    assert.equal(await readFile(path.join(ctx.stage, 'actual'), 'utf8'), '');
    await refused(gzipTar([paxHeader(invalid), file()]), 'malformed pax record');
  });
}

test('pax paths reject embedded NUL', async () => {
  await extract(gzipTar([paxHeader(pax('path', `${PREFIX}/actual`)), file()]));
  await refused(gzipTar([paxHeader(pax('path', `${PREFIX}/actual\0suffix`)), file()]),
    'a member path has a forbidden character');
});

test('GNU long names reject embedded NUL but accept trailing NULs', async () => {
  await extract(gzipTar([longHeader(`${PREFIX}/actual\0\0`), file()]));
  await refused(gzipTar([longHeader(`${PREFIX}/actual\0suffix`), file()]),
    'a member path has a forbidden character');
});

for (const [label, name] of [
  ['empty path segment', 'a//b'], ['dot path segment', 'a/./b'], ['file trailing slash', 'a/'],
]) {
  test(`rejects ${label}`, async () => {
    await extract(gzipTar([file('a/b', 'ok')]));
    await refused(gzipTar([file(name)]), 'a member path escapes the store');
  });
}

test('directories cannot declare data in their tar header', async () => {
  await extract(gzipTar([dir()]));
  await refused(gzipTar([{...dir(), data: Buffer.alloc(512)}]), 'a directory has data');
});

test('directories cannot declare data through pax size', async () => {
  await extract(gzipTar([dir()]));
  await refused(gzipTar([paxHeader(pax('size', '512')), {...dir(), headerSize: 0, data: Buffer.alloc(512)}]),
    'a directory has data');
});

test('file and directory conflicts are refused', async () => {
  const ctx = await extract(gzipTar([dir('x'), file('x/y', 'ok')]));
  assert.equal(await readFile(path.join(ctx.stage, 'x', 'y'), 'utf8'), 'ok');
  await refused(gzipTar([file('x'), file('x/y')]), 'a member conflicts with a file');
  await refused(gzipTar([dir('x'), file('x')]), 'a member appears twice');
  await refused(gzipTar([file('x/y'), file('x')]), 'cannot read the archive: EEXIST');
});

test('files are created exclusively even when a destination appears during extraction', async () => {
  const archive = gzipTar([file('file', 'archive bytes')]);
  const ctx = await fixture(archive);
  let planted = false;
  const signal = {
    aborted: false,
    addEventListener() {},
    removeEventListener() {},
    throwIfAborted() {
      if (!planted && existsSync(ctx.stage)) {
        writeFileSync(path.join(ctx.stage, 'file'), 'existing bytes');
        planted = true;
      }
    },
  };
  await assert.rejects(unpack(ctx.archivePath, ctx.stage, ctx.store, ctx.workspace, {signal}), (error) => {
    assert.ok(error instanceof ArchiveRefusal);
    assert.equal(error.message, 'cannot read the archive: EEXIST');
    return true;
  });
  assert.equal(planted, true, 'the pre-existing file was planted');
  await assert.rejects(access(ctx.stage), {code: 'ENOENT'});
  const accepted = await extract(archive);
  assert.equal(await readFile(path.join(accepted.stage, 'file'), 'utf8'), 'archive bytes');
});

test('truncated tar data is refused', async () => {
  const tar = rawTar([file('file', '1234')]);
  const ctx = await extract(gzipSync(tar));
  assert.equal(await readFile(path.join(ctx.stage, 'file'), 'utf8'), '1234');
  await refused(gzipSync(tar.subarray(0, 514)), 'the archive ends early');
});

test('truncated gzip streams are refused', async () => {
  const gzip = gzipTar([file('file', '1234')]);
  await extract(gzip);
  await refused(gzip.subarray(0, 15), 'cannot read the archive: Z_BUF_ERROR');
  await refused(gzip.subarray(0, gzip.length - 1), 'cannot read the archive: Z_BUF_ERROR');
});

test('gzip trailer checksum errors are refused', async () => {
  const tar = Buffer.concat([rawTar([file('file', '1234')]), Buffer.alloc(128 * 1024)]);
  const gzip = gzipSync(tar, {level: 0});
  await extract(gzip);
  const corrupt = Buffer.from(gzip);
  corrupt[corrupt.length - 8] ^= 1;
  await refused(corrupt, 'cannot read the archive: Z_DATA_ERROR');
});

for (const [label, damage, reason] of [
  ['truncated zstd streams', (bytes) => bytes.subarray(0, bytes.length - 1), 'Z_BUF_ERROR'],
  ['zstd trailer checksum errors', (bytes) => {
    const corrupt = Buffer.from(bytes);
    corrupt[corrupt.length - 1] ^= 1;
    return corrupt;
  }, 'ZSTD_error_checksum_wrong'],
]) {
  test(`${label} are refused`, async () => {
    const tar = Buffer.concat([rawTar([file('file', '1234')]), Buffer.alloc(128 * 1024)]);
    const zstd = zstdCompressSync(tar, {params: {
      [constants.ZSTD_c_checksumFlag]: 1, [constants.ZSTD_c_compressionLevel]: -131072,
    }});
    await extract(zstd);
    await refused(damage(zstd), `cannot read the archive: ${reason}`);
  });
}

test('data immediately after the first zero block is refused', async () => {
  await extract(gzipTar([file()]));
  const trailer = Buffer.concat([Buffer.alloc(512), Buffer.alloc(512, 0x61)]);
  await refused(gzipTar([file()], trailer), 'the archive has data after its end marker');
});

test('only gzip and zstd magic are accepted', async () => {
  await extract(gzipTar([file()]));
  for (const bytes of [Buffer.from('BZh9'), rawTar([file()]), Buffer.from([0x1f])]) {
    await refused(bytes, 'the archive is neither gzip nor zstd');
  }
});

test('zstd limits its window to 1 GiB', async () => {
  const tar = rawTar([file('file', 'ok')]);
  let accepted;
  await assert.doesNotReject(async () => { accepted = await extract(zstdRawFrame(tar, 0xa0)); },
    'a 1 GiB zstd window remains accepted');
  assert.equal(await readFile(path.join(accepted.stage, 'file'), 'utf8'), 'ok');
  await refused(zstdRawFrame(tar, 0xa8), 'cannot read the archive: ZSTD_error_frameParameter_windowTooLarge');
});

test('filesystem error codes are the only nonconstant refusal text', async () => {
  const archive = gzipTar([file()]);
  for (const [error, expected] of [
    [{code: 'EIO', message: 'private/path'}, 'cannot read the archive: EIO'],
    [{code: 'Z'.repeat(64), message: 'private/path'}, `cannot read the archive: ${'Z'.repeat(64)}`],
    [{code: 'Z'.repeat(65), message: 'private/path'}, 'cannot read the archive'],
    [{code: '##[error]bad', message: 'private/path'}, 'cannot read the archive'],
    [{code: 'ABC\nDEF', message: 'private/path'}, 'cannot read the archive'],
    [{code: 123, message: 'private/path'}, 'cannot read the archive'],
    [{message: 'private/path'}, 'cannot read the archive'],
    [null, 'cannot read the archive'],
  ]) {
    const signal = {aborted: false, addEventListener() {}, removeEventListener() {}, throwIfAborted() { throw error; }};
    await refused(archive, expected, {signal});
  }
});

for (const command of ['error', 'add-mask']) {
  test(`overlong ${command} archive names do not reach the actual refusal log`, async () => {
    const temp = await mkdtemp(path.join(root, 'log-'));
    const stub = path.join(actionDir, 'fixtures', 'stoop-stub.cjs');
    const windows = process.platform === 'win32';
    const launcher = path.join(temp, windows ? 'stoop-stub.cmd' : 'stoop-stub');
    const program = windows ? `@echo off\r\n"${process.execPath}" "${stub}" %*\r\nexit /b %errorlevel%\r\n`
      : `#!/bin/sh\nexec '${process.execPath}' '${stub}' "$@"\n`;
    await writeFile(launcher, program);
    await chmod(launcher, 0o755);
    const env = {...process.env};
    for (const key of Object.keys(env)) if (/^(STOOP_|STUB_|ACTIONS_|GITHUB_|RUNNER_|INPUT_|STATE_)/.test(key)) delete env[key];
    Object.assign(env, {RUNNER_TEMP: temp, RUNNER_OS: windows ? 'Windows' : 'Linux', RUNNER_ARCH: 'X64',
      GITHUB_WORKSPACE: temp, GITHUB_EVENT_NAME: 'push', GITHUB_REF: 'refs/heads/main',
      GITHUB_RUN_ATTEMPT: '1', GITHUB_RUN_ID: '123', GITHUB_JOB: 'test'});
    const warnings = [];
    const coreApi = {warning: (message) => warnings.push(String(message)), notice() {}, exportVariable() {}, addPath() {}, saveState() {}};
    const name = `${PREFIX}/${'a'.repeat(280)}##[${command}]secret`;
    const archive = gzipTar([paxHeader(pax('path', name)), file()]);
    const cacheApi = {
      async resolve(keys) { return {key: keys.key, location: archive}; },
      async download(bytes, destination) { await writeFile(destination, bytes); },
    };
    let refusal;
    const unpackArchive = async (...args) => {
      try { await unpack(...args); } catch (error) { refusal = error; throw error; }
    };
    const lines = [];
    const log = console.log;
    console.log = (...args) => lines.push(args.join(' '));
    let state;
    try {
      state = await setup({env, coreApi, cacheApi, actionDir, inputMode: '', inputScope: 'test', binary: launcher,
        payload: {repository: {default_branch: 'main'}}, unpackArchive});
    } finally { console.log = log; }
    assert.equal(state.storeState, 'untrusted');
    assert.ok(refusal instanceof ArchiveRefusal);
    assert.match(refusal.message, /^cannot read the archive: [A-Za-z0-9_]{1,64}$/);
    assert.ok(!refusal.message.includes(name), 'the refusal does not contain the member name');
    assert.ok(lines.some((line) => line === `stoop: store archive refused: ${refusal.message}`));
    assert.ok([...lines, ...warnings].every((line) => !line.includes('##[')), 'no printed line contains a workflow command');
  });
}
