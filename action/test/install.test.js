import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {createServer} from 'node:http';
import {mkdtemp, readFile, rm, writeFile} from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import {fileURLToPath} from 'node:url';
import {install} from '../src/lib/install.js';
import {tarArchive} from '../fixtures/tar-fixture.mjs';

const actionDir = fileURLToPath(new URL('..', import.meta.url));
const TARGET = 'x86_64-unknown-linux-musl';
const windows = process.platform === 'win32';
const POSIX_ONLY = windows && 'the release fixture is a POSIX script; Windows installs are not exercised here';
const script = (version) => `#!/bin/sh\nprintf 'stoop ${version}\\n'\n`;
const sha256 = (bytes) => createHash('sha256').update(bytes).digest('hex');
const manifestFor = (bytes, digest = sha256(bytes)) => ({v: 1, version: '0.4.0', assets: {[TARGET]: digest}});
let root;
let server;
let baseUrl;
let served = Buffer.alloc(0);
let counter = 0;

async function installFrom(bytes, manifest) {
  served = bytes;
  counter += 1;
  return install({
    env: {RUNNER_OS: 'Linux', RUNNER_ARCH: 'X64'},
    actionDir,
    binDir: path.join(root, `bin-${counter}`),
    mode: 'on',
    manifest,
    testBaseUrl: baseUrl,
  });
}

test.before(async () => {
  root = await mkdtemp(path.join(os.tmpdir(), 'stoop-action-install-'));
  // A symlink member named ../fixture-stoop from the download directory resolves to this valid binary,
  // so a symlinked install would succeed if the regular-file check were missing.
  await writeFile(path.join(root, 'fixture-stoop'), script('0.4.0'), {mode: 0o755});
  server = createServer((request, response) => {
    if (request.url !== `/v0.4.0/stoop-0.4.0-${TARGET}.tar.gz`) {
      response.writeHead(404).end();
      return;
    }
    response.end(served);
  });
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  baseUrl = `http://127.0.0.1:${server.address().port}`;
});

test.after(async () => {
  server.closeAllConnections();
  await new Promise((resolve, reject) => server.close((error) => (error ? reject(error) : resolve())));
  await rm(root, {recursive: true, force: true});
});

test('installs the pinned release from a loopback fixture', {skip: POSIX_ONLY}, async () => {
  const bytes = tarArchive([{name: 'stoop', data: script('0.4.0')}]);
  const result = await installFrom(bytes, manifestFor(bytes));
  assert.equal(result.shim, false);
  assert.equal(result.version, '0.4.0');
  assert.match(await readFile(result.file, 'utf8'), /stoop 0\.4\.0/);
});

test('a digest mismatch installs the shim', async () => {
  const bytes = tarArchive([{name: 'stoop', data: script('0.4.0')}]);
  const result = await installFrom(bytes, manifestFor(bytes, '0'.repeat(64)));
  assert.equal(result.shim, true);
  assert.equal(result.reason, 'release digest mismatch');
});

test('a symlinked stoop installs the shim', {skip: POSIX_ONLY}, async () => {
  const bytes = tarArchive([{name: 'stoop', type: '2', link: '../fixture-stoop'}]);
  const result = await installFrom(bytes, manifestFor(bytes));
  assert.equal(result.shim, true);
  assert.equal(result.reason, 'release stoop is not a regular file');
});

test('a wrong --version installs the shim', {skip: POSIX_ONLY}, async () => {
  const bytes = tarArchive([{name: 'stoop', data: script('9.9.9')}]);
  const result = await installFrom(bytes, manifestFor(bytes));
  assert.equal(result.shim, true);
  assert.equal(result.reason, 'release version mismatch');
});

test('a null release version installs the shim and asks for a pin', async () => {
  const bytes = tarArchive([{name: 'stoop', data: script('0.4.0')}]);
  const result = await installFrom(bytes, {v: 1, version: null, assets: {}});
  assert.equal(result.shim, true);
  assert.equal(result.reason, 'pin a release');
});

test('a test download base must be loopback', async () => {
  const bytes = tarArchive([{name: 'stoop', data: script('0.4.0')}]);
  const result = await install({
    env: {RUNNER_OS: 'Linux', RUNNER_ARCH: 'X64'},
    actionDir,
    binDir: path.join(root, 'remote'),
    mode: 'on',
    manifest: manifestFor(bytes),
    testBaseUrl: 'http://example.com',
  });
  assert.equal(result.shim, true);
  assert.equal(result.reason, 'test download URL must be loopback');
});
