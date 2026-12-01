import test from 'node:test';
import assert from 'node:assert/strict';
import {execFileSync} from 'node:child_process';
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
let requests = [];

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
    requests.push(request.url);
    if (!request.url.startsWith('/v0.4.0/stoop-0.4.0-') || !request.url.endsWith('.tar.gz')) {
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

test('the release packager member and all four target asset names install', {skip: POSIX_ONLY}, async () => {
  const binary = path.join(root, 'packaged-stoop');
  const archive = path.join(root, 'packaged.tar.gz');
  await writeFile(binary, script('0.4.0'), {mode: 0o755});
  execFileSync('python3', [path.join(actionDir, '..', '.github', 'package-release.py'), binary, archive]);
  served = await readFile(archive);
  const targets = [
    ['Linux', 'X64', 'x86_64-unknown-linux-musl'],
    ['Linux', 'ARM64', 'aarch64-unknown-linux-musl'],
    ['macOS', 'X64', 'x86_64-apple-darwin'],
    ['macOS', 'ARM64', 'aarch64-apple-darwin'],
  ];
  const manifest = {v: 1, version: '0.4.0', assets: Object.fromEntries(targets.map(([, , target]) => [target, sha256(served)]))};
  requests = [];
  for (const [osName, arch, target] of targets) {
    const result = await install({env: {RUNNER_OS: osName, RUNNER_ARCH: arch}, actionDir,
      binDir: path.join(root, `release-${target}`), mode: 'on', manifest, testBaseUrl: baseUrl});
    assert.equal(result.shim, false, target);
    assert.equal(result.target, target);
    assert.equal(requests.at(-1), `/v0.4.0/stoop-0.4.0-${target}.tar.gz`);
  }
});

test('each release attempt uses one deadline across redirects', async () => {
  const bytes = tarArchive([{name: 'stoop', data: script('0.4.0')}]);
  const originalFetch = globalThis.fetch;
  const signals = [];
  globalThis.fetch = async (_url, {signal}) => {
    signals.push(signal);
    if (signals.length === 1) return new Response(null, {status: 302, headers: {location: '/redirect'}});
    if (signal.aborted) throw signal.reason;
    await new Promise((resolve) => signal.addEventListener('abort', resolve, {once: true}));
    throw signal.reason;
  };
  try {
    const result = await install({env: {RUNNER_OS: 'Linux', RUNNER_ARCH: 'X64'}, actionDir,
      binDir: path.join(root, 'redirect-deadline'), mode: 'on', manifest: manifestFor(bytes), testBaseUrl: baseUrl,
      testDownloadOptions: {timeoutMs: 30, pauses: []}});
    assert.equal(result.shim, true);
    assert.match(result.reason, /abort|timeout/i);
    assert.equal(signals.length, 2);
    assert.equal(signals[0], signals[1], 'redirects must share the attempt deadline');
  } finally {
    globalThis.fetch = originalFetch;
  }
});

test('release redirects are followed to the archive within one attempt deadline', {skip: POSIX_ONLY}, async () => {
  const bytes = tarArchive([{name: 'stoop', data: script('0.4.0')}]);
  const originalFetch = globalThis.fetch;
  const urls = [];
  globalThis.fetch = async (url) => {
    urls.push(url);
    if (urls.length === 1) return new Response(null, {status: 302, headers: {location: '/redirect'}});
    return new Response(bytes);
  };
  try {
    const result = await install({env: {RUNNER_OS: 'Linux', RUNNER_ARCH: 'X64'}, actionDir,
      binDir: path.join(root, 'redirect-success'), mode: 'on', manifest: manifestFor(bytes), testBaseUrl: baseUrl,
      testDownloadOptions: {timeoutMs: 2000, pauses: []}});
    assert.equal(result.shim, false);
    assert.equal(result.version, '0.4.0');
    assert.deepEqual(urls, [`${baseUrl}/v0.4.0/stoop-0.4.0-${TARGET}.tar.gz`, `${baseUrl}/redirect`]);
  } finally {
    globalThis.fetch = originalFetch;
  }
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
  const originalFetch = globalThis.fetch;
  let attempted = false;
  globalThis.fetch = async () => { attempted = true; throw new Error('unexpected network request'); };
  try {
    const result = await install({
      env: {RUNNER_OS: 'Linux', RUNNER_ARCH: 'X64'},
      actionDir,
      binDir: path.join(root, 'remote'),
      mode: 'on',
      manifest: manifestFor(bytes),
      testBaseUrl: 'http://example.com',
      testDownloadOptions: {timeoutMs: 100, pauses: []},
    });
    assert.equal(result.shim, true);
    assert.equal(result.reason, 'test download URL must be loopback');
    assert.equal(attempted, false);
  } finally {
    globalThis.fetch = originalFetch;
  }
});
