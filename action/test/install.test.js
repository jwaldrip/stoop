import test from 'node:test';
import assert from 'node:assert/strict';
import {execFileSync} from 'node:child_process';
import {createHash} from 'node:crypto';
import {createServer} from 'node:http';
import {access, copyFile, mkdir, mkdtemp, readFile, rm, writeFile} from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import {fileURLToPath} from 'node:url';
import {gzipSync} from 'node:zlib';
import {install, installShim} from '../src/lib/install.js';
import {tarArchive} from '../fixtures/tar-fixture.mjs';

const actionDir = fileURLToPath(new URL('..', import.meta.url));
const TARGET = 'x86_64-unknown-linux-musl';
const windows = process.platform === 'win32';
const POSIX_ONLY = windows && 'the release fixture is a POSIX script; Windows installs are not exercised here';
const script = (version) => `#!/bin/sh\nprintf 'stoop ${version}\\n'\n`;
const sha256 = (bytes) => createHash('sha256').update(bytes).digest('hex');
const manifestFor = (bytes, digest = sha256(bytes)) => ({v: 1, version: '0.4.0', assets: {[TARGET]: digest}});
const generation = 'g0123456789abcdef';
let root;
let server;
let baseUrl;
let served = Buffer.alloc(0);
let counter = 0;
let requests = [];

function preventDownloadTimeout(t) {
  t.mock.method(AbortSignal, 'timeout', () => new AbortController().signal);
}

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
  assert.equal(Object.hasOwn(result, 'cacheGeneration'), false);
  const stamped = await installFrom(bytes, {...manifestFor(bytes), cacheGeneration: generation});
  assert.equal(stamped.shim, false);
  assert.equal(stamped.cacheGeneration, generation);
});

test('a malformed cache generation rejects the manifest before download', async () => {
  const bytes = tarArchive([{name: 'stoop', data: script('0.4.0')}]);
  const before = requests.length;
  for (const cacheGeneration of [null, undefined, 0, [generation], '', generation.slice(1),
    generation.slice(0, -1), `${generation}0`, `${generation}\n`, generation.toUpperCase(), 'g0123456789abcdeG']) {
    const result = await installFrom(bytes, {...manifestFor(bytes), cacheGeneration});
    assert.equal(result.shim, true);
    assert.equal(result.reason, 'invalid release cache generation');
    assert.equal(Object.hasOwn(result, 'cacheGeneration'), false);
  }
  assert.equal(requests.length, before);
});

test('the release path gives tar and the downloaded binary no runner credentials', {skip: POSIX_ONLY}, async () => {
  const dir = await mkdtemp(path.join(root, 'credentials-'));
  const names = ['ACTIONS_ID_TOKEN_REQUEST_URL', 'ACTIONS_ID_TOKEN_REQUEST_TOKEN', 'ACTIONS_RUNTIME_TOKEN', 'CONTROL_VISIBLE'];
  // Each script writes the names it can see. CONTROL_VISIBLE proves a script can see a variable at all.
  const report = (file) => [`: > "${file}"`,
    ...names.map((name) => `[ -n "\${${name}+set}" ] && echo ${name} >> "${file}"`)].join('\n');
  const realTar = execFileSync('/bin/sh', ['-c', 'command -v tar'], {encoding: 'utf8'}).trim();
  await writeFile(path.join(dir, 'tar'), `#!/bin/sh\n${report(path.join(dir, 'tar.seen'))}\nexec "${realTar}" "$@"\n`, {mode: 0o755});
  const bytes = tarArchive([{name: 'stoop', data: `#!/bin/sh\n${report(path.join(dir, 'stoop.seen'))}\nprintf 'stoop 0.4.0\\n'\n`}]);
  served = bytes;
  const result = await install({
    env: {RUNNER_OS: 'Linux', RUNNER_ARCH: 'X64', PATH: `${dir}${path.delimiter}${process.env.PATH}`, CONTROL_VISIBLE: '1',
      ACTIONS_ID_TOKEN_REQUEST_URL: 'https://oidc.example', ACTIONS_ID_TOKEN_REQUEST_TOKEN: 'request-token',
      ACTIONS_RUNTIME_TOKEN: 'runtime-token'},
    actionDir, binDir: path.join(dir, 'bin'), mode: 'on', manifest: manifestFor(bytes), testBaseUrl: baseUrl,
  });
  assert.equal(result.shim, false);
  assert.equal(await readFile(path.join(dir, 'tar.seen'), 'utf8'), 'CONTROL_VISIBLE\n');
  assert.equal(await readFile(path.join(dir, 'stoop.seen'), 'utf8'), 'CONTROL_VISIBLE\n');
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

test('each release attempt uses one deadline across redirects', async (t) => {
  const bytes = tarArchive([{name: 'stoop', data: script('0.4.0')}]);
  const originalFetch = globalThis.fetch;
  const signals = [];
  const controllers = [];
  t.mock.method(AbortSignal, 'timeout', (ms) => {
    assert.equal(ms, 30);
    const controller = new AbortController();
    controllers.push(controller);
    return controller.signal;
  });
  globalThis.fetch = async (_url, {signal}) => {
    signals.push(signal);
    if (signals.length === 1) return new Response(null, {status: 302, headers: {location: '/redirect'}});
    controllers.at(-1).abort(new DOMException('release deadline', 'TimeoutError'));
    throw signal.reason;
  };
  try {
    const result = await install({env: {RUNNER_OS: 'Linux', RUNNER_ARCH: 'X64'}, actionDir,
      binDir: path.join(root, 'redirect-deadline'), mode: 'on', manifest: manifestFor(bytes), testBaseUrl: baseUrl,
      testDownloadOptions: {timeoutMs: 30, pauses: []}});
    assert.equal(result.shim, true);
    assert.match(result.reason, /abort|timeout|deadline/i);
    assert.equal(signals.length, 2);
    assert.equal(controllers.length, 1, 'the attempt has one deadline');
    assert.equal(signals[0], signals[1], 'redirects must share the attempt deadline');
    assert.equal(signals[1].aborted, true);
  } finally {
    globalThis.fetch = originalFetch;
  }
});

test('release redirects are followed to the archive within one attempt deadline', {skip: POSIX_ONLY}, async (t) => {
  preventDownloadTimeout(t);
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
  const result = await installFrom(bytes, {...manifestFor(bytes, '0'.repeat(64)), cacheGeneration: generation});
  assert.equal(result.shim, true);
  assert.equal(result.reason, 'release digest mismatch');
  assert.equal(Object.hasOwn(result, 'cacheGeneration'), false);
});

test('a symlinked stoop installs the shim', {skip: POSIX_ONLY}, async () => {
  const bytes = tarArchive([{name: 'stoop', type: '2', link: '../fixture-stoop'}]);
  const result = await installFrom(bytes, manifestFor(bytes));
  assert.equal(result.shim, true);
  assert.equal(result.reason, 'release stoop is not a regular file');
});

test('a wrong --version installs the shim', {skip: POSIX_ONLY}, async () => {
  const bytes = tarArchive([{name: 'stoop', data: script('9.9.9')}]);
  const result = await installFrom(bytes, {...manifestFor(bytes), cacheGeneration: generation});
  assert.equal(result.shim, true);
  assert.equal(result.reason, 'release version mismatch');
  assert.equal(Object.hasOwn(result, 'cacheGeneration'), false);
});

test('a null release version installs the shim and asks for a pin', async () => {
  const bytes = tarArchive([{name: 'stoop', data: script('0.4.0')}]);
  const result = await installFrom(bytes, {v: 1, version: null, assets: {}});
  assert.equal(result.shim, true);
  assert.equal(result.reason, 'pin a release');
});

test('a test download base must be loopback', async (t) => {
  preventDownloadTimeout(t);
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

test('shim replaces every stale launcher before writing Windows launchers', async () => {
  const fakeAction = path.join(root, 'fake-action');
  const bin = path.join(root, 'stale-bin');
  await mkdir(path.join(fakeAction, 'fallback'), {recursive: true});
  await mkdir(path.join(fakeAction, 'dist'), {recursive: true});
  await mkdir(bin, {recursive: true});
  await copyFile(path.join(actionDir, 'fallback', 'stoop'), path.join(fakeAction, 'fallback', 'stoop'));
  await writeFile(path.join(fakeAction, 'dist', 'shim.cjs'), 'shim bundle');
  for (const name of ['stoop', 'stoop.exe', 'stoop.com', 'stoop.bat', 'stoop.cmd', 'stoop.ps1']) {
    await writeFile(path.join(bin, name), 'stale');
  }
  const installed = await installShim(fakeAction, bin, true);
  const shell = await readFile(installed, 'utf8');
  assert.match(shell, /^#!\/bin\/sh\nSTOOP_SHIM_BASH=1 /);
  assert.ok(shell.includes(process.execPath), 'bash must use the absolute action Node path');
  assert.match(shell, /"\$@"/, 'bash must forward each argument');
  for (const name of ['stoop.exe', 'stoop.com', 'stoop.bat']) {
    await assert.rejects(access(path.join(bin, name)), {code: 'ENOENT'}, `${name} survived shim installation`);
  }
  const cmd = await readFile(path.join(bin, 'stoop.cmd'), 'utf8');
  const ps = await readFile(path.join(bin, 'stoop.ps1'), 'utf8');
  assert.ok(cmd.includes(process.execPath), 'cmd must use the absolute action Node path');
  assert.ok(!cmd.includes('bash'), 'cmd must not use Git Bash');
  assert.ok(!cmd.includes('%errorlevel%'), 'cmd must not read a shadowed ERRORLEVEL variable');
  assert.ok(cmd.includes('set "STOOP_SHIM_BASH="'), 'cmd must keep full native statuses');
  assert.ok(cmd.includes('DisableDelayedExpansion'), 'cmd must preserve exclamation marks');
  assert.ok(ps.startsWith('\ufeff'), 'Windows PowerShell must read UTF-8 paths');
  assert.ok(ps.includes('$global:LASTEXITCODE = 127'), 'PowerShell launch failure must not inherit stale status');
  assert.ok(ps.includes('$input | &'), 'PowerShell must forward piped input');
  assert.ok(ps.includes('Env:STOOP_SHIM_BASH'), 'PowerShell must keep full native statuses');
  assert.equal(await readFile(path.join(root, 'shim.cjs'), 'utf8'), 'shim bundle');
});

test('Windows launcher quotes paths and refuses unrepresentable cmd paths', async () => {
  const fakeAction = path.join(root, 'launcher-action');
  await mkdir(path.join(fakeAction, 'fallback'), {recursive: true});
  await mkdir(path.join(fakeAction, 'dist'), {recursive: true});
  await copyFile(path.join(actionDir, 'fallback', 'stoop'), path.join(fakeAction, 'fallback', 'stoop'));
  await writeFile(path.join(fakeAction, 'dist', 'shim.cjs'), '');
  const ascii = path.join(root, "space%and'quote", 'bin');
  await installShim(fakeAction, ascii, true);
  const shell = await readFile(path.join(ascii, 'stoop'), 'utf8');
  assert.ok(shell.includes("space%and'\\''quote"), 'bash must escape apostrophes in paths');
  const cmd = await readFile(path.join(ascii, 'stoop.cmd'), 'utf8');
  const ps = await readFile(path.join(ascii, 'stoop.ps1'), 'utf8');
  assert.ok(cmd.includes("space%%and'quote"), 'cmd must escape percent in paths');
  assert.ok(ps.includes("space%and''quote"), 'PowerShell must escape apostrophes in paths');
  const unicode = path.join(root, 'curly\u2019quote', 'bin');
  await installShim(fakeAction, unicode, true);
  const refused = await readFile(path.join(unicode, 'stoop.cmd'), 'utf8');
  assert.match(refused, /shim path cannot be represented by cmd/);
  assert.match(refused, /exit \/b 1/);
  assert.ok((await readFile(path.join(unicode, 'stoop.ps1'), 'utf8')).includes('curly\u2019\u2019quote'));
});

test('supplied binary removes stale shell launchers without deleting the supplied file', {skip: POSIX_ONLY}, async () => {
  const binDir = path.join(root, 'supplied-bin');
  await mkdir(binDir, {recursive: true});
  const binary = path.join(binDir, 'stoop');
  await writeFile(binary, script('0.4.0'), {mode: 0o755});
  for (const name of ['stoop.exe', 'stoop.com', 'stoop.bat', 'stoop.cmd', 'stoop.ps1']) {
    await writeFile(path.join(binDir, name), 'stale');
  }
  const manifest = {...manifestFor(tarArchive([{name: 'stoop', data: script('0.4.0')}])), cacheGeneration: generation};
  const result = await install({env: {RUNNER_OS: 'Linux', RUNNER_ARCH: 'X64'}, actionDir, binDir, binary, mode: 'on', manifest});
  assert.equal(result.shim, false);
  assert.equal(result.file, binary);
  assert.equal(Object.hasOwn(result, 'cacheGeneration'), false);
  assert.match(await readFile(binary, 'utf8'), /0\.4\.0/);
  for (const name of ['stoop.exe', 'stoop.com', 'stoop.bat', 'stoop.cmd', 'stoop.ps1']) {
    await assert.rejects(access(path.join(binDir, name)), {code: 'ENOENT'}, `${name} survived binary installation`);
  }
});

test('release size cap rejects oversized declarations without waiting or retrying', async (t) => {
  preventDownloadTimeout(t);
  const originalFetch = globalThis.fetch;
  for (const declared of ['5', 'invalid', String(64 * 1024 * 1024 + 1)]) {
    let calls = 0;
    let canceled = false;
    let encoding;
    globalThis.fetch = async (_url, options) => {
      calls++;
      encoding = options.headers['accept-encoding'];
      return new Response(new ReadableStream({
        start(controller) {
          options.signal.addEventListener('abort', () => {
            try { controller.error(options.signal.reason); } catch {}
          }, {once: true});
        },
        cancel() { canceled = true; },
      }), {headers: {'content-length': declared}});
    };
    try {
      const result = await install({env: {RUNNER_OS: 'Linux', RUNNER_ARCH: 'X64'}, actionDir,
        binDir: path.join(root, `declared-${declared}`), mode: 'on', manifest: manifestFor(Buffer.alloc(0)),
        testBaseUrl: baseUrl, testDownloadOptions: {timeoutMs: 200, pauses: [1], maxBytes: 4}});
      assert.equal(result.reason, 'release download exceeds size limit or has an invalid content length');
      assert.equal(calls, 1, 'a size refusal must not retry');
      assert.equal(canceled, true, 'oversized response must be canceled');
      assert.equal(encoding, 'identity');
    } finally {
      globalThis.fetch = originalFetch;
    }
  }
});

test('release size cap rejects excess streamed bytes and permits exactly the cap', async (t) => {
  preventDownloadTimeout(t);
  const originalFetch = globalThis.fetch;
  try {
    for (const [length, expected] of [[5, 'release download exceeds size limit or has an invalid content length'],
      [4, 'release digest mismatch']]) {
      let canceled = false;
      globalThis.fetch = async (_url, options) => new Response(new ReadableStream({
        start(controller) {
          controller.enqueue(new Uint8Array(length));
          options.signal.addEventListener('abort', () => {
            try { controller.error(options.signal.reason); } catch {}
          }, {once: true});
        },
        cancel() { canceled = true; },
        pull(controller) { if (length <= 4) controller.close(); },
      }));
      const result = await install({env: {RUNNER_OS: 'Linux', RUNNER_ARCH: 'X64'}, actionDir,
        binDir: path.join(root, `stream-${length}`), mode: 'on', manifest: manifestFor(Buffer.from('other')),
        testBaseUrl: baseUrl, testDownloadOptions: {timeoutMs: 200, pauses: [], maxBytes: 4}});
      assert.equal(result.reason, expected);
      assert.equal(canceled, length > 4);
    }
  } finally {
    globalThis.fetch = originalFetch;
  }
});

test('release cap counts decoded bytes even when the server sends compressed content', async () => {
  const bytes = gzipSync(Buffer.alloc(1024));
  let count = 0;
  const source = createServer((_request, response) => {
    count++;
    response.writeHead(200, {'content-encoding': 'gzip', 'content-length': String(bytes.length)});
    response.end(bytes);
  });
  await new Promise((resolve) => source.listen(0, '127.0.0.1', resolve));
  try {
    const result = await install({env: {RUNNER_OS: 'Linux', RUNNER_ARCH: 'X64'}, actionDir,
      binDir: path.join(root, 'decoded-cap'), mode: 'on', manifest: manifestFor(bytes),
      testBaseUrl: `http://127.0.0.1:${source.address().port}`, testDownloadOptions: {maxBytes: 128, pauses: []}});
    assert.equal(result.reason, 'release download exceeds size limit or has an invalid content length');
    assert.equal(count, 1);
  } finally {
    source.closeAllConnections();
    await new Promise((resolve, reject) => source.close((error) => error ? reject(error) : resolve()));
  }
});

test('an oversized streamed release closes the loopback response', async () => {
  let closed;
  const closing = new Promise((resolve) => { closed = resolve; });
  const source = createServer((_request, response) => {
    response.on('close', closed);
    response.writeHead(200, {'transfer-encoding': 'chunked'});
    response.write(Buffer.alloc(5));
  });
  await new Promise((resolve) => source.listen(0, '127.0.0.1', resolve));
  try {
    const result = await install({env: {RUNNER_OS: 'Linux', RUNNER_ARCH: 'X64'}, actionDir,
      binDir: path.join(root, 'stream-close'), mode: 'on', manifest: manifestFor(Buffer.alloc(0)),
      testBaseUrl: `http://127.0.0.1:${source.address().port}`, testDownloadOptions: {maxBytes: 4, pauses: []}});
    assert.equal(result.reason, 'release download exceeds size limit or has an invalid content length');
    let timer;
    try {
      await Promise.race([closing, new Promise((_, reject) => {
        timer = setTimeout(() => reject(new Error('oversized response was not closed')), 2000);
      })]);
    } finally {
      clearTimeout(timer);
    }
  } finally {
    source.closeAllConnections();
    await new Promise((resolve, reject) => source.close((error) => error ? reject(error) : resolve()));
  }
});

test('default release cap is 64 MiB', async (t) => {
  preventDownloadTimeout(t);
  const originalFetch = globalThis.fetch;
  globalThis.fetch = async (_url, options) => new Response(new ReadableStream({
    start(controller) {
      options.signal.addEventListener('abort', () => {
        try { controller.error(options.signal.reason); } catch {}
      }, {once: true});
    },
  }), {headers: {'content-length': String(64 * 1024 * 1024 + 1)}});
  try {
    const result = await install({env: {RUNNER_OS: 'Linux', RUNNER_ARCH: 'X64'}, actionDir,
      binDir: path.join(root, 'default-cap'), mode: 'on', manifest: manifestFor(Buffer.alloc(0)),
      testBaseUrl: baseUrl, testDownloadOptions: {timeoutMs: 200, pauses: []}});
    assert.equal(result.reason, 'release download exceeds size limit or has an invalid content length');
  } finally {
    globalThis.fetch = originalFetch;
  }
});

test('pinned release removes stale launcher candidates', {skip: POSIX_ONLY}, async () => {
  const bytes = tarArchive([{name: 'stoop', data: script('0.4.0')}]);
  served = bytes;
  const binDir = path.join(root, 'release-stale');
  await mkdir(binDir, {recursive: true});
  for (const name of ['stoop', 'stoop.exe', 'stoop.com', 'stoop.bat', 'stoop.cmd', 'stoop.ps1']) {
    await writeFile(path.join(binDir, name), 'stale');
  }
  const result = await install({env: {RUNNER_OS: 'Linux', RUNNER_ARCH: 'X64'}, actionDir, binDir,
    mode: 'on', manifest: manifestFor(bytes), testBaseUrl: baseUrl});
  assert.equal(result.shim, false);
  assert.match(await readFile(result.file, 'utf8'), /stoop 0\.4\.0/);
  for (const name of ['stoop.exe', 'stoop.com', 'stoop.bat', 'stoop.cmd', 'stoop.ps1']) {
    await assert.rejects(access(path.join(binDir, name)), {code: 'ENOENT'}, `${name} survived release installation`);
  }
});
