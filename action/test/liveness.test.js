import test from 'node:test';
import assert from 'node:assert/strict';
import {spawn} from 'node:child_process';
import {createServer} from 'node:http';
import {mkdtemp, mkdir, access, readFile, rm, writeFile} from 'node:fs/promises';
import {once} from 'node:events';
import os from 'node:os';
import path from 'node:path';
import {fileURLToPath} from 'node:url';

const actionDir = fileURLToPath(new URL('..', import.meta.url));
const mainUrl = new URL('../src/main.js', import.meta.url).href;
const postUrl = new URL('../src/post.js', import.meta.url).href;
const cacheUrl = new URL('../src/lib/cache-backend.js', import.meta.url).href;
const logUrl = new URL('../src/lib/log.js', import.meta.url).href;
const POSIX_ONLY = process.platform === 'win32' && 'the test fixture is a POSIX launcher';

async function runChild(code, env, connect) {
  const child = spawn(process.execPath, ['--input-type=module', '-e', code], {env, stdio: ['pipe', 'pipe', 'pipe']});
  let stdout = '';
  let stderr = '';
  child.stdout.on('data', (data) => { stdout += data; });
  child.stderr.on('data', (data) => { stderr += data; });
  let killed = false;
  let started = false;
  const stop = () => { killed = true; child.kill(); };
  // Bound fixture startup separately from the action's post-request deadline.
  let timer = setTimeout(stop, 30000);
  connect(child, () => {
    if (started) return;
    started = true;
    clearTimeout(timer);
    timer = setTimeout(stop, 5000);
  });
  const [exitCode] = await once(child, 'close');
  clearTimeout(timer);
  assert.equal(started, true, 'the cache request did not reach the fixture');
  assert.equal(killed, false, 'the action child stayed alive after its deadline');
  assert.equal(exitCode, 0, stderr);
  for (let i = 0; i < 400; i++) {
    assert.ok(stdout.includes(`before-out-${i}\n`), `missing stdout line ${i}`);
    assert.ok(stderr.includes(`before-err-${i}\n`), `missing stderr line ${i}`);
  }
  return {stdout, stderr};
}

async function fixture() {
  const root = await mkdtemp(path.join(os.tmpdir(), 'stoop-liveness-'));
  const workspace = path.join(root, 'workspace');
  await mkdir(workspace);
  const launcher = path.join(root, 'stub');
  const stub = path.join(actionDir, 'fixtures', 'stoop-stub.cjs');
  await writeFile(launcher, `#!/bin/sh\nexec '${process.execPath}' '${stub}' "$@"\n`, {mode: 0o755});
  return {root, workspace, launcher, store: path.join(root, 'stoop', 'store')};
}

const prefix = `for (let i = 0; i < 400; i++) { console.log('before-out-' + i); console.error('before-err-' + i); }`;
const coreFixture = `const core = {warning: (m) => console.log('::warning title=stoop::' + m), notice: () => {},
  exportVariable: () => {}, addPath: () => {}, saveState: () => {}, getState: () => ''};`;
// Fire the injected deadline only after the loopback server has accepted the stalled request.
const controlledDeadline = `
  const realSetTimeout = globalThis.setTimeout;
  let expire;
  globalThis.setTimeout = (callback, ms, ...args) => {
    if (ms !== 500 || expire) return realSetTimeout(callback, ms, ...args);
    const handle = realSetTimeout(() => {}, 30000);
    expire = () => { clearTimeout(handle); callback(...args); };
    return handle;
  };
  process.stdin.once('data', () => { process.stdin.destroy(); expire(); });
`;

test('stalled lookup exits after the restore deadline and drains both streams', {skip: POSIX_ONLY}, async () => {
  const f = await fixture();
  let received = 0;
  let child;
  let started;
  const server = createServer(() => { received++; started(); child.stdin.write('continue\n'); });
  server.listen(0, '127.0.0.1');
  await once(server, 'listening');
  const env = {...process.env, RUNNER_TEMP: f.root, GITHUB_WORKSPACE: f.workspace,
    ACTIONS_CACHE_URL: `http://127.0.0.1:${server.address().port}/`, ACTIONS_RUNTIME_TOKEN: 'fixture',
    ACTIONS_CACHE_SERVICE_V2: undefined, ACTIONS_RESULTS_URL: undefined, ACTIONS_CACHE_MODE: 'write',
    GITHUB_RUN_ATTEMPT: '1', GITHUB_RUN_ID: '123', GITHUB_JOB: 'test', GITHUB_EVENT_NAME: 'push',
    GITHUB_REF: 'refs/heads/main', RUNNER_OS: 'Linux', RUNNER_ARCH: 'X64'};
  const code = `
    import {runMain} from ${JSON.stringify(mainUrl)};
    import {cacheBackend} from ${JSON.stringify(cacheUrl)};
    ${coreFixture}
    ${prefix}
    ${controlledDeadline}
    const backend = cacheBackend();
    await runMain({env: process.env, coreApi: core, cacheApi: backend, actionDir: ${JSON.stringify(actionDir)},
      inputMode: 'on', inputScope: 'test', binary: ${JSON.stringify(f.launcher)}, payload: {repository: {default_branch:'main'}}, limits:{timeoutMs:500}});
  `;
  try {
    const result = await runChild(code, env, (process, ready) => { child = process; started = ready; });
    assert.equal(received, 1);
    assert.match(result.stdout, /stoop: store restore timed out after 120 s; running without a store/);
    await assert.rejects(access(f.store));
  } finally {
    server.closeAllConnections();
    await new Promise((resolve) => server.close(resolve));
    await rm(f.root, {recursive: true, force: true});
  }
});

test('stalled cache reservation exits after the save deadline and drains both streams', {skip: POSIX_ONLY}, async () => {
  const f = await fixture();
  await mkdir(path.dirname(f.store), {recursive: true});
  await writeFile(path.join(path.dirname(f.store), 'shim-failed'), '');
  let received = 0;
  let child;
  let started;
  const server = createServer(() => { received++; started(); child.stdin.write('continue\n'); });
  server.listen(0, '127.0.0.1');
  await once(server, 'listening');
  const env = {...process.env, RUNNER_TEMP: f.root, GITHUB_WORKSPACE: f.workspace,
    ACTIONS_CACHE_URL: `http://127.0.0.1:${server.address().port}/`, ACTIONS_RUNTIME_TOKEN: 'fixture',
    ACTIONS_CACHE_SERVICE_V2: undefined, ACTIONS_RESULTS_URL: undefined, ACTIONS_CACHE_MODE: 'write'};
  const code = `
    import {runPost} from ${JSON.stringify(postUrl)};
    import {cacheBackend} from ${JSON.stringify(cacheUrl)};
    ${coreFixture}
    ${prefix}
    ${controlledDeadline}
    await runPost({env: process.env, coreApi: core, cacheApi: cacheBackend(), saveTimeoutMs:500,
      state:{mode:'on', shim:true, role:'record', scope:'test', reason:'fixture', base:${JSON.stringify(path.dirname(f.store))},
        store:${JSON.stringify(f.store)}, key:'test-key'}});
  `;
  try {
    const result = await runChild(code, env, (process, ready) => { child = process; started = ready; });
    assert.equal(received, 1);
    assert.match(result.stdout, /::warning title=stoop::store save timed out after 300 s; not saved/);
    const contents = await import('node:fs/promises').then((fs) => fs.readdir(f.store));
    assert.deepEqual(contents, ['.gitignore']);
    assert.equal(await readFile(path.join(f.store, '.gitignore'), 'utf8'), '*\n');
  } finally {
    server.closeAllConnections();
    await new Promise((resolve) => server.close(resolve));
    await rm(f.root, {recursive: true, force: true});
  }
});

test('captured command output cannot inject workflow commands', async () => {
  const {echo, safe} = await import(logUrl);
  const value = 'bad\n::error title=x::y\n::stop-commands::k';
  const result = safe(value);
  assert.equal(result, 'bad : :error title=x: :y : :stop-commands: :k');
  let output = '';
  const original = process.stdout.write;
  process.stdout.write = (chunk) => { output += chunk; return true; };
  try { echo({stdout: value}); } finally { process.stdout.write = original; }
  assert.equal(output, `${result}\n`);
});
