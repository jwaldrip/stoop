import test from 'node:test';
import assert from 'node:assert/strict';
import {chmod, mkdir, mkdtemp, readFile, rm, writeFile} from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import {fileURLToPath} from 'node:url';
import {setup, trustedManagedJob} from '../src/main.js';
import {finish} from '../src/post.js';

const actionDir = fileURLToPath(new URL('..', import.meta.url));
const key = `stoopsk1_${Buffer.alloc(32, 7).toString('base64url')}`;
const repo = {id: 123, full_name: 'owner/repo', default_branch: 'main'};
const payload = {repository: repo, sender: {login: 'developer', type: 'User'}};

async function fixture(t, extra = {}) {
  const root = await mkdtemp(path.join(os.tmpdir(), 'stoop-managed-action-'));
  t.after(() => rm(root, {recursive: true, force: true}));
  const workspace = path.join(root, 'workspace');
  await mkdir(workspace);
  const binary = path.join(root, 'stoop-test');
  const trace = path.join(root, 'trace');
  await writeFile(binary, `#!${process.execPath}\n${String.raw`
const fs = require('node:fs');
const args = process.argv.slice(2);
fs.appendFileSync(process.env.TRACE_FILE, JSON.stringify({args, key: !!process.env.STOOP_SECRET_KEY, token: !!process.env['INPUT_GITHUB-TOKEN'], store: process.env.STOOP_STORE, outputs: process.env.STOOP_OUTPUTS_STORE}) + String.fromCharCode(10));
if (args[0] === '--version') console.log('stoop 1.2.3');
if (args[0] === 'summary') console.log('stoop: totals ' + JSON.stringify({failed: 0}));
if (args[0] === 'report') console.log('stoop: metrics-v1 {}');
if (args[0] === 'relay' && args[1] === 'start' && process.env.FAIL_START) process.exit(1);
`}`);
  await chmod(binary, 0o755);
  const vars = {};
  const saved = {};
  const coreApi = {
    exportVariable: (name, value) => { vars[name] = value; },
    saveState: (name, value) => { saved[name] = value; },
    getState: (name) => saved[name] ?? '',
    addPath: () => {}, warning: () => {}, notice: () => {},
  };
  const cacheApi = {resolve: () => { throw Error('cache read'); }, save: () => { throw Error('cache write'); },
    available: () => { throw Error('cache access'); }};
  const env = {PATH: process.env.PATH, RUNNER_TEMP: root, RUNNER_OS: 'Linux', RUNNER_ARCH: 'X64',
    GITHUB_WORKSPACE: workspace, GITHUB_SERVER_URL: 'https://github.com', GITHUB_EVENT_NAME: 'push',
    GITHUB_REPOSITORY: repo.full_name, GITHUB_REPOSITORY_ID: '123', GITHUB_ACTOR: 'developer',
    GITHUB_REF: 'refs/heads/main', GITHUB_RUN_ATTEMPT: '1', GITHUB_RUN_ID: '42', GITHUB_JOB: 'test',
    ACTIONS_ID_TOKEN_REQUEST_URL: 'https://example.invalid/token', ACTIONS_ID_TOKEN_REQUEST_TOKEN: 'request-token',
    STOOP_SECRET_KEY: key, TRACE_FILE: trace, ...extra};
  const options = {env, coreApi, cacheApi, actionDir, binary, inputMode: '', inputScope: 'test',
    inputSharedPasses: 'managed', outputsRelay: true, outputsPublish: true, payload,
    startRelay: () => { throw Error('peer relay called'); },
    shareApi: {upload: () => { throw Error('peer upload called'); }, download: () => { throw Error('peer download called'); }}};
  if (process.platform === 'win32') {
    env.RUNNER_OS = 'Windows';
    options.binary = '';
  }
  return {options, env, vars, saved, trace};
}

async function records(trace) {
  return (await readFile(trace, 'utf8')).trim().split('\n').map((line) => JSON.parse(line));
}

test('managed action keeps credentials in the sealed relay and unsupported runners local', async (t) => {
  const f = await fixture(t, {STOOP_OUTPUTS_RELAY: '/inherited', STOOP_PEER_RELAY: '1', STOOP_OUTPUTS_STORE: '/inherited'});
  const state = await setup(f.options);
  if (process.platform === 'win32') {
    assert.equal(state.shim, true);
    assert.equal(state.managedStarted, false);
    assert.equal(f.vars.STOOP_PASS_MODE, 'off');
    assert.equal(f.vars.STOOP_PASS, '');
    assert.equal(f.vars.STOOP_PEER_RELAY, '');
    assert.equal(f.vars.STOOP_OUTPUTS_RELAY, '');
    assert.equal(f.vars.STOOP_PASS_SEALED, '1');
    assert.equal(f.env.STOOP_SECRET_KEY, undefined);
    assert.equal(JSON.stringify(f.saved).includes(key), false);
    await finish({env: f.env, coreApi: f.options.coreApi, cacheApi: f.options.cacheApi});
    await assert.rejects(readFile(f.trace), {code: 'ENOENT'});
    return;
  }
  assert.equal(state.managedStarted, true);
  assert.equal(f.vars.STOOP_PASS_SEALED, '1');
  assert.equal(f.vars.STOOP_PASS_MODE, 'on');
  assert.equal(f.vars.STOOP_PASS, path.join(f.env.RUNNER_TEMP, 'stoop', 'relay.sock'));
  assert.equal(f.vars.STOOP_OUTPUTS_RELAY, '');
  assert.equal(f.vars.STOOP_PEER_RELAY, '');
  assert.equal(f.vars.STOOP_OUTPUTS_STORE, path.join(f.env.RUNNER_TEMP, 'stoop', 'managed', 'outputs'));
  assert.equal(f.env.STOOP_SECRET_KEY, undefined);
  assert.equal(JSON.stringify(f.saved).includes(key), false);
  await finish({env: {...f.env, ...f.vars, STOOP_SECRET_KEY: key}, coreApi: f.options.coreApi, cacheApi: f.options.cacheApi});
  const calls = await records(f.trace);
  assert.deepEqual(calls.filter((call) => call.key).map((call) => call.args), [['relay', 'start', '--managed']]);
  assert.ok(calls.some((call) => call.args[0] === 'summary'));
  assert.ok(calls.some((call) => call.args[0] === 'report'));
  assert.ok(calls.some((call) => call.args.join(' ') === 'relay flush --deadline-ms 60000'));
  assert.ok(calls.some((call) => call.args.join(' ') === 'relay stop'));
});

test('the GitHub queue can share its default-branch push, not arbitrary bot work', async (t) => {
  const sender = {login: 'github-merge-queue[bot]', id: 118344674, type: 'Bot'};
  const after = 'a'.repeat(40);
  const f = await fixture(t, {GITHUB_ACTOR: sender.login, GITHUB_ACTOR_ID: String(sender.id), GITHUB_SHA: after});
  const event = {sender, after, repository: repo, ref: f.env.GITHUB_REF, deleted: false};
  f.options.payload = event;
  const allowed = (env, patch) => trustedManagedJob({...f.env, ...env}, {...event, ...patch});
  assert.equal(allowed({}, {}), true);
  assert.equal(allowed({GITHUB_EVENT_NAME: 'merge_group'}, {}), true);
  for (const type of ['User', 'App']) assert.equal(allowed({}, {sender: {...sender, type}}), false);
  for (const login of ['github-actions[bot]', 'other[bot]']) {
    assert.equal(allowed({GITHUB_ACTOR: login}, {sender: {...sender, login}}), false);
  }
  for (const ref of ['refs/heads/other', 'refs/tags/main', 'refs/heads/gh-readonly-queue/main/pr-1']) {
    assert.equal(allowed({GITHUB_REF: ref}, {ref}), false);
  }
  assert.equal(allowed({GITHUB_SERVER_URL: 'https://example.invalid'}, {}), false);
  assert.equal(allowed({GITHUB_ACTOR_ID: '321'}, {}), false);
  assert.equal(allowed({GITHUB_TRIGGERING_ACTOR: 'dependabot[bot]'}, {}), false);
  assert.equal(allowed({}, {sender: {...sender, id: 321}}), false);
  assert.equal(allowed({}, {repository: {...repo, default_branch: ''}}), false);
  assert.equal(allowed({}, {repository: {...repo, id: 456}}), false);
  assert.equal(allowed({}, {ref: 'refs/heads/other'}), false);
  assert.equal(allowed({}, {after: 'b'.repeat(40)}), false);
  assert.equal(allowed({}, {deleted: true}), false);
  const state = await setup(f.options);
  assert.equal(state.managedStarted, process.platform !== 'win32');
  assert.equal(f.vars.STOOP_PASS_MODE, process.platform === 'win32' ? 'off' : 'on');
});

test('failed managed startup and ineligible jobs never access cache or peer sharing', async (t) => {
  for (const scenario of ['failed', 'fork']) {
    const f = await fixture(t, scenario === 'failed' ? {FAIL_START: '1'} : {});
    if (scenario === 'fork') {
      f.env.GITHUB_EVENT_NAME = 'pull_request';
      f.options.payload = {...payload, pull_request: {head: {repo: {id: 456, full_name: 'other/fork'}}, base: {repo}}};
    }
    const state = await setup(f.options);
    assert.equal(state.managedStarted, false);
    assert.equal(f.vars.STOOP_PASS_MODE, 'off');
    assert.equal(f.vars.STOOP_PASS_SEALED, '1');
    await finish({env: {...f.env, ...f.vars}, coreApi: f.options.coreApi, cacheApi: f.options.cacheApi});
    if (process.platform === 'win32') {
      assert.equal(state.shim, true);
      await assert.rejects(readFile(f.trace), {code: 'ENOENT'});
      continue;
    }
    const calls = await records(f.trace);
    assert.equal(calls.filter((call) => call.key).length, scenario === 'failed' ? 1 : 0);
    assert.equal(calls.some((call) => call.args[1] === 'flush'), false);
  }
});

test('trusted requests reject missing and malformed keys; unknown events cannot share', async (t) => {
  for (const bad of ['', 'stoopsk1_wrong', `stoopsk1_${'A'.repeat(42)}B`]) {
    const f = await fixture(t, {STOOP_SECRET_KEY: bad});
    if (process.platform !== 'win32') {
      await assert.rejects(setup(f.options), /valid STOOP_SECRET_KEY/);
    } else {
      f.options.binary = path.join(f.env.RUNNER_TEMP, 'unused.cmd');
      const state = await setup(f.options);
      assert.equal(state.managedStarted, false);
    }
    assert.equal(f.env.STOOP_SECRET_KEY, undefined);
  }
  const base = {GITHUB_EVENT_NAME: 'push', GITHUB_REPOSITORY: repo.full_name, GITHUB_REPOSITORY_ID: '123', GITHUB_ACTOR: 'developer'};
  assert.equal(trustedManagedJob(base, payload), true);
  assert.equal(trustedManagedJob({...base, GITHUB_EVENT_NAME: 'pull_request_target'}, payload), false);
  assert.equal(trustedManagedJob({...base, GITHUB_ACTOR: 'dependabot[bot]'}, {...payload, sender: {login: 'dependabot[bot]', type: 'Bot'}}), false);
  assert.equal(trustedManagedJob({...base, GITHUB_REPOSITORY_ID: ''}, payload), false);
  assert.equal(trustedManagedJob({...base, GITHUB_EVENT_NAME: 'pull_request'}, {...payload, pull_request: {head: {repo}, base: {repo}}}), true);
  assert.equal(trustedManagedJob({...base, GITHUB_EVENT_NAME: 'merge_group'}, payload), true);
});

const queueRepo = {...repo, name: 'repo', fork: false, owner: {login: 'owner', id: 45}, default_branch: 'release/v1.2'};
const queueSender = {login: 'example-queue[bot]', type: 'Bot', id: 7654321};
const queueGroup = {
  head_ref: `refs/heads/gh-readonly-queue/release/v1.2/pr-42-${'c'.repeat(40)}`,
  base_ref: 'refs/heads/release/v1.2', base_sha: 'a'.repeat(40), head_sha: 'b'.repeat(40),
  head_commit: {id: 'b'.repeat(40)},
};
const token = 'setup-only-token';
const repositoryUrl = 'https://api.github.com/repos/owner/repo';
const policyPath = '.github/stoop-merge-group-senders';
const pin = String(queueSender.id);
const unix = {skip: process.platform === 'win32'};

function policy(text = pin) {
  return {type: 'file', path: policyPath, name: 'stoop-merge-group-senders', encoding: 'base64',
    size: Buffer.byteLength(text), content: Buffer.from(text).toString('base64') + '\n'};
}

async function queueFixture(t) {
  const f = await fixture(t, {STOOP_REPORT: 'off', ACTIONS_CACHE_MODE: 'read',
    GITHUB_EVENT_NAME: 'merge_group', GITHUB_ACTOR: queueSender.login, GITHUB_TRIGGERING_ACTOR: queueSender.login,
    GITHUB_ACTOR_ID: pin, GITHUB_REPOSITORY_OWNER_ID: String(queueRepo.owner.id), GITHUB_REPOSITORY_OWNER: 'owner',
    GITHUB_SHA: queueGroup.head_sha, GITHUB_REF: queueGroup.head_ref, 'INPUT_GITHUB-TOKEN': token,
    GITHUB_API_URL: 'https://example.invalid', STOOP_MERGE_GROUP_SENDERS: pin});
  f.requests = [];
  f.current = () => Response.json(queueRepo);
  f.policy = () => Response.json(policy());
  f.options.payload = {action: 'checks_requested', repository: queueRepo, sender: queueSender, merge_group: queueGroup};
  f.options.inputToken = token;
  f.options.fetcher = async (url, init) => {
    f.requests.push({url, init});
    return url === repositoryUrl ? f.current() : f.policy();
  };
  return f;
}

async function expectLocal(f, requests, reason) {
  const state = await setup(f.options);
  assert.equal(state.managedStarted, false, reason);
  assert.equal(state.shim, false, reason);
  assert.equal(f.vars.STOOP_PASS_SEALED, '1', reason);
  assert.equal(f.vars.STOOP_PASS_MODE, 'off', reason);
  assert.equal(f.vars.STOOP_PASS, '', reason);
  assert.equal(f.env.STOOP_SECRET_KEY, undefined, reason);
  assert.equal(f.requests.length, requests, reason);
  assert.ok((await records(f.trace)).every((call) => !call.key && !call.token && call.args[0] !== 'relay'), reason);
}

test('custom queue bots read pins only on the current default branch with the setup token', unix, async (t) => {
  for (const text of [pin, `1\n${pin}\n10\n${Number.MAX_SAFE_INTEGER}\n`]) {
    const f = await queueFixture(t);
    assert.equal(trustedManagedJob(f.env, f.options.payload), false);
    f.env.GITHUB_EVENT_PATH = path.join(f.env.RUNNER_TEMP, 'event.json');
    await writeFile(f.env.GITHUB_EVENT_PATH, JSON.stringify(f.options.payload));
    delete f.options.payload;
    f.policy = () => Response.json(policy(text));
    const state = await setup(f.options);
    assert.equal(state.role, 'record');
    assert.equal(state.managedStarted, true);
    assert.equal(f.vars.STOOP_PASS_MODE, 'on');
    assert.deepEqual(f.requests.map(({url}) => url), [
      repositoryUrl, `${repositoryUrl}/contents/${policyPath}?ref=refs%2Fheads%2Frelease%2Fv1.2`,
    ]);
    for (const {init} of f.requests) {
      assert.equal(init.method, 'GET');
      assert.equal(init.redirect, 'error');
      assert.equal(init.headers.authorization, `Bearer ${token}`);
      assert.equal(init.signal, f.requests[0].init.signal);
    }
    const calls = await records(f.trace);
    assert.deepEqual(calls.filter((call) => call.key).map((call) => call.args), [['relay', 'start', '--managed']]);
    assert.ok(calls.every((call) => !call.token));
    assert.ok(!JSON.stringify(f.saved).includes(token));
  }
});

test('ordinary users, built-in bots and nonmanaged setup never read queue policy', unix, async (t) => {
  for (const login of ['developer', 'github-actions[bot]', 'github-merge-queue[bot]']) {
    const f = await queueFixture(t);
    f.env.GITHUB_ACTOR = f.env.GITHUB_TRIGGERING_ACTOR = login;
    f.options.payload.sender = {login, type: login === 'developer' ? 'User' : 'Bot'};
    assert.equal((await setup(f.options)).managedStarted, true);
    assert.deepEqual(f.requests, []);
  }
  const off = await queueFixture(t);
  off.options.inputMode = 'off';
  assert.equal((await setup(off.options)).managedStarted, false);
  assert.deepEqual(off.requests, []);

  const f = await queueFixture(t);
  Object.assign(f.options, {inputSharedPasses: '', inputRelay: 'off', outputsRelay: false, outputsPublish: false});
  f.env.ACTIONS_CACHE_MODE = 'none';
  f.options.cacheApi.available = () => false;
  assert.equal((await setup(f.options)).managed, false);
  assert.deepEqual(f.requests, []);
});

test('invalid event, identity, credentials or queue checkout never send a request', unix, async (t) => {
  const group = (fields) => ({merge_group: {...queueGroup, ...fields}});
  const sender = (fields) => ({sender: {...queueSender, ...fields}});
  const repository = (fields) => ({repository: {...queueRepo, ...fields}});
  const bot = (login) => [{GITHUB_ACTOR: login, GITHUB_TRIGGERING_ACTOR: login}, sender({login})];
  const cases = [
    ['push', {GITHUB_EVENT_NAME: 'push'}],
    ['pull request', {GITHUB_EVENT_NAME: 'pull_request'}, {pull_request: {head: {repo}, base: {repo}}}],
    ['wrong action', {}, {action: 'destroyed'}], ['no group', {}, {merge_group: null}],
    ['server', {GITHUB_SERVER_URL: 'https://example.invalid'}], ['fork', {}, repository({fork: true})],
    ['cross-repo', {}, repository({full_name: 'owner/other'})], ['repository id', {GITHUB_REPOSITORY_ID: '456'}],
    ['owner id', {GITHUB_REPOSITORY_OWNER_ID: '99'}], ['missing owner', {}, repository({owner: undefined})],
    ['mismatched owner', {}, repository({owner: {id: 45, login: 'other'}})],
    ['actor id', {GITHUB_ACTOR_ID: '1'}], ['sender login', {}, sender({login: 'other[bot]'})],
    ['user spoof', {}, sender({type: 'User'})], ['sender type', {}, sender({type: 'App'})],
    ['text id', {}, sender({id: pin})], ['zero id', {GITHUB_ACTOR_ID: '0'}, sender({id: 0})],
    ['unsafe id', {GITHUB_ACTOR_ID: '9007199254740992'}, sender({id: 9007199254740992})],
    ['dependabot', ...bot('dependabot[bot]')], ['bad login', ...bot('example-queue')],
    ['rerun', {GITHUB_TRIGGERING_ACTOR: 'other'}], ['dependabot rerun', {GITHUB_TRIGGERING_ACTOR: 'dependabot[bot]'}],
    ['different head', {GITHUB_SHA: 'f'.repeat(40)}], ['different ref', {GITHUB_REF: 'refs/heads/main'}],
    ['wrong base', {}, group({base_ref: 'refs/heads/main'})], ['bad base', {}, group({base_sha: '0'.repeat(40)})],
    ['same sha', {}, group({base_sha: queueGroup.head_sha})], ['head commit', {}, group({head_commit: {id: queueGroup.base_sha}})],
    ['bad head', {GITHUB_SHA: 'abc'}, group({head_sha: 'abc', head_commit: {id: 'abc'}})],
    ['missing token', {GITHUB_TOKEN: 'ambient'}, {}, {inputToken: ''}], ['unsafe token', {}, {}, {inputToken: 'a\nb'}],
    ['missing key', {STOOP_SECRET_KEY: ''}], ['bad key', {STOOP_SECRET_KEY: 'invalid'}],
    ['missing OIDC', {ACTIONS_ID_TOKEN_REQUEST_TOKEN: ''}], ['bad scope', {}, {}, {inputScope: '../other'}],
  ];
  for (const name of ['owner/..', '../repo', 'owner/%2Frepo', 'owner/repo/other', 'owner/repo?ref=other']) {
    cases.push([name, {GITHUB_REPOSITORY: name}, repository({full_name: name, name: undefined})]);
  }
  for (const branch of ['../main', 'main%2Fother', 'release//other', 'refs/heads/main', 'gh-readonly-queue/main']) {
    const head_ref = queueGroup.head_ref.replace(queueRepo.default_branch, branch);
    cases.push([branch, {GITHUB_REF: head_ref}, {...repository({default_branch: branch}), ...group({head_ref, base_ref: `refs/heads/${branch}`})}]);
  }
  for (const suffix of ['pr-0-', 'pr-01-', 'pr-2-abc', 'pr-3-%2F', 'pr-4-../', 'pr-4-/']) {
    const head_ref = queueGroup.head_ref.replace('pr-42-', suffix);
    cases.push([suffix, {GITHUB_REF: head_ref}, group({head_ref})]);
  }
  for (const [reason, env, payload, options] of cases) {
    const f = await queueFixture(t);
    Object.assign(f.env, env);
    Object.assign(f.options.payload, payload);
    Object.assign(f.options, options);
    await expectLocal(f, 0, reason);
  }
});

test('missing, malformed or stale repository policy cannot turn on managed sharing', unix, async (t) => {
  for (const patch of [{id: 98}, {full_name: 'owner/other'}, {fork: true}, {owner: {id: 77}}, {default_branch: 'main'}]) {
    const f = await queueFixture(t);
    f.current = () => Response.json({...queueRepo, ...patch});
    await expectLocal(f, 1, JSON.stringify(patch));
  }
  for (const text of ['', '42', '*', `*\n${pin}`, `${pin}\n0`, `0${pin}`, `${pin}\n01`, `${pin}\n${pin}`,
    `${pin}\n1\n2\n3\n4`, `${pin}\n9007199254740992`, `${pin}\n\n`, `${pin}\r\n`, `${pin} `, `${pin}\n${'1'.repeat(1024)}`]) {
    const f = await queueFixture(t);
    f.policy = () => Response.json(policy(text));
    await expectLocal(f, 2, JSON.stringify(text));
  }
  for (const patch of [{type: 'symlink'}, {target: '../other'}, {mode: '120000'}, {submodule_git_url: 'other'},
    {path: 'other'}, {encoding: 'none'}, {size: 1}, {content: `!${policy().content}`}]) {
    const f = await queueFixture(t);
    f.policy = () => Response.json({...policy(), ...patch});
    await expectLocal(f, 2, JSON.stringify(patch));
  }
  const malformed = await queueFixture(t);
  malformed.policy = () => new Response(JSON.stringify(policy()) + 'trailing data');
  await expectLocal(malformed, 2, 'malformed document');
  for (const status of [206, 302, 401, 404, 503]) {
    const f = await queueFixture(t);
    f.policy = () => Response.json(policy(), {status});
    await expectLocal(f, 2, `HTTP ${status}`);
  }
});

test('policy errors expose no credentials, cached store, pins or provider messages to the job', unix, async (t) => {
  const f = await queueFixture(t);
  const logs = [];
  const capture = (...args) => logs.push(...args);
  for (const name of ['log', 'warn', 'error']) t.mock.method(console, name, capture);
  f.options.coreApi.warning = f.options.coreApi.notice = capture;
  const cache = Object.keys(f.options.cacheApi).map((name) => t.mock.method(f.options.cacheApi, name));
  f.env.ACTIONS_CACHE_MODE = '';
  f.env.STOOP_PEER_RELAY = '1';
  f.env.STOOP_PASS = '/inherited';
  const stale = path.join(f.env.RUNNER_TEMP, 'stoop', 'managed', 'store');
  await mkdir(stale, {recursive: true});
  await writeFile(path.join(stale, 'prior'), 'old');
  await mkdir(path.join(f.env.GITHUB_WORKSPACE, '.github'));
  await writeFile(path.join(f.env.GITHUB_WORKSPACE, policyPath), pin);
  f.policy = () => { throw Error(`private-response ${token} ${pin} ${key}`); };
  await expectLocal(f, 2, 'network failure');
  assert.equal(f.vars.STOOP_PEER_RELAY, '');
  await assert.rejects(readFile(path.join(stale, 'prior')), {code: 'ENOENT'});
  await finish({env: f.env, coreApi: f.options.coreApi, cacheApi: f.options.cacheApi});
  assert.ok(cache.every((fn) => fn.mock.callCount() === 0));
  const exposed = JSON.stringify([logs, f.saved, f.vars]);
  for (const value of ['private-response', token, pin, key]) assert.ok(!exposed.includes(value));
});

test('policy reads stop on a streamed size overrun and share one deadline through the final body', unix, async (t) => {
  const large = await queueFixture(t);
  let cancelled = false;
  large.policy = () => new Response(new ReadableStream({
    start(controller) {
      controller.enqueue(Buffer.alloc(5000, 32));
      controller.enqueue(Buffer.alloc(5000, 32));
      controller.enqueue(Buffer.from(JSON.stringify(policy())));
    },
    pull(controller) { controller.close(); },
    cancel() { cancelled = true; },
  }));
  await expectLocal(large, 2, 'stream over budget');
  assert.equal(cancelled, true);

  const slow = await queueFixture(t);
  let aborted = false;
  t.mock.timers.enable({apis: ['setTimeout']});
  slow.current = () => {
    t.mock.timers.tick(6000);
    return Response.json(queueRepo);
  };
  slow.policy = () => new Response(new ReadableStream({
    pull(controller) {
      t.mock.timers.tick(4000);
      aborted = slow.requests[1].init.signal.aborted;
      controller.enqueue(Buffer.from(JSON.stringify(policy())));
      controller.close();
    },
  }));
  await expectLocal(slow, 2, 'read deadline');
  assert.equal(aborted, true);
});
