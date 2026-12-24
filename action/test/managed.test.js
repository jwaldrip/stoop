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
fs.appendFileSync(process.env.TRACE_FILE, JSON.stringify({args, finalize: process.env.STOOP_FINALIZE_JOB, key: !!process.env.STOOP_SECRET_KEY, token: !!process.env['INPUT_GITHUB-TOKEN'], store: process.env.STOOP_STORE, outputs: process.env.STOOP_OUTPUTS_STORE}) + String.fromCharCode(10));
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
  assert.deepEqual(calls.filter((call) => call.finalize === '1').map((call) => call.args),
    [['relay', 'flush', '--deadline-ms', '60000']]);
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

test('an invalid managed scope names the fix and keeps the relay off', async (t) => {
  for (const inputScope of ['', 'bad/name', 'x'.repeat(129)]) {
    const f = await fixture(t);
    const warnings = [];
    f.options.coreApi.warning = (message) => warnings.push(message);
    const state = await setup({...f.options, inputScope});
    assert.equal(state.managedStarted, false);
    assert.equal(f.vars.STOOP_PASS_MODE, 'off');
    assert.equal(f.vars.STOOP_PASS, '');
    assert.ok(warnings.some((msg) => msg.includes('managed sharing is off: set with.scope')));
    assert.equal(f.env.STOOP_SECRET_KEY, undefined);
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
const policyPath = '.github/stoop-merge-group-senders';
const batchPath = '.github/stoop-batch-senders';
const pullRequestPath = '.github/stoop-pull-request-senders';
const pin = String(queueSender.id);
const unix = {skip: process.platform === 'win32'};

function policy(text = pin) {
  return {__typename: 'Blob', byteSize: Buffer.byteLength(text), isBinary: false, isTruncated: false, text};
}

function merge(oid, first, second) {
  return {oid, parents: {totalCount: 2, nodes: [{oid: first}, {oid: second}]}};
}

async function queueFixture(t) {
  const f = await fixture(t, {STOOP_REPORT: 'off', ACTIONS_CACHE_MODE: 'read',
    GITHUB_EVENT_NAME: 'merge_group', GITHUB_ACTOR: queueSender.login, GITHUB_TRIGGERING_ACTOR: queueSender.login,
    GITHUB_ACTOR_ID: pin, GITHUB_REPOSITORY_OWNER_ID: String(queueRepo.owner.id), GITHUB_REPOSITORY_OWNER: 'owner',
    GITHUB_SHA: queueGroup.head_sha, GITHUB_REF: queueGroup.head_ref, 'INPUT_GITHUB-TOKEN': token,
    GITHUB_API_URL: 'https://example.invalid', STOOP_MERGE_GROUP_SENDERS: pin});
  f.requests = [];
  f.current = {
    databaseId: queueRepo.id, nameWithOwner: queueRepo.full_name, isFork: false,
    owner: {login: queueRepo.owner.login, databaseId: queueRepo.owner.id},
    defaultBranchRef: {name: queueRepo.default_branch, target: {
      oid: 'd'.repeat(40), policy: {path: policyPath, mode: 0o100644, object: policy()},
    }},
    merge: merge(queueGroup.head_sha, 'c'.repeat(40), 'e'.repeat(40)),
  };
  f.read = () => Response.json({data: {repository: f.current}});
  f.options.payload = {action: 'checks_requested', repository: queueRepo, sender: queueSender, merge_group: queueGroup};
  f.options.inputToken = token;
  f.options.fetcher = async (url, init) => {
    f.requests.push({url, init});
    return f.read(JSON.parse(init.body).variables);
  };
  return f;
}

async function batchFixture(t, action = 'opened') {
  const f = await queueFixture(t);
  const head = {ref: `merge-batch/v1/${'f'.repeat(64)}`, sha: '3'.repeat(40), repo: queueRepo};
  const base = {ref: queueRepo.default_branch, sha: '2'.repeat(40), repo: queueRepo};
  Object.assign(f.env, {
    GITHUB_EVENT_NAME: 'pull_request', GITHUB_REF: 'refs/pull/17/merge', GITHUB_SHA: '1'.repeat(40),
    GITHUB_HEAD_REF: head.ref, GITHUB_BASE_REF: base.ref, STOOP_BATCH_SENDERS: pin,
  });
  f.options.payload = {action, repository: queueRepo, sender: queueSender, number: 17,
    pull_request: {number: 17, state: 'open', draft: false, user: queueSender, head, base}};
  f.current.merge = merge(f.env.GITHUB_SHA, base.sha, head.sha);
  f.current.defaultBranchRef.target.policy.path = batchPath;
  return f;
}

async function pullRequestFixture(t, action = 'opened') {
  const f = await batchFixture(t, action);
  f.options.payload.pull_request.user = {login: 'developer', type: 'User', id: 1234};
  f.options.payload.pull_request.head.ref = f.env.GITHUB_HEAD_REF = 'feature/fix';
  f.current.defaultBranchRef.target.policy.path = pullRequestPath;
  return f;
}

function checkQuery(f, expectedPath) {
  assert.equal(f.requests.length, 1);
  const [{url, init}] = f.requests;
  assert.equal(url, 'https://api.github.com/graphql');
  assert.equal(init.method, 'POST');
  assert.equal(init.redirect, 'error');
  assert.equal(init.headers.authorization, `Bearer ${token}`);
  const {variables} = JSON.parse(init.body);
  assert.deepEqual(variables, {owner: 'owner', name: 'repo', at: f.env.GITHUB_SHA,
    path: expectedPath});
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
    f.current.defaultBranchRef.target.policy.object = policy(text);
    const state = await setup(f.options);
    assert.equal(state.role, 'record');
    assert.equal(state.managedStarted, true);
    assert.equal(f.vars.STOOP_PASS_MODE, 'on');
    checkQuery(f, policyPath);
    const calls = await records(f.trace);
    assert.deepEqual(calls.filter((call) => call.key).map((call) => call.args), [['relay', 'start', '--managed']]);
    assert.ok(calls.every((call) => !call.token));
    assert.ok(!JSON.stringify(f.saved).includes(token));
  }
});

test('a pinned batch author can create and repair a verified synthetic pull checkout', unix, async (t) => {
  for (const action of ['opened', 'synchronize']) {
    const f = await batchFixture(t, action);
    assert.equal(trustedManagedJob(f.env, f.options.payload), false);
    const state = await setup(f.options);
    assert.equal(state.role, 'record');
    assert.equal(state.managedStarted, true);
    assert.equal(f.vars.STOOP_PASS_MODE, 'on');
    checkQuery(f, batchPath);
    const calls = await records(f.trace);
    assert.deepEqual(calls.filter((call) => call.key).map((call) => call.args), [['relay', 'start', '--managed']]);
    assert.ok(calls.every((call) => !call.token));
  }
});

test('listed bots may share on same-repository pull requests authored by a person', unix, async (t) => {
  for (const action of ['opened', 'reopened', 'synchronize']) {
    const f = await pullRequestFixture(t, action);
    f.options.payload.pull_request.draft = true;
    assert.equal((await setup(f.options)).managedStarted, true, action);
    checkQuery(f, pullRequestPath);
    const {query} = JSON.parse(f.requests[0].init.body);
    assert.match(query, /defaultBranchRef\s*\{[\s\S]*policy:\s*file\(path:\$path\)/);
    assert.deepEqual((await records(f.trace)).filter((call) => call.key).map((call) => call.args),
      [['relay', 'start', '--managed']]);
  }
});

test('ordinary PR policy also admits a batch-shaped pull request', unix, async (t) => {
  const f = await batchFixture(t);
  f.current.defaultBranchRef.target.policy = null;
  f.current.defaultBranchRef.target.ordinary = {path: pullRequestPath, mode: 0o100644, object: policy()};
  assert.equal((await setup(f.options)).managedStarted, true);
  checkQuery(f, batchPath);
});

test('ordinary PR sender approval is independent and cannot be granted by the PR', unix, async (t) => {
  for (const [reason, patch, requests] of [
    ['unlisted sender', (f) => { f.current.defaultBranchRef.target.policy.object = policy('123'); }, 1],
    ['policy only on PR', async (f) => {
      f.current.defaultBranchRef.target.policy = null;
      await mkdir(path.join(f.env.GITHUB_WORKSPACE, '.github'), {recursive: true});
      await writeFile(path.join(f.env.GITHUB_WORKSPACE, pullRequestPath), pin);
      f.current.merge.policy = {path: pullRequestPath, mode: 0o100644, object: policy()};
    }, 1],
    ['fork', (f) => { f.options.payload.pull_request.head.repo = {...queueRepo, fork: true}; }, 0],
    ['different repository', (f) => { f.options.payload.pull_request.head.repo = {...queueRepo, id: 999}; }, 0],
    ['non-default base', (f) => { f.options.payload.pull_request.base.ref = f.env.GITHUB_BASE_REF = 'other'; }, 0],
    ['bad merge parent', (f) => { f.current.merge.parents.nodes[1].oid = '6'.repeat(40); }, 1],
    ['unsupported action', (f) => { f.options.payload.action = 'edited'; }, 0],
  ]) {
    const f = await pullRequestFixture(t);
    await patch(f);
    await expectLocal(f, requests, reason);
    if (requests) checkQuery(f, pullRequestPath);
  }
});

test('merge groups and batch PRs require separate sender policies', unix, async (t) => {
  for (const [make, wrongPath] of [[queueFixture, batchPath], [batchFixture, policyPath]]) {
    const f = await make(t);
    const target = f.current.defaultBranchRef.target;
    target.policy.path = wrongPath;
    f.read = ({path}) => {
      if (path !== wrongPath) target.policy = null;
      return Response.json({data: {repository: f.current}});
    };
    await expectLocal(f, 1, wrongPath);
  }
});

test('a bot cannot turn an ordinary PR or an unverified repair into a batch', unix, async (t) => {
  for (const [reason, patch] of [
    ['reopened with invalid merge', (e, p, pr) => { p.action = 'reopened'; pr.head.sha = 'bad'; }],
    ['pull_request_target', (e) => { e.GITHUB_EVENT_NAME = 'pull_request_target'; }],
    ['human rerun', (e) => { e.GITHUB_TRIGGERING_ACTOR = 'developer'; }],
    ['wrong actor id', (e) => { e.GITHUB_ACTOR_ID = '111'; }],
    ['wrong actor', (e) => { e.GITHUB_ACTOR = 'other[bot]'; }],
    ['sender', (e, p) => { p.sender = {...queueSender, id: 7}; }],
    ['spoofed user', (e, p) => { p.sender = {...queueSender, type: 'User'}; }],
    ['wrong author', (e, p, pr) => { pr.user = {...queueSender, id: 12}; }],
    ['wrong author login', (e, p, pr) => { pr.user = {...queueSender, login: 'other[bot]'}; }],
    ['wrong author type', (e, p, pr) => { pr.user = {...queueSender, type: 'User'}; }],
    ['draft', (e, p, pr) => { pr.draft = true; }],
    ['closed', (e, p, pr) => { pr.state = 'closed'; }],
    ['payload number', (e, p) => { p.number = 18; }],
    ['PR number', (e, p, pr) => { pr.number = '17'; }],
    ['nonpositive number', (e, p, pr) => { e.GITHUB_REF = 'refs/pull/0/merge'; p.number = pr.number = 0; }],
    ['pull head', (e) => { e.GITHUB_REF = 'refs/pull/17/head'; }],
    ['another merge', (e) => { e.GITHUB_REF = 'refs/pull/9/merge'; }],
    ['base mismatch', (e) => { e.GITHUB_BASE_REF = 'dev'; }],
    ['other base', (e, p, pr) => { pr.base.ref = e.GITHUB_BASE_REF = 'dev'; }],
    ['head mismatch', (e) => { e.GITHUB_HEAD_REF = `merge-batch/v1/${'1'.repeat(64)}`; }],
    ['empty head ref', (e, p, pr) => { pr.head.ref = e.GITHUB_HEAD_REF = ''; }],
    ['uppercase hash', (e, p, pr) => { pr.head.ref = e.GITHUB_HEAD_REF = `merge-batch/v1/${'F'.repeat(64)}`; }],
    ['truncated hash', (e, p, pr) => { pr.head.ref = e.GITHUB_HEAD_REF = pr.head.ref.slice(0, -1); }],
    ['alternate version', (e, p, pr) => { pr.head.ref = e.GITHUB_HEAD_REF = pr.head.ref.replace('/v1/', '/v2/'); }],
    ['fork head', (e, p, pr) => { pr.head.repo = {...queueRepo, fork: true}; }],
    ['cross-repo base', (e, p, pr) => { pr.base.repo = {...queueRepo, id: 999}; }],
    ['changed head owner', (e, p, pr) => { pr.head.repo = {...queueRepo, owner: {...queueRepo.owner, id: 9}}; }],
    ['head SHA', (e, p, pr) => { pr.head.sha = 'abcdef'; }],
    ['base SHA', (e, p, pr) => { pr.base.sha = pr.head.sha; }],
    ['not synthetic', (e, p, pr) => { e.GITHUB_SHA = pr.head.sha; }],
  ]) {
    const f = await batchFixture(t, 'synchronize');
    patch(f.env, f.options.payload, f.options.payload.pull_request);
    const ordinaryPolicyCheck = ['wrong author', 'wrong author login', 'wrong author type', 'draft',
      'uppercase hash', 'truncated hash', 'alternate version'].includes(reason);
    await expectLocal(f, ordinaryPolicyCheck ? 1 : 0, reason);
    if (ordinaryPolicyCheck) checkQuery(f, pullRequestPath);
  }
});

test('the checked merge must have exactly the expected parents in GitHub order', unix, async (t) => {
  for (const [reason, change] of [
    ['other checkout', (m) => { m.oid = '6'.repeat(40); }],
    ['wrong base', (m) => { m.parents.nodes[0].oid = '6'.repeat(40); }],
    ['wrong head', (m) => { m.parents.nodes[1].oid = '6'.repeat(40); }],
    ['reversed', (m) => { m.parents.nodes.reverse(); }],
    ['extra parent', (m) => { m.parents.totalCount = 3; }],
    ['missing parent', (m) => { m.parents.nodes.pop(); }],
    ['missing commit', (m) => { delete m.parents; }],
  ]) {
    const f = await batchFixture(t);
    change(f.current.merge);
    await expectLocal(f, 1, reason);
  }
  for (const [reason, first, second] of [
    ['wrong queue predecessor', queueGroup.base_sha, 'e'.repeat(40)],
    ['duplicate queue parents', 'c'.repeat(40), 'c'.repeat(40)],
    ['bad parent SHA', 'c'.repeat(40), 'bad'],
  ]) {
    const f = await queueFixture(t);
    f.current.merge = merge(queueGroup.head_sha, first, second);
    await expectLocal(f, 1, reason);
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

test('only regular policy files at the selected default commit can authorize a bot', unix, async (t) => {
  for (const make of [queueFixture, batchFixture]) {
    for (const patch of [null, {mode: 0o120000}, {mode: 0o160000}, {mode: undefined},
      {path: 'elsewhere'}, {object: null}]) {
      const f = await make(t);
      const target = f.current.defaultBranchRef.target;
      // A valid blob resolved independently of the commit must never authorize.
      f.current.policy = policy();
      target.policy = patch && {...target.policy, ...patch};
      await expectLocal(f, 1, JSON.stringify(patch));
    }
    const executable = await make(t);
    executable.current.defaultBranchRef.target.policy.mode = 0o100755;
    assert.equal((await setup(executable.options)).managedStarted, true);
  }
});

test('missing, malformed or stale repository policy cannot turn on managed sharing', unix, async (t) => {
  for (const patch of [{databaseId: 98}, {nameWithOwner: 'owner/other'}, {isFork: true},
    {owner: {login: 'owner', databaseId: 77}}, {owner: {login: 'other', databaseId: queueRepo.owner.id}},
    {defaultBranchRef: {name: 'main', target: {oid: 'd'.repeat(40)}}},
    {defaultBranchRef: {name: queueRepo.default_branch, target: {oid: 'invalid'}}}, {merge: null}]) {
    const f = await queueFixture(t);
    Object.assign(f.current, patch);
    await expectLocal(f, 1, JSON.stringify(patch));
  }
  const partial = await batchFixture(t);
  partial.read = () => Response.json({errors: [{message: 'incomplete'}], data: {repository: partial.current}});
  await expectLocal(partial, 1, 'GraphQL errors alongside otherwise valid data');
  for (const text of ['', '42', '*', `*\n${pin}`, `${pin}\n0`, `0${pin}`, `${pin}\n01`, `${pin}\n${pin}`,
    `${pin}\n1\n2\n3\n4`, `${pin}\n9007199254740992`, `${pin}\n\n`, `${pin}\r\n`, `${pin} `, `${pin}\n${'1'.repeat(1024)}`]) {
    const f = await queueFixture(t);
    f.current.defaultBranchRef.target.policy.object = policy(text);
    await expectLocal(f, 1, JSON.stringify(text));
  }
  for (const patch of [{__typename: 'Tree'}, {byteSize: 1}, {isBinary: true}, {isTruncated: true},
    {isBinary: null}, {isTruncated: undefined}, {text: null}]) {
    const f = await queueFixture(t);
    Object.assign(f.current.defaultBranchRef.target.policy.object, patch);
    await expectLocal(f, 1, JSON.stringify(patch));
  }
  const malformed = await queueFixture(t);
  malformed.read = () => new Response(JSON.stringify({data: {repository: malformed.current}}) + 'trailing data');
  await expectLocal(malformed, 1, 'malformed document');
  for (const status of [206, 302, 401, 404, 503]) {
    const f = await queueFixture(t);
    f.read = () => Response.json({data: {repository: f.current}}, {status});
    await expectLocal(f, 1, `HTTP ${status}`);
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
  f.read = () => { throw Error(`private-response ${token} ${pin} ${key}`); };
  await expectLocal(f, 1, 'network failure');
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
  large.read = () => new Response(new ReadableStream({
    start(controller) {
      controller.enqueue(Buffer.alloc(5000, 32));
      controller.enqueue(Buffer.alloc(5000, 32));
      controller.enqueue(Buffer.from(JSON.stringify({data: {repository: large.current}})));
    },
    pull(controller) { controller.close(); },
    cancel() { cancelled = true; },
  }));
  await expectLocal(large, 1, 'stream over budget');
  assert.equal(cancelled, true);

  const slow = await queueFixture(t);
  let aborted = false;
  t.mock.timers.enable({apis: ['setTimeout']});
  slow.read = () => {
    t.mock.timers.tick(6000);
    return new Response(new ReadableStream({
      pull(controller) {
        t.mock.timers.tick(4000);
        aborted = slow.requests[0].init.signal.aborted;
        controller.enqueue(Buffer.from(JSON.stringify({data: {repository: slow.current}})));
        controller.close();
      },
    }));
  };
  await expectLocal(slow, 1, 'read deadline');
  assert.equal(aborted, true);
});
