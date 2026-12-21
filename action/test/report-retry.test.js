import {test} from 'node:test';
import assert from 'node:assert/strict';
import {mkdtemp, rm, writeFile, readFile} from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import {report} from '../src/report.js';
import {projectFor} from '../src/lib/metrics-line.js';

const body = JSON.stringify({v: 1, source: 'github-actions', report: '0'.repeat(32), seq: 1, project: projectFor('owner/repo'), checks: 1, skipped: 0, skipped_unknown: 0, saved_ms: 0, overhead_ms: 0, largest_saved_ms: 0, longest_unchanged_s: 0, inputs_checked: 0});

async function fixture(fn, attempt = 2) {
  const dir = await mkdtemp(path.join(os.tmpdir(), 'stoop-report-'));
  try {
    const file = path.join(dir, 'event');
    await writeFile(file, JSON.stringify({repository: {full_name: 'owner/repo'}, workflow_run: {id: 1, run_attempt: attempt, head_repository: {full_name: 'owner/repo'}}}));
    const env = {GITHUB_EVENT_NAME: 'workflow_run', GITHUB_EVENT_PATH: file, GITHUB_REPOSITORY: 'owner/repo'};
    const calls = [];
    const coreApi = {getInput: () => '', warning() {}, setSecret: (x) => calls.push(['secret', x]), getIDToken: async (x) => { calls.push(['token', x]); return 'token'; }, summary: {addTable() { return this; }, async write() { calls.push(['summary']); }}};
    await fn({env, coreApi, calls});
  } finally { await rm(dir, {recursive: true, force: true}); }
}

test('respects quota and skips cross-repository runs', () => fixture(async ({env, coreApi}) => {
  let calls = 0;
  const fetcher = async () => { calls++; return Response.json({jobs: [{id: 1}]}, {headers: {'x-ratelimit-remaining': '299'}}); };
  await report({env, coreApi, fetcher});
  assert.equal(calls, 1);
  env.GITHUB_REPOSITORY = 'other/repo';
  await report({env, coreApi, fetcher});
  assert.equal(calls, 1);
  env.STOOP_REPORT = 'off';
  await report({env, coreApi, fetcher});
  assert.equal(calls, 1);
}));

test('a complete 50-job page leaves the last available read for its log', () => fixture(async ({env, coreApi}) => {
  let pages = 0;
  const fetcher = async (url) => {
    if (url.includes('/attempts/')) {
      pages++;
      const jobs = Array.from({length: 50}, (_, i) => ({id: i + 1, status: 'completed', conclusion: 'skipped'}));
      Object.assign(jobs[49], {conclusion: 'success', check_run_url: 'https://api.github.com/check-runs/50'});
      return Response.json({total_count: 50, jobs: pages === 1 ? jobs : []},
        {headers: {'x-ratelimit-remaining': String(301 - pages)}});
    }
    if (url.endsWith('/jobs/50/logs')) return new Response(`stoop: metrics-v1 ${body}`);
    return new Response(null, {status: 204});
  };
  const result = await report({env, coreApi, fetcher});
  assert.equal(result.reported, 1);
  assert.equal(pages, 1);
}, 1));

test('the summary distinguishes an API reserve stop from no eligible jobs', () => fixture(async ({env, coreApi}) => {
  const warnings = [];
  let table;
  coreApi.warning = text => warnings.push(text);
  coreApi.summary.addTable = function (rows) { table = rows; return this; };
  for (const total of [50, 51]) {
    let reads = 0;
    const fetcher = async () => {
      reads++;
      const jobs = Array.from({length: 50}, (_, i) => ({id: i + 1, status: 'completed', conclusion: 'success'}));
      return Response.json({total_count: total, jobs}, {headers: {'x-ratelimit-remaining': '299'}});
    };
    await report({env, coreApi, fetcher});
    assert.equal(reads, 1);
    assert.equal(table[0].at(-1), 'Incomplete coverage');
    assert.equal(table[1].at(-1), 'GitHub API reserve reached');
  }
  assert.equal(warnings.length, 2);
}, 1));

test('a failed second page reports incomplete coverage instead of a clean zero', () => fixture(async ({env, coreApi}) => {
  const warnings = [];
  coreApi.warning = text => warnings.push(text);
  const result = await report({env, coreApi, fetcher: async url => {
    if (url.endsWith('&page=1')) return Response.json({total_count: 51, jobs: Array.from({length: 50}, (_, id) => ({id}))});
    return new Response(null, {status: 502});
  }});
  assert.equal(result.failed, 1);
  assert.match(warnings[0], /incomplete coverage/);
}, 1));

test('refreshes a rejected OIDC token once', () => fixture(async ({env, coreApi, calls}) => {
  let posts = 0;
  const fetcher = async (url) => {
    url = String(url);
    if (url.includes('/attempts/')) return Response.json({jobs: [{id: 1, status: 'completed', conclusion: 'success', steps: [{name: 'stoop'}], check_run_url: 'https://api.github.com/check-runs/5'}]});
    if (url.endsWith('/logs')) return new Response(`stoop: metrics-v1 ${body}`);
    return new Response(null, {status: ++posts === 1 ? 401 : 204});
  };
  const result = await report({env, coreApi, fetcher, sleep: async () => {}});
  assert.equal(result.reported, 1);
  assert.equal(calls.filter(([kind, audience]) => kind === 'token' && audience.endsWith('/v1/reports')).length, 2);
}));

test('stops after five consecutive report refusals', () => fixture(async ({env, coreApi}) => {
  let posts = 0;
  const jobs = Array.from({length: 7}, (_, i) => ({id: i + 1, status: 'completed', conclusion: 'success', steps: [{name: 'stoop'}], check_run_url: `https://api.github.com/check-runs/${i + 1}`}));
  const fetcher = async (url) => {
    url = String(url);
    if (url.includes('/attempts/')) return Response.json({jobs});
    if (url.endsWith('/logs')) {
      const id = url.split('/').at(-2);
      return new Response(`stoop: metrics-v1 ${JSON.stringify({...JSON.parse(body), report: id.padStart(32, '0')})}`);
    }
    posts++;
    return new Response(null, {status: 403});
  };
  const result = await report({env, coreApi, fetcher, sleep: async () => {}});
  assert.equal(posts, 5);
  assert.equal(result.refused, 5);
}));

test('gives up after three retries on rate limiting', () => fixture(async ({env, coreApi}) => {
  let posts = 0;
  const delays = [];
  const fetcher = async (url) => {
    url = String(url);
    if (url.includes('/attempts/')) return Response.json({jobs: [{id: 1, status: 'completed', conclusion: 'failure', steps: [{name: 'stoop'}], check_run_url: 'https://api.github.com/check-runs/5'}]});
    if (url.endsWith('/logs')) return new Response(`stoop: metrics-v1 ${body}`);
    posts++;
    return new Response(null, {status: 429, headers: {'retry-after': '120'}});
  };
  const result = await report({env, coreApi, fetcher, sleep: async (ms) => delays.push(ms)});
  assert.equal(posts, 4);
  assert.deepEqual(delays, [60000, 60000, 60000]);
  assert.equal(result.failed, 1);
}));

test('retries transient collector responses and masks the claim before uploading', () => fixture(async ({env, coreApi, calls}) => {
  coreApi.getInput = (key) => key === 'claim' ? 'true' : '';
  let posts = 0;
  const artifact = {async uploadArtifact(name, files, root, options) {
    assert.equal(name, 'stoop-badge'); assert.equal(options.retentionDays, 1);
    const badge = 'a'.repeat(26);
    assert.deepEqual(JSON.parse(await readFile(files[0])), {badge, svg: `https://metrics.stoop.build/b/${badge}.svg`});
    assert.deepEqual(calls.at(-1), ['secret', 'a'.repeat(26)]);
  }};
  const fetcher = async (url) => {
    url = String(url);
    if (url.includes('/attempts/')) return Response.json({jobs: [{id: 1, status: 'completed', conclusion: 'success', steps: [{name: 'stoop'}], check_run_url: 'https://api.github.com/check-runs/5'}]});
    if (url.endsWith('/logs')) return new Response(`stoop: metrics-v1 ${body}`);
    if (url.endsWith('/v1/claim')) return Response.json({badge: 'a'.repeat(26)});
    posts++;
    return posts === 1 ? new Response(null, {status: 429, headers: {'retry-after': '1'}}) : new Response(null, {status: 204});
  };
  const result = await report({env, coreApi, fetcher, artifact, sleep: async () => {}});
  assert.equal(result.reported, 1);
  assert.equal(posts, 2);
  assert.ok(calls.some((x) => x[0] === 'token' && x[1] === 'https://metrics.stoop.build'));
}));
