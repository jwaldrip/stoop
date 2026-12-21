import {test} from 'node:test';
import assert from 'node:assert/strict';
import {mkdtemp, rm, writeFile} from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import {report, collectorOrigin} from '../src/report.js';
import {projectFor} from '../src/lib/metrics-line.js';

const body = () => JSON.stringify({v: 1, source: 'github-actions', report: '0'.repeat(32), seq: 1, project: projectFor('owner/repo'), checks: 1, skipped: 0, skipped_unknown: 0, saved_ms: 0, overhead_ms: 0, largest_saved_ms: 0, longest_unchanged_s: 0, inputs_checked: 0});

test('forwards the timed job unchanged with the correct attempt and check run id', async () => {
  const timed = JSON.stringify({...JSON.parse(body()), baseline_ms: 3278});
  const dir = await mkdtemp(path.join(os.tmpdir(), 'stoop-report-test-'));
  try {
    const eventFile = path.join(dir, 'event.json');
    await writeFile(eventFile, JSON.stringify({repository: {full_name: 'owner/repo'}, workflow_run: {id: 12, run_attempt: 3, head_repository: {full_name: 'owner/repo'}}}));
    const seen = [];
    const summary = {addTable() { return this; }, async write() {}};
    const coreApi = {getInput: () => '', warning() {}, summary, async getIDToken(audience) { seen.push(audience); return 'oidc'; }};
    const fetcher = async (url, options) => {
      url = String(url); seen.push(url);
      if (url.includes('/attempts/3/jobs')) return Response.json({jobs: [{id: 22, status: 'completed', conclusion: 'success', steps: [{name: 'stoop run'}], check_run_url: 'https://api.github.com/repos/owner/repo/check-runs/42'}]});
      if (url.includes('/jobs/22/logs')) return new Response(`stoop: metrics-v1 ${timed}\n`);
      assert.equal(options.headers['X-Stoop-Source-Check-Run-Id'], '42');
      assert.equal(options.body, timed);
      return new Response(null, {status: 204});
    };
    const result = await report({env: {GITHUB_EVENT_NAME: 'workflow_run', GITHUB_EVENT_PATH: eventFile, GITHUB_REPOSITORY: 'owner/repo'}, coreApi, fetcher});
    assert.equal(result.reported, 1);
    assert.ok(seen.includes('https://metrics.stoop.build/v1/reports'));
  } finally { await rm(dir, {recursive: true, force: true}); }
});

test('forwards only matched complete timing to the default collector or HTTP loopback', async () => {
  const dir = await mkdtemp(path.join(os.tmpdir(), 'stoop-report-timing-'));
  try {
    const eventFile = path.join(dir, 'event.json');
    await writeFile(eventFile, JSON.stringify({repository: {full_name: 'owner/repo'}, workflow_run: {id: 12, run_attempt: 3, head_repository: {full_name: 'owner/repo'}}}));
    const base = body();
    const timed = JSON.stringify({...JSON.parse(base), baseline_ms: 100, work_ms: 100});
    const canonical = `stoop: metrics-v1 ${base}`;
    const companion = `stoop: metrics-v1-timed ${timed}`;
    const cases = [
      ['', `${canonical}\n${companion}`, timed, 1, 0],
      ['', `stoop: metrics-v1 ${timed}`, timed, 1, 0],
      ['http://127.0.0.1:3000', `${canonical}\n${companion}`, timed, 1, 0],
      ['http://[::1]:3000', `${canonical}\n${companion}`, timed, 1, 0],
      ['http://localhost:3000', `${canonical}\n${companion}`, base, 0, 0],
      ['https://custom.example', `${canonical}\n${companion}`, base, 0, 0],
      ['', canonical, base, 0, 0],
      ['', `${canonical}\n${companion}\n${companion}`, base, 0, 0],
      ['', `${canonical}\n${companion}\nstoop: metrics-v1-timed malformed`, base, 0, 0],
      ['', `${canonical}\nstoop: metrics-v1-timed {bad}`, base, 0, 0],
      ['', `${canonical}\nstoop: metrics-v1-timed ${JSON.stringify({...JSON.parse(timed), seq: 2})}`, base, 0, 0],
      ['', `${canonical}\nstoop: metrics-v1-timed ${JSON.stringify({...JSON.parse(timed), work_ms: 99})}`, base, 0, 0],
      ['', companion, null, 0, 1],
    ];
    for (const [origin, log, expected, timedCount, skipped] of cases) {
      const sent = [];
      const coreApi = {getInput: (name) => name === 'collector-origin' ? origin : '', warning() {},
        summary: {addTable() { return this; }, async write() {}}, async getIDToken() { return 'oidc'; }};
      const fetcher = async (url, options) => {
        url = String(url);
        if (url.includes('/attempts/3/jobs')) return Response.json({jobs: [{id: 22, status: 'completed', conclusion: 'success', check_run_url: 'https://api.github.com/check-runs/42'}]});
        if (url.endsWith('/jobs/22/logs')) return new Response(log);
        sent.push(options.body);
        return new Response(null, {status: 204});
      };
      const result = await report({env: {GITHUB_EVENT_NAME: 'workflow_run', GITHUB_EVENT_PATH: eventFile, GITHUB_REPOSITORY: 'owner/repo'}, coreApi, fetcher});
      assert.deepEqual(sent, expected === null ? [] : [expected], `${origin} ${log}`);
      assert.equal(result.timed, timedCount);
      assert.equal(result.skipped, skipped);
    }
  } finally { await rm(dir, {recursive: true, force: true}); }
});

test('repeated job counters with and without timing are submitted once per attempt', async () => {
  const dir = await mkdtemp(path.join(os.tmpdir(), 'stoop-report-repeat-'));
  try {
    const event = path.join(dir, 'event');
    await writeFile(event, JSON.stringify({repository: {full_name: 'owner/repo'}, workflow_run: {
      id: 12, run_attempt: 3, head_repository: {full_name: 'owner/repo'}}}));
    const coreApi = {getInput: () => '', warning() {}, async getIDToken() { return 'oidc'; },
      summary: {addTable() { return this; }, async write() {}}};
    const timed = JSON.stringify({...JSON.parse(body()), baseline_ms: 100, work_ms: 100});
    const posted = [];
    const fetcher = async (url, options) => {
      if (String(url).includes('/attempts/')) return Response.json({jobs: [1, 2].map(id => ({
        id, status: 'completed', conclusion: 'success', check_run_url: `https://api.github.com/check-runs/${id}`}))});
      if (String(url).endsWith('/logs')) return new Response(`stoop: metrics-v1 ${body()}\n` +
        (String(url).endsWith('/1/logs') ? `stoop: metrics-v1-timed ${timed}` : ''));
      posted.push(options.body);
      return new Response(null, {status: 204});
    };
    const result = await report({env: {GITHUB_EVENT_NAME: 'workflow_run', GITHUB_EVENT_PATH: event,
      GITHUB_REPOSITORY: 'owner/repo'}, coreApi, fetcher});
    assert.equal(result.timed, 1);
    assert.deepEqual(posted, [timed]);
  } finally { await rm(dir, {recursive: true, force: true}); }
});

test('fetches redirected job logs without GitHub authorization', async () => {
  const dir = await mkdtemp(path.join(os.tmpdir(), 'stoop-report-redirect-'));
  try {
    const eventFile = path.join(dir, 'event.json');
    await writeFile(eventFile, JSON.stringify({repository: {full_name: 'owner/repo'}, workflow_run: {id: 12, run_attempt: 3, head_repository: {full_name: 'owner/repo'}}}));
    const coreApi = {getInput: (name) => name === 'github-token' ? 'github-secret' : '', warning() {}, summary: {addTable() { return this; }, async write() {}}, async getIDToken() { return 'oidc'; }};
    let redirected = false;
    const fetcher = async (url, options) => {
      url = String(url);
      if (url.includes('/attempts/3/jobs')) return Response.json({jobs: [{id: 22, status: 'completed', conclusion: 'failure', steps: [{name: 'stoop'}], check_run_url: 'https://api.github.com/check-runs/42'}]});
      if (url.includes('/jobs/22/logs')) return new Response(null, {status: 302, headers: {location: 'https://logs.example/job'}});
      if (url === 'https://logs.example/job') {
        redirected = true;
        assert.equal(options.headers, undefined);
        return new Response(`stoop: metrics-v1 ${body()}`);
      }
      return new Response(null, {status: 204});
    };
    const result = await report({env: {GITHUB_EVENT_NAME: 'workflow_run', GITHUB_EVENT_PATH: eventFile, GITHUB_REPOSITORY: 'owner/repo'}, coreApi, fetcher});
    assert.equal(redirected, true);
    assert.equal(result.reported, 1);
  } finally { await rm(dir, {recursive: true, force: true}); }
});

test('metrics reporter forwards the same job record across transport configuration without including it', async () => {
  const dir = await mkdtemp(path.join(os.tmpdir(), 'stoop-report-transport-'));
  try {
    const eventFile = path.join(dir, 'event.json');
    await writeFile(eventFile, JSON.stringify({repository: {full_name: 'owner/repo'}, workflow_run: {
      id: 12, run_attempt: 3, head_repository: {full_name: 'owner/repo'}}}));
    for (const transport of [{}, {ACTIONS_CACHE_MODE: 'none'}, {STOOP_RELAY: 'on', STOOP_PEER_RELAY: '1'},
      {STOOP_PASS_MODE: 'on', STOOP_PASS: '/private-input/relay.sock', STOOP_PASS_URL: 'https://pass.example.invalid'}]) {
      const requests = [];
      const audiences = [];
      const coreApi = {getInput: (k) => k === 'max-jobs' ? '2' : '', warning() {}, summary: {addTable() { return this; }, async write() {}},
        async getIDToken(audience) { audiences.push(audience); return 'fixture-oidc'; }};
      const fetcher = async (url, options) => {
        url = String(url);
        requests.push({url, options});
        if (url.includes('/attempts/3/jobs')) return Response.json({jobs: [
          {id: 21, status: 'completed', conclusion: 'success', steps: [{name: 'Stoop plan'}]},
          {id: 22, status: 'completed', conclusion: 'success', steps: [{name: 'Run'}],
            check_run_url: 'https://api.github.com/repos/owner/repo/check-runs/42'},
          {id: 23, status: 'completed', conclusion: 'failure', steps: [{name: 'Test'}]},
        ]});
        if (url.endsWith('/jobs/21/logs')) return new Response('Planning complete');
        if (url.endsWith('/jobs/22/logs')) return new Response(`stoop: metrics-v1 ${body()}\n`);
        return new Response(null, {status: 204});
      };
      const result = await report({env: {...transport, GITHUB_EVENT_NAME: 'workflow_run', GITHUB_EVENT_PATH: eventFile,
        GITHUB_REPOSITORY: 'owner/repo'}, coreApi, fetcher});
      assert.deepEqual(result, {reported: 1, timed: 0, skipped: 1, refused: 0, failed: 0});
      assert.equal(requests.some(({url}) => url.endsWith('/jobs/23/logs')), false);
      assert.deepEqual(audiences, ['https://metrics.stoop.build/v1/reports']);
      const sent = requests.filter((request) => request.options.method === 'POST');
      assert.equal(sent.length, 1);
      assert.equal(sent[0].url, audiences[0]);
      assert.equal(sent[0].options.body, body());
      assert.doesNotMatch(JSON.stringify(sent[0]), /pass\.example|unavailable\.example|private-input|STOOP_PASS|ACTIONS_CACHE_MODE/);
    }
  } finally { await rm(dir, {recursive: true, force: true}); }
});

test('a metrics job beyond a full page survives a provider limit on response size', async (t) => {
  const dir = await mkdtemp(path.join(os.tmpdir(), 'stoop-report-pages-'));
  t.after(() => rm(dir, {recursive: true, force: true}));
  const event = path.join(dir, 'event');
  await writeFile(event, JSON.stringify({repository: {full_name: 'owner/repo'}, workflow_run: {
    id: 12, run_attempt: 3, head_repository: {full_name: 'owner/repo'}}}));
  const env = {GITHUB_EVENT_NAME: 'workflow_run', GITHUB_EVENT_PATH: event, GITHUB_REPOSITORY: 'owner/repo'};
  const posted = [];
  const fetcher = async (url, options) => {
    const {pathname, searchParams} = new URL(url);
    if (pathname.endsWith('/attempts/3/jobs')) {
      const width = Number(searchParams.get('per_page'));
      if (width > 25) return new Response(null, {status: 502});
      const offset = (Number(searchParams.get('page')) - 1) * width;
      if (offset < 50) {
        return Response.json({total_count: 51, jobs: Array.from({length: width}, (_, id) => ({id: offset + id + 1, status: 'completed', conclusion: 'skipped'}))});
      }
      return Response.json({total_count: 51, jobs: [{id: 51, status: 'completed', conclusion: 'success',
        check_run_url: 'https://api.github.com/repos/owner/repo/check-runs/51'}]});
    }
    if (pathname.endsWith('/jobs/51/logs')) return new Response(`stoop: metrics-v1 ${body()}`);
    posted.push(options.headers['X-Stoop-Source-Check-Run-Id']);
    return new Response(null, {status: 204});
  };
  const coreApi = {getInput: (k) => k === 'max-jobs' ? '50' : '', warning() {}, async getIDToken() { return 'oidc'; },
    summary: {addTable() { return this; }, async write() {}}};
  await report({env, coreApi, fetcher});
  assert.deepEqual(posted, ['51']);
});

test('metrics opt-outs suppress GitHub and collector requests', async () => {
  for (const optOut of [{STOOP_REPORT: 'off'}, {DO_NOT_TRACK: '1'}]) {
    let calls = 0;
    const coreApi = {getInput() { calls++; return ''; }, warning() {},
      summary: {addTable() { return this; }, async write() {}},
      async getIDToken() { calls++; return 'fixture-oidc'; }};
    const result = await report({env: {...optOut, GITHUB_EVENT_NAME: 'workflow_run'},
      coreApi, fetcher: async () => { calls++; throw new Error('unexpected network'); }});
    assert.deepEqual(result, {reported: 0, timed: 0, skipped: 0, refused: 0, failed: 0});
    assert.equal(calls, 0);
  }
});

test('rejects non-loopback HTTP collectors', () => {
  assert.throws(() => collectorOrigin('http://example.com'));
  assert.equal(collectorOrigin('http://127.0.0.1:3000'), 'http://127.0.0.1:3000');
});
