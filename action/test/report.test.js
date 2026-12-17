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
      assert.deepEqual(result, {reported: 1, skipped: 1, refused: 0, failed: 0});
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

test('metrics opt-outs suppress GitHub and collector requests', async () => {
  for (const optOut of [{STOOP_REPORT: 'off'}, {DO_NOT_TRACK: '1'}]) {
    let calls = 0;
    const coreApi = {getInput() { calls++; return ''; }, warning() {},
      summary: {addTable() { return this; }, async write() {}},
      async getIDToken() { calls++; return 'fixture-oidc'; }};
    const result = await report({env: {...optOut, GITHUB_EVENT_NAME: 'workflow_run'},
      coreApi, fetcher: async () => { calls++; throw new Error('unexpected network'); }});
    assert.deepEqual(result, {reported: 0, skipped: 0, refused: 0, failed: 0});
    assert.equal(calls, 0);
  }
});

test('rejects non-loopback HTTP collectors', () => {
  assert.throws(() => collectorOrigin('http://example.com'));
  assert.equal(collectorOrigin('http://127.0.0.1:3000'), 'http://127.0.0.1:3000');
});
