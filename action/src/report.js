import * as core from '@actions/core';
import {DefaultArtifactClient} from '@actions/artifact';
import {readFile, writeFile, mkdtemp, rm} from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import {extractMetrics} from './lib/metrics-line.js';

const pause = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

function retryDelay(value) {
  if (!value) return 1000;
  const seconds = /^\d+$/.test(value) ? Number(value) : Math.ceil((Date.parse(value) - Date.now()) / 1000);
  return Number.isFinite(seconds) ? Math.max(0, Math.min(60, seconds)) * 1000 : 1000;
}

export function collectorOrigin(value) {
  const url = new URL(value);
  if (url.username || url.password || url.pathname !== '/' || url.search || url.hash ||
      (url.protocol !== 'https:' && !(url.protocol === 'http:' && ['localhost', '127.0.0.1', '[::1]'].includes(url.hostname)))) throw new Error('invalid collector origin');
  return url.origin;
}

export async function report({env, coreApi, fetcher = fetch, artifact = new DefaultArtifactClient(), sleep = pause}) {
  const counts = {reported: 0, timed: 0, skipped: 0, refused: 0, failed: 0};
  let incomplete;
  const request = async (url, token, options = {}) => fetcher(url, {...options, signal: AbortSignal.timeout(30000), headers: {
    accept: 'application/vnd.github+json', 'x-github-api-version': '2022-11-28', authorization: `Bearer ${token}`, ...options.headers,
  }});
  try {
    if (env.STOOP_REPORT?.toLowerCase() === 'off' || env.DO_NOT_TRACK) return counts;
    if (env.GITHUB_EVENT_NAME !== 'workflow_run') { coreApi.warning('stoop report: not a workflow_run event'); return counts; }
    const event = JSON.parse(await readFile(env.GITHUB_EVENT_PATH, 'utf8'));
    const repo = env.GITHUB_REPOSITORY;
    if (!repo || event.repository?.full_name !== repo || event.workflow_run?.head_repository?.full_name !== repo) {
      coreApi.warning('stoop report: repository mismatch'); return counts;
    }
    const input = (name, fallback) => coreApi.getInput(name) || fallback;
    const integer = (name, fallback) => {
      const value = input(name, fallback);
      if (!/^\d+$/.test(value) || !Number.isSafeInteger(Number(value))) throw new Error(`invalid ${name}`);
      return Number(value);
    };
    const reserve = integer('api-reserve', '300');
    const max = integer('max-jobs', '256');
    const token = input('github-token', env.GITHUB_TOKEN || '');
    const origin = collectorOrigin(input('collector-origin', 'https://metrics.stoop.build'));
    const target = new URL(origin);
    const timingAllowed = origin === 'https://metrics.stoop.build' ||
      (target.protocol === 'http:' && ['127.0.0.1', '[::1]'].includes(target.hostname));
    const base = `${env.GITHUB_API_URL || 'https://api.github.com'}/repos/${repo}`;
    const run = event.workflow_run;
    if (!Number.isSafeInteger(run.id) || !Number.isSafeInteger(run.run_attempt)) throw new Error('invalid run identity');
    let remaining = Infinity;
    const api = async (url) => {
      if (remaining < reserve) return null;
      const response = await request(url, token, {redirect: 'manual'});
      const value = response.headers.get('x-ratelimit-remaining');
      if (value !== null && /^\d+$/.test(value)) remaining = Number(value);
      if (!response.ok && !(response.status >= 300 && response.status < 400)) throw new Error(`GitHub API HTTP ${response.status}`);
      return response;
    };
    const completed = [];
    // Match the CLI: a failed-only rerun can return 502 even at 50 jobs.
    const pageSize = run.run_attempt > 1 ? 25 : 50;
    // Skipped matrix rows don't spend the log budget. Bound the listing separately.
    const scanLimit = Math.max(10_000, max);
    let listed = 0, expected;
    for (let page = 1; max > 0; page++) {
      const response = await api(`${base}/actions/runs/${run.id}/attempts/${run.run_attempt}/jobs?per_page=${pageSize}&page=${page}`);
      if (!response) { incomplete = 'GitHub API reserve reached'; break; }
      const {jobs, total_count: total} = await response.json();
      if (!Array.isArray(jobs) || jobs.length > pageSize ||
          (page > 1 && total !== expected) ||
          (total !== undefined && (!Number.isSafeInteger(total) || total < listed + jobs.length))) {
        throw new Error('invalid jobs response');
      }
      expected = total;
      listed += jobs.length;
      for (const job of jobs) {
        if (job.status === 'completed' && ['success', 'failure'].includes(job.conclusion)) completed.push(job);
      }
      const last = expected === undefined ? jobs.length < pageSize : listed === expected;
      if (!last && jobs.length < pageSize) throw new Error('incomplete job listing');
      if (completed.length > max || (completed.length === max && !last)) {
        incomplete = 'max-jobs reached';
        break;
      }
      if (last) break;
      if (listed >= scanLimit) { incomplete = 'job listing limit reached'; break; }
    }
    // A custom step name says nothing about whether its log has a metrics line.
    const seen = new Set();
    let oidc;
    let consecutive = 0;
    for (let i = 0; i < completed.length && i < max; i++) {
      if (consecutive >= 5) { incomplete = 'five consecutive reporting errors'; break; }
      const job = completed[i];
      try {
        const response = await api(`${base}/actions/jobs/${job.id}/logs`);
        if (!response) { incomplete = 'GitHub API reserve reached'; break; }
        let log;
        if (response.status >= 300 && response.status < 400) {
          const location = response.headers.get('location');
          if (!location) throw new Error('missing log redirect');
          const target = new URL(location, base);
          if (target.protocol !== 'https:') throw new Error('unsafe log redirect');
          const redirected = await fetcher(target, {signal: AbortSignal.timeout(30000)});
          if (!redirected.ok) throw new Error(`log HTTP ${redirected.status}`);
          log = await redirected.text();
        } else log = await response.text();
        const report = extractMetrics(log, repo);
        if (!report) { counts.skipped++; continue; }
        const id = /\/check-runs\/(\d+)$/.exec(job.check_run_url ?? '')?.[1];
        if (!id) { counts.refused++; continue; }
        const body = timingAllowed && report.timed ? report.timed : report.base;
        const {baseline_ms, work_ms, ...counters} = JSON.parse(body);
        const identity = JSON.stringify(counters);
        if (seen.has(identity)) { counts.skipped++; continue; }
        seen.add(identity);
        let sent = false, refused = false, refreshed = false;
        for (let attempt = 0; attempt < 4; attempt++) {
          try {
            oidc ||= await coreApi.getIDToken(`${origin}/v1/reports`);
            const result = await request(`${origin}/v1/reports`, oidc, {method: 'POST', headers: {'content-type': 'application/json', 'X-Stoop-Source-Check-Run-Id': id}, body});
            if (result.status === 204) { sent = true; break; }
            if (result.status === 401 && !refreshed) { refreshed = true; oidc = undefined; attempt--; continue; }
            if ([400, 403, 410, 413, 415].includes(result.status)) { refused = true; break; }
            if (![429, 503].includes(result.status)) break;
            if (attempt < 3) await sleep(retryDelay(result.headers.get('retry-after')));
          } catch { if (attempt < 3) await sleep(1000); }
        }
        if (sent) {
          counts.reported++;
          if (baseline_ms !== undefined && work_ms !== undefined) counts.timed++;
          consecutive = 0;
        }
        else { if (refused) counts.refused++; else counts.failed++; consecutive++; }
      } catch { counts.failed++; consecutive++; }
    }
    if (input('claim', 'false') === 'true') {
      const claimToken = await coreApi.getIDToken(origin);
      const response = await request(`${origin}/v1/claim`, claimToken, {method: 'POST'});
      if (!response.ok) throw new Error(`claim HTTP ${response.status}`);
      const claim = await response.json();
      if (typeof claim.badge !== 'string' || !/^[a-z2-7]{26}$/.test(claim.badge)) throw new Error('invalid claim response');
      coreApi.setSecret(claim.badge);
      const dir = await mkdtemp(path.join(os.tmpdir(), 'stoop-badge-'));
      try {
        const file = path.join(dir, 'badge.json');
        await writeFile(file, JSON.stringify({badge: claim.badge, svg: `${origin}/b/${claim.badge}.svg`}));
        await artifact.uploadArtifact('stoop-badge', [file], dir, {retentionDays: 1});
      } finally { await rm(dir, {recursive: true, force: true}); }
    }
  } catch { counts.failed++; incomplete = 'unable to finish reporting'; }
  finally {
    const headers = ['Reported', 'With timing', 'Skipped', 'Refused', 'Failed'];
    const values = [counts.reported, counts.timed, counts.skipped, counts.refused, counts.failed].map(String);
    if (incomplete) {
      coreApi.warning(`stoop report: incomplete coverage: ${incomplete}`);
      headers.push('Incomplete coverage');
      values.push(incomplete);
    }
    try { await coreApi.summary.addTable([headers, values]).write(); }
    catch { coreApi.warning('stoop report: summary unavailable'); }
  }
  return counts;
}

if (typeof require !== 'undefined' && require.main === module) {
  report({env: process.env, coreApi: core}).catch(() => {}).finally(() => { process.exitCode = 0; });
}
