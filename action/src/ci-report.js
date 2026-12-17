import * as core from '@actions/core';
import {DefaultArtifactClient} from '@actions/artifact';
import {mkdtemp, readFile, rm, stat} from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import {fileURLToPath} from 'node:url';
import {install, runBinary} from './lib/install.js';
import {childEnv} from './lib/child-env.js';
import {comparisonOf, executions, publishHosted} from './lib/hosted-publish.js';

const integer = (value) => Number.isSafeInteger(value) && value >= 0;
const count = (value) => integer(value) ? value : null;

function duration(ms) {
  if (ms < 1000) return `${ms} ms`;
  if (ms < 60000) return `${ms / 1000} s`;
  return `${Math.floor(ms / 60000)} m ${ms % 60000 / 1000} s`;
}

function comparisonLines(pair, savings) {
  if (!pair?.matched) {
    if (savings.unknown && !savings.realized_ms) return ['Time saved: no measured savings. Some durations are missing.', ''];
    return [`Time saved: ${savings.unknown ? 'at least ' : ''}${duration(savings.realized_ms)} (${duration(savings.planner_ms)} in omitted jobs, ${duration(savings.post_launch_ms)} from reuse inside jobs).`, ''];
  }
  const delta = pair.without_ms - pair.with_ms;
  const difference = delta === 0 ? 'No change' : `${duration(Math.abs(delta))} ${delta > 0 ? 'saved' : 'added'}`;
  return [
    '| Without Stoop (estimate) | With Stoop | Difference |',
    '| ---: | ---: | ---: |',
    `| ${duration(pair.without_ms)} | ${duration(pair.with_ms)} | ${difference} |`, '',
    `Command time for ${pair.matched} ${pair.matched === 1 ? 'command' : 'commands'} with both timings.` +
      (pair.unmatched ? ` Missing pairs: ${pair.unmatched}.` : ''), '',
  ];
}

// Only fixed strings and validated numbers reach the job summary.
export function summaryFor(document, repo, runId, attempt, artifactId, artifactRunId = runId, isCurrentRun = true) {
  const run = document?.runs?.[0];
  const savings = run?.savings;
  if (document?.schema !== 'stoop.ci.report/1' || document.repo !== repo ||
      !Array.isArray(document.runs) || document.runs.length !== 1 ||
      String(run.id) !== runId || String(run.attempt) !== attempt || !Array.isArray(run.jobs) ||
      !integer(run.pending) || !savings ||
      !['realized_ms', 'planner_ms', 'post_launch_ms', 'projected_ms', 'overlap_commands', 'unknown', 'unverified', 'conflicts'].every((key) => integer(savings[key])) ||
      savings.realized_ms !== savings.planner_ms + savings.post_launch_ms) throw new Error('invalid report');
  const coverage = {complete: 0, partial: 0, unavailable: 0, untracked: 0, pending: 0, 'not-run': 0};
  const totals = {commands: 0, ran: 0, skipped: 0, recorded: 0, failed: 0, would_skip: 0};
  let missingTotals = false;
  for (const job of run.jobs) {
    if (!Object.hasOwn(coverage, job?.coverage)) throw new Error('invalid job coverage');
    coverage[job.coverage]++;
    if (job.totals != null) {
      for (const key of Object.keys(totals).filter((key) => key !== 'ran')) {
        const raw = job.totals[key];
        if (raw == null) { missingTotals = true; continue; }
        const value = count(raw);
        if (value === null || !Number.isSafeInteger(totals[key] + value)) throw new Error('invalid job totals');
        totals[key] += value;
      }
      const {commands, skipped, exited_early: early} = job.totals;
      if (commands == null || skipped == null || early == null) missingTotals = true;
      totals.ran += executions(job.totals);
      if (!Number.isSafeInteger(totals.ran)) throw new Error('invalid job totals');
    }
  }
  if (coverage.pending !== run.pending) throw new Error('invalid pending count');
  const pair = comparisonOf(run);
  const lines = [
    '## Stoop CI report', '',
    ...comparisonLines(pair, savings),
    `[Download HTML and JSON](https://github.com/${repo}/actions/runs/${artifactRunId}/artifacts/${artifactId})`, '',
    '<details><summary>Jobs and evidence</summary>', '',
    `Jobs: ${run.jobs.length} total, ${coverage.complete} complete, ${coverage.partial} partial, ${coverage.unavailable} unavailable, ${coverage.untracked} untracked, ${coverage['not-run']} not run.`,
    ...(run.pending ? [`${run.pending} ${run.pending === 1 ? 'job' : 'jobs'} still running${isCurrentRun ? ', including this one' : ''}.`] : []),
    `Observed commands${missingTotals ? ' (incomplete counts)' : ''}: ${totals.commands} total, ${totals.ran} ran, ${totals.skipped} skipped, ${totals.recorded} recorded, ${totals.failed} failed.`,
    ...(savings.projected_ms ? [`Historical projection: ${duration(savings.projected_ms)}. Excluded from savings.`] : []),
    ...(totals.would_skip ? [`Historical skip predictions: ${totals.would_skip}.`] : []),
    `Unknown durations: ${savings.unknown}; unverified: ${savings.unverified}; conflicts: ${savings.conflicts}; overlapping commands: ${savings.overlap_commands}.`,
    '', '</details>', '',
  ];
  return {text: lines.join('\n'), partial: Boolean(pair?.unmatched) || missingTotals || coverage.partial + coverage.unavailable + coverage.untracked > 0 || savings.unknown + savings.unverified + savings.conflicts > 0};
}

export async function ciReport({env, coreApi, artifact, installer = install, execute = runBinary, publisher = publishHosted, fetcher = fetch}) {
  const repo = env.GITHUB_REPOSITORY || '';
  const artifactRunId = env.GITHUB_RUN_ID || '';
  const reporterAttempt = env.GITHUB_RUN_ATTEMPT || '';
  let runId = artifactRunId;
  let attempt = reporterAttempt;
  let event = null;
  if (env.GITHUB_EVENT_NAME === 'workflow_run') {
    const eventInfo = await stat(env.GITHUB_EVENT_PATH);
    if (!eventInfo.isFile() || eventInfo.size > 4 * 1024 * 1024) throw new Error('invalid workflow event');
    event = JSON.parse(await readFile(env.GITHUB_EVENT_PATH, 'utf8'));
    if (event.repository?.full_name !== repo || !event.workflow_run) throw new Error('source repository mismatch');
    runId = String(event.workflow_run.id);
    attempt = String(event.workflow_run.run_attempt);
  }
  if (!/^[A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+$/.test(repo) || repo.split('/').some((part) => part === '.' || part === '..') ||
      !/^[1-9]\d*$/.test(artifactRunId) || !Number.isSafeInteger(Number(artifactRunId)) ||
      !/^[1-9]\d*$/.test(reporterAttempt) || !Number.isSafeInteger(Number(reporterAttempt)) ||
      !/^[1-9]\d*$/.test(runId) || !/^[1-9]\d*$/.test(attempt) || !Number.isSafeInteger(Number(runId)) || !Number.isSafeInteger(Number(attempt))) throw new Error('invalid GitHub run identity');
  const mode = coreApi.getInput('publish') || 'off';
  const commandChoice = coreApi.getInput('publish-commands') || 'false';
  if (!['off', 'private', 'public'].includes(mode) || !['true', 'false'].includes(commandChoice)) throw new Error('invalid publish setting');
  const retention = coreApi.getInput('retention-days') || '7';
  if (!/^[1-9]\d*$/.test(retention) || Number(retention) > 90) throw new Error('invalid retention-days');
  const token = coreApi.getInput('github-token');
  if (!token) throw new Error('github-token is required');
  coreApi.setSecret(token);
  const dir = await mkdtemp(path.join(env.RUNNER_TEMP || os.tmpdir(), 'stoop-ci-report-'));
  try {
    // In the bundle, __dirname is ci-report/dist. The installer expects action/release.json.
    const actionDir = typeof __dirname !== 'undefined' ? path.resolve(__dirname, '../../action') : path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
    const safeEnv = childEnv(env);
    delete safeEnv.GITHUB_TOKEN;
    delete safeEnv.GH_TOKEN;
    const binary = await installer({env: safeEnv, actionDir, binDir: path.join(dir, 'bin'), binary: coreApi.getInput('binary'), mode: 'on'});
    if (binary.shim) throw new Error('Stoop installation returned a shim');
    const json = path.join(dir, 'stoop-ci-report.json');
    const html = path.join(dir, 'stoop-ci-report.html');
    await execute(binary.file, ['report', 'ci', '--repo', repo, '--run', `${runId}:${attempt}`, '--format', 'json', '--output', json], {env: {...safeEnv, GH_TOKEN: token}, windowsHide: true});
    const info = await stat(json);
    if (!info.isFile() || info.size === 0 || info.size > 64 * 1024 * 1024) throw new Error('invalid JSON report');
    const document = JSON.parse(await readFile(json, 'utf8'));
    // Validate identity and data before uploading or handing it to the hook.
    summaryFor(document, repo, runId, attempt, 1);
    await execute(binary.file, ['report', 'ci', '--input', json, '--format', 'html', '--output', html], {env: safeEnv, windowsHide: true});
    const htmlInfo = await stat(html);
    if (!htmlInfo.isFile() || htmlInfo.size === 0) throw new Error('invalid HTML report');
    const artifactName = `stoop-ci-report-${attempt}${event ? `-reporter-${reporterAttempt}` : ''}`;
    const uploaded = await artifact.uploadArtifact(artifactName, [html, json], dir, {retentionDays: Number(retention)});
    if (!Number.isSafeInteger(uploaded?.id) || uploaded.id <= 0) throw new Error('artifact upload returned no ID');
    const summary = summaryFor(document, repo, runId, attempt, uploaded.id, artifactRunId, event === null);
    if (summary.partial) coreApi.warning('Stoop CI report contains partial or unavailable evidence.');
    coreApi.setOutput('artifact-id', String(uploaded.id));
    let published;
    try {
      published = await publisher({env: {...safeEnv, GITHUB_REPOSITORY_ID: env.GITHUB_REPOSITORY_ID}, coreApi,
        execute, fetcher, token, repo, source: {id: runId, attempt, event}, document, mode, includeCommands: commandChoice === 'true'});
    } catch {
      await coreApi.summary.addRaw(summary.text).write();
      throw new Error('hosted publication failed');
    }
    let summaryText = summary.text;
    if (published) {
      const prefix = /^(auth|github|v1)\//i.test(repo) ? '/github' : '';
      const history = `https://reports.stoop.build${prefix}/${repo}`;
      summaryText += `\n[Hosted history](${history}) | [Hosted run](${history}/runs/${runId}/attempts/${attempt})\n`;
    }
    await coreApi.summary.addRaw(summaryText).write();
  } finally {
    await rm(dir, {recursive: true, force: true});
  }
}

if (typeof require !== 'undefined' && require.main === module) {
  ciReport({env: process.env, coreApi: core, artifact: new DefaultArtifactClient()})
    .catch(() => core.setFailed('Unable to create the Stoop CI report.'));
}
