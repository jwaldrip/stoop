import {test} from 'node:test';
import assert from 'node:assert/strict';
import {mkdtemp, writeFile, chmod, rm} from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import {finish} from '../src/post.js';

test('post reports once only when STOOP_REPORT is unset', {skip: process.platform === 'win32'}, async () => {
  const dir = await mkdtemp(path.join(os.tmpdir(), 'stoop-post-report-'));
  const file = path.join(dir, 'stoop');
  const log = path.join(dir, 'calls');
  const body = JSON.stringify({v: 1, source: 'github-actions', report: '0'.repeat(32), seq: 1, project: '0'.repeat(64), checks: 1, skipped: 0, skipped_unknown: 0, saved_ms: 0, overhead_ms: 0, largest_saved_ms: 0, longest_unchanged_s: 0, inputs_checked: 0});
  const timed = JSON.stringify({...JSON.parse(body), baseline_ms: 100, work_ms: 100});
  await writeFile(file, `#!/bin/sh\necho "$*" >> "$CALLS"\nif [ "$1" = summary ]; then echo 'stoop: totals {"failed":0}'; fi\nif [ "$1" = report ]; then echo 'stoop: metrics-v1 ${body}'; echo 'stoop: metrics-v1-timed ${timed}'; echo 'private stdout'; echo 'private stderr' >&2; fi\n`);
  await chmod(file, 0o700);
  const state = {file, mode: 'on', role: 'check', scope: 'test', shim: false};
  const warnings = [];
  const coreApi = {warning: (v) => warnings.push(v), notice() {}};
  const env = {PATH: process.env.PATH, CALLS: log};
  const original = console.log;
  const originalError = console.error;
  const output = [];
  const errors = [];
  console.log = (line) => output.push(line);
  console.error = (line) => errors.push(line);
  try {
    await finish({env, state, coreApi, cacheApi: {}});
    await finish({env: {...env, STOOP_REPORT: 'end'}, state, coreApi, cacheApi: {}});
    await finish({env: {...env, RUNNER_OS: 'Windows'}, state, coreApi, cacheApi: {}});
    assert.equal(output.filter((line) => line === `stoop: metrics-v1 ${body}`).length, 1);
    assert.equal(output.filter((line) => line === `stoop: metrics-v1-timed ${timed}`).length, 1);
    assert.equal(output.some((line) => line.includes('private')), false);
    assert.equal(errors.some((line) => line.includes('private')), false);
    assert.equal(warnings.length, 0);
  } finally { console.log = original; console.error = originalError; await rm(dir, {recursive: true, force: true}); }
});
