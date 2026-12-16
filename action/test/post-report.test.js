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
  await writeFile(file, '#!/bin/sh\necho "$*" >> "$CALLS"\nif [ "$1" = summary ]; then echo \'stoop: totals {"failed":0}\'; fi\nif [ "$1" = report ]; then echo \'stoop: metrics-v1 {"v":1}\'; fi\n');
  await chmod(file, 0o700);
  const state = {file, mode: 'on', role: 'check', scope: 'test', shim: false};
  const warnings = [];
  const coreApi = {warning: (v) => warnings.push(v), notice() {}};
  const env = {PATH: process.env.PATH, CALLS: log};
  const original = console.log;
  const output = [];
  console.log = (line) => output.push(line);
  try {
    await finish({env, state, coreApi, cacheApi: {}});
    await finish({env: {...env, STOOP_REPORT: 'end'}, state, coreApi, cacheApi: {}});
    await finish({env: {...env, RUNNER_OS: 'Windows'}, state, coreApi, cacheApi: {}});
    assert.equal(output.filter((line) => line === 'stoop: metrics-v1 {"v":1}').length, 1);
    assert.equal(warnings.length, 0);
  } finally { console.log = original; await rm(dir, {recursive: true, force: true}); }
});
