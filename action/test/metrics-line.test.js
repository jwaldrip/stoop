import {test} from 'node:test';
import assert from 'node:assert/strict';
import {readFile} from 'node:fs/promises';
import {extractMetrics, projectFor, validateBody} from '../src/lib/metrics-line.js';

test('shared collector vectors', async () => {
  const vectors = JSON.parse(await readFile(new URL('../../collector/schema/report-vectors.json', import.meta.url)));
  for (const {body, valid} of vectors) assert.equal(validateBody(body), valid, body);
});

test('work timing is optional, ordered and consistent with its baseline', async () => {
  const [{body}] = JSON.parse(await readFile(new URL('../../collector/schema/report-vectors.json', import.meta.url)));
  const base = {...JSON.parse(body), source: 'github-actions', skipped: 1, skipped_unknown: 0, saved_ms: 10, largest_saved_ms: 10};
  const timed = {...base, baseline_ms: 30};
  assert.equal(validateBody(JSON.stringify(base)), true);
  assert.equal(validateBody(JSON.stringify(timed)), true);
  assert.equal(validateBody(JSON.stringify({...timed, work_ms: 20})), true);
  for (const bad of [
    {...base, work_ms: 0},
    {...timed, work_ms: 31},
    {...timed, work_ms: 21},
    {...timed, work_ms: -1},
    {...timed, source: 'developer', work_ms: 20},
    {...timed, skipped: 0, saved_ms: 0, largest_saved_ms: 0, work_ms: 20},
  ]) assert.equal(validateBody(JSON.stringify(bad)), false, JSON.stringify(bad));
  const {baseline_ms, ...other} = timed;
  assert.equal(validateBody(JSON.stringify({...other, work_ms: 20, baseline_ms})), false);
  assert.equal(validateBody(JSON.stringify({...timed, skipped: 0, saved_ms: 0, largest_saved_ms: 0, work_ms: 30})), true);
});

test('companion timing must be unique, complete, valid and bound to the canonical body', async () => {
  const [{body}] = JSON.parse(await readFile(new URL('../../collector/schema/report-vectors.json', import.meta.url)));
  const base = JSON.stringify({...JSON.parse(body), source: 'github-actions', project: projectFor('owner/repo'),
    skipped: 1, skipped_unknown: 0, saved_ms: 10, largest_saved_ms: 10});
  const timed = JSON.stringify({...JSON.parse(base), baseline_ms: 30, work_ms: 20});
  const line = `stoop: metrics-v1 ${base}`;
  const companion = `stoop: metrics-v1-timed ${timed}`;
  assert.deepEqual(extractMetrics(`${line}\n2026-01-01T00:00:00.000Z ${companion}`, 'owner/repo'), {base, timed});
  for (const stray of [
    '', `${companion}\n${companion}`, `${companion}\nstoop: metrics-v1-timed broken`,
    'stoop: metrics-v1-timed {broken}', `stoop: metrics-v1-timed ${JSON.stringify({...JSON.parse(base), baseline_ms: 30})}`,
    `stoop: metrics-v1-timed ${JSON.stringify({...JSON.parse(timed), work_ms: 21})}`,
    `stoop: metrics-v1-timed ${JSON.stringify({...JSON.parse(timed), seq: 2})}`,
  ]) {
    assert.deepEqual(extractMetrics(`${line}\n${stray}`, 'owner/repo'), {base, timed: null});
  }
  assert.equal(extractMetrics(companion, 'owner/repo'), null);
});

test('accepts exactly one canonical line with this repository project', async () => {
  const [{body}] = JSON.parse(await readFile(new URL('../../collector/schema/report-vectors.json', import.meta.url)));
  const report = JSON.parse(body);
  report.project = projectFor('Owner/Repo');
  const line = `stoop: metrics-v1 ${JSON.stringify(report)}`;
  assert.deepEqual(extractMetrics(`2026-01-01T00:00:00.000Z ${line}\n`, 'owner/repo'), {base: JSON.stringify(report), timed: null});
  assert.equal(extractMetrics(`${line}\n${line}`, 'owner/repo'), null);
  assert.equal(extractMetrics(line, 'other/repo'), null);
});
