import {test} from 'node:test';
import assert from 'node:assert/strict';
import {readFile} from 'node:fs/promises';
import {extractBody, projectFor, validateBody} from '../src/lib/metrics-line.js';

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

test('accepts exactly one canonical line with this repository project', async () => {
  const [{body}] = JSON.parse(await readFile(new URL('../../collector/schema/report-vectors.json', import.meta.url)));
  const report = JSON.parse(body);
  report.project = projectFor('Owner/Repo');
  const line = `stoop: metrics-v1 ${JSON.stringify(report)}`;
  assert.equal(extractBody(`2026-01-01T00:00:00.000Z ${line}\n`, 'owner/repo'), JSON.stringify(report));
  assert.equal(extractBody(`${line}\n${line}`, 'owner/repo'), null);
  assert.equal(extractBody(line, 'other/repo'), null);
});
