import {test} from 'node:test';
import assert from 'node:assert/strict';
import {readFile} from 'node:fs/promises';
import {extractBody, projectFor, validateBody} from '../src/lib/metrics-line.js';

test('shared collector vectors', async () => {
  const vectors = JSON.parse(await readFile(new URL('../../collector/schema/report-vectors.json', import.meta.url)));
  for (const {body, valid} of vectors) assert.equal(validateBody(body), valid, body);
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
