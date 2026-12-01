import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {readFile} from 'node:fs/promises';
import {resolveMode} from '../src/lib/mode.js';
import {resolveRole} from '../src/lib/role.js';
import {cacheKeys, cacheScope} from '../src/lib/key.js';
import {canReadCache, canWriteCache} from '../src/lib/store.js';

test('mode table, overrides and malformed entries', () => {
  for (const [input, job, mode] of [
    ['', 'lint', 'on'], ['on', 'lint', 'on'], ['shadow', 'lint', 'shadow'], ['off', 'lint', 'off'],
    ['on, lint=shadow, docs=off', 'lint', 'shadow'], ['on, lint=shadow, docs=off', 'docs', 'off'],
    ['on, lint=shadow, docs=off', 'test', 'on'], ['lint=off', 'lint', 'off'],
    ['lint=off', 'test', 'on'], [' shadow , lint = on ', 'lint', 'on'],
  ]) assert.equal(resolveMode(input, job).mode, mode, input);
  for (const input of ['oops', 'on,shadow', 'lint=off,lint=on', 'lint=oops', 'lint=on=off',
    'on,', ',on', '=on', 'bad.job=on', 'ON']) {
    const result = resolveMode(input, 'lint');
    assert.equal(result.mode, 'off', input);
    assert.match(result.warning, /^invalid mode ".*": .*; stoop is off for this job$/);
  }
});

test('role table only records first-attempt default-branch trusted events', () => {
  const payload = {repository: {default_branch: 'main'}};
  const base = {GITHUB_RUN_ATTEMPT: '1', GITHUB_REF: 'refs/heads/main'};
  const cases = [
    ['push', '1', 'refs/heads/main', payload, 'record', false],
    ['push', '2', 'refs/heads/main', payload, 'check', false],
    ['pull_request', '1', 'refs/heads/main', payload, 'check', false],
    ['schedule', '1', 'refs/heads/main', {}, 'record', true],
    ['workflow_dispatch', '1', 'refs/heads/feature', payload, 'check', false],
    ['push', '1', 'refs/tags/v0.4.0', payload, 'check', false],
    ['pull_request_target', '1', 'refs/heads/main', payload, 'check', false],
    ['merge_group', '1', 'refs/heads/main', payload, 'check', false],
    ['schedule', '2', 'refs/heads/main', payload, 'check', false],
    ['push', '1', 'refs/heads/main', {}, 'check', false],
    ['workflow_dispatch', '1', 'refs/heads/main', payload, 'record', false],
  ];
  for (const [event, attempt, ref, body, role, full] of cases) {
    const actual = resolveRole({...base, GITHUB_EVENT_NAME: event, GITHUB_RUN_ATTEMPT: attempt, GITHUB_REF: ref}, body);
    assert.deepEqual(actual, {role, full}, `${event} ${attempt} ${ref}`);
  }
});

test('keys use job, matrix hash, runner, run and attempt', () => {
  const env = {GITHUB_JOB: 'test.job', RUNNER_OS: 'Linux', RUNNER_ARCH: 'X64', GITHUB_RUN_ID: '123', GITHUB_RUN_ATTEMPT: '2'};
  assert.equal(cacheScope(env), 'test_job');
  assert.deepEqual(cacheKeys('0.4.0', env), {
    scope: 'test_job', prefix: 'stoop-0.4.0-Linux-X64-test_job-', key: 'stoop-0.4.0-Linux-X64-test_job-123-2',
  });
  const matrix = '{"runner":"a"}';
  const hash = createHash('sha256').update(matrix).digest('hex').slice(0, 8);
  assert.equal(cacheScope({...env, STOOP_MATRIX: matrix}), `test_job-m${hash}`);
  assert.equal(cacheScope({...env, STOOP_MATRIX: ''}), `test_job-m${createHash('sha256').update('').digest('hex').slice(0, 8)}`);
});

test('cache mode follows Actions toolkit semantics', () => {
  for (const [mode, read, write] of [
    [undefined, true, true], ['read', true, false], ['write', true, true],
    ['write-only', false, true], ['none', false, false], [' READ ', true, false],
  ]) {
    assert.equal(canReadCache(mode), read, mode);
    assert.equal(canWriteCache(mode), write, mode);
  }
});

test('the root action metadata registers the exact post-if expression', async () => {
  const metadata = await readFile(new URL('../../action.yml', import.meta.url), 'utf8');
  const matches = [...metadata.matchAll(/^\s+post-if:\s*(['"])(.*?)\1\s*$/gm)];
  assert.equal(matches.length, 1);
  assert.equal(matches[0][2], '!cancelled()');
});
