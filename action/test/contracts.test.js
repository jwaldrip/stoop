import test from 'node:test';
import assert from 'node:assert/strict';
import {readFile} from 'node:fs/promises';
import {resolveMode} from '../src/lib/mode.js';
import {resolveRole} from '../src/lib/role.js';
import {cacheKeys, matchesCacheKey, validScope} from '../src/lib/key.js';
import {canReadCache, canWriteCache} from '../src/lib/store.js';

test('mode table, overrides and malformed entries', () => {
  for (const [input, job, mode] of [
    ['', 'lint', 'on'], ['on', 'lint', 'on'], ['off', 'lint', 'off'],
    ['on, lint=off, docs=on', 'lint', 'off'], ['on, lint=off, docs=on', 'docs', 'on'],
    ['on, lint=off, docs=on', 'test', 'on'], ['lint=off', 'lint', 'off'],
    ['lint=off', 'test', 'on'], [' off , lint = on ', 'lint', 'on'],
    ['on, 1-e1=off', '1-e1', 'off'], ['on, 1-e1=off', 'e1-b', 'on'],
  ]) assert.equal(resolveMode(input, job).mode, mode, input);
  for (const input of ['oops', 'shadow', 'on,shadow', 'lint=shadow', 'on,docs=shadow,lint=on',
    'lint=off,lint=on', 'lint=oops', 'lint=on=off',
    'on,', ',on', '=on', 'bad.job=on', 'ON']) {
    const result = resolveMode(input, 'lint');
    assert.equal(result.mode, 'off', input);
    assert.match(result.warning, /^invalid mode ".*": .*; stoop is off for this job$/);
  }
});

test('role follows cache write access, not the ref, the event or the attempt', () => {
  const cases = [
    [undefined, 'push', 'record', false],
    [undefined, 'pull_request', 'record', false],
    ['write', 'merge_group', 'record', false],
    ['write-only', 'pull_request', 'record', false],
    ['write', 'pull_request_target', 'record', false],
    [undefined, 'schedule', 'record', true],
    ['write', 'workflow_dispatch', 'record', false],
    ['read', 'pull_request', 'check', false],
    ['read', 'push', 'check', false],
    ['read', 'schedule', 'check', false],
    ['none', 'push', 'check', false],
    [' NONE ', 'workflow_dispatch', 'check', false],
  ];
  for (const [cacheMode, event, role, full] of cases) {
    // The ref and the attempt are varied on purpose: neither may change the answer.
    for (const [ref, attempt] of [['refs/heads/main', '1'], ['refs/heads/feature', '1'], ['refs/pull/7/merge', '3'], ['refs/tags/v1', '2']]) {
      const actual = resolveRole({ACTIONS_CACHE_MODE: cacheMode, GITHUB_EVENT_NAME: event, GITHUB_REF: ref, GITHUB_RUN_ATTEMPT: attempt});
      assert.deepEqual(actual, {role, full}, `${cacheMode} ${event} ${ref} attempt ${attempt}`);
    }
  }
});

test('cache keys follow the explicit scope across jobs', () => {
  const env = {GITHUB_JOB: 'record', RUNNER_OS: 'Linux', RUNNER_ARCH: 'X64', GITHUB_RUN_ID: '123', GITHUB_RUN_ATTEMPT: '1'};
  const expected = 'stoop-0.4.0-Linux-X64-e1-a.123-1';
  assert.equal(cacheKeys('0.4.0', env, 'e1-a').key, expected);
  assert.equal(cacheKeys('0.4.0', {...env, GITHUB_JOB: 'check'}, 'e1-a').key, expected);
  assert.notEqual(cacheKeys('0.4.0', env, 'e1-b').prefix, cacheKeys('0.4.0', env, 'e1-a').prefix);
});

test('compatible releases share a cache prefix that no versioned key can match', () => {
  const env = {RUNNER_OS: 'Linux', RUNNER_ARCH: 'X64', GITHUB_RUN_ID: '123', GITHUB_RUN_ATTEMPT: '2'};
  const generation = 'g0123456789abcdef';
  const saved = cacheKeys('0.4.0', env, 'e1-a', generation);
  assert.equal(saved.key, 'stoop.g0123456789abcdef-Linux-X64-e1-a.123-2');
  const next = cacheKeys('0.4.1', {...env, GITHUB_RUN_ID: '456'}, 'e1-a', generation);
  assert.equal(saved.prefix, next.prefix);
  assert.ok(matchesCacheKey(next.prefix, saved.key));
  for (const other of [
    cacheKeys('0.4.0', env, 'e1-a', 'g0123456789abcdee'),
    cacheKeys('0.4.0', env, 'e1-a-docs', generation),
    cacheKeys('0.4.0', {...env, RUNNER_OS: 'macOS'}, 'e1-a', generation),
    cacheKeys('0.4.0', {...env, RUNNER_ARCH: 'ARM64'}, 'e1-a', generation),
  ]) assert.equal(matchesCacheKey(other.prefix, saved.key), false);
  for (const version of ['0.4.0', 'unreleased', generation, `.${generation}`, `stoop.${generation}`, `${generation}-Linux-X64-e1-a.123-2`]) {
    const legacy = cacheKeys(version, env, 'e1-a');
    assert.equal(matchesCacheKey(next.prefix, legacy.key), false);
    assert.equal(matchesCacheKey(legacy.prefix, saved.key), false);
  }
});

test('scope is literal and validates exactly 1 to 128 permitted characters', () => {
  const env = {GITHUB_JOB: 'test.job', RUNNER_OS: 'Linux', RUNNER_ARCH: 'X64', GITHUB_RUN_ID: '123', GITHUB_RUN_ATTEMPT: '2'};
  assert.deepEqual(cacheKeys('0.4.0', env, '1_test-a'), {
    scope: '1_test-a', prefix: 'stoop-0.4.0-Linux-X64-1_test-a.', key: 'stoop-0.4.0-Linux-X64-1_test-a.123-2',
  });
  for (const scope of ['1', 'x'.repeat(128), '_-abc']) assert.equal(validScope(scope), true, scope);
  for (const scope of ['', undefined, 'x'.repeat(129), 'bad.job', 'bad/one', 'line\nbreak']) {
    assert.equal(validScope(scope), false, String(scope));
  }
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
