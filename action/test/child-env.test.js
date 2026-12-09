import test from 'node:test';
import assert from 'node:assert/strict';
import {childEnv} from '../src/lib/child-env.js';

const env = {PATH: '/bin', ACTIONS_CACHE_URL: 'https://cache.example', ACTIONS_ID_TOKEN_REQUEST_URL: 'https://oidc.example',
  ACTIONS_ID_TOKEN_REQUEST_TOKEN: 'request-token', ACTIONS_RUNTIME_TOKEN: 'runtime-token'};

test('a child gets neither the OIDC request pair nor the runtime token', () => {
  assert.deepEqual(childEnv(env, {platform: 'linux'}), {PATH: '/bin', ACTIONS_CACHE_URL: 'https://cache.example'});
  assert.equal(env.ACTIONS_RUNTIME_TOKEN, 'runtime-token', 'the caller keeps its own environment');
});

test('the attesting child gets the OIDC request pair and still no runtime token', () => {
  assert.deepEqual(childEnv(env, {oidc: true, platform: 'linux'}), {PATH: '/bin', ACTIONS_CACHE_URL: 'https://cache.example',
    ACTIONS_ID_TOKEN_REQUEST_URL: 'https://oidc.example', ACTIONS_ID_TOKEN_REQUEST_TOKEN: 'request-token'});
});

test('Windows names match without regard to case; elsewhere another case is another variable', () => {
  const mixed = {Path: 'C:\\Windows', Actions_Runtime_Token: 'runtime-token', actions_id_token_request_url: 'https://oidc.example'};
  assert.deepEqual(childEnv(mixed, {platform: 'win32'}), {Path: 'C:\\Windows'});
  assert.deepEqual(childEnv(mixed, {platform: 'linux'}), mixed);
});
