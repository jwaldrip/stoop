import {createHash} from 'node:crypto';

/** @param {NodeJS.ProcessEnv} env */
export function cacheScope(env) {
  let scope = (env.GITHUB_JOB ?? '').replace(/[^A-Za-z0-9_-]/g, '_');
  if (scope && env.STOOP_MATRIX !== undefined) {
    scope += `-m${createHash('sha256').update(env.STOOP_MATRIX).digest('hex').slice(0, 8)}`;
  }
  return scope;
}

export function validScope(scope) {
  return /^[A-Za-z0-9_-]{1,128}$/.test(scope);
}

/** @param {string} version @param {NodeJS.ProcessEnv} env */
export function cacheKeys(version, env) {
  const scope = cacheScope(env);
  const prefix = `stoop-${version}-${env.RUNNER_OS}-${env.RUNNER_ARCH}-${scope}.`;
  return {scope, prefix, key: `${prefix}${env.GITHUB_RUN_ID}-${env.GITHUB_RUN_ATTEMPT}`};
}

/** Only the run and attempt may follow the exact job-scoped prefix. */
export function matchesCacheKey(prefix, key) {
  return typeof key === 'string' && key.startsWith(prefix) && /^\d+-\d+$/.test(key.slice(prefix.length));
}
