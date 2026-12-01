import {createHash} from 'node:crypto';

/** @param {NodeJS.ProcessEnv} env */
export function cacheScope(env) {
  let scope = (env.GITHUB_JOB ?? '').replace(/[^A-Za-z0-9_-]/g, '_');
  if (env.STOOP_MATRIX !== undefined) {
    scope += `-m${createHash('sha256').update(env.STOOP_MATRIX).digest('hex').slice(0, 8)}`;
  }
  return scope;
}

/** @param {string} version @param {NodeJS.ProcessEnv} env */
export function cacheKeys(version, env) {
  const prefix = `stoop-${version}-${env.RUNNER_OS}-${env.RUNNER_ARCH}-${cacheScope(env)}-`;
  return {prefix, key: `${prefix}${env.GITHUB_RUN_ID}-${env.GITHUB_RUN_ATTEMPT}`};
}
