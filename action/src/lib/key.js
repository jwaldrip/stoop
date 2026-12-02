export function validScope(scope) {
  return typeof scope === 'string' && scope.length >= 1 && scope.length <= 128 && !/[^A-Za-z0-9_-]/.test(scope);
}

/** @param {string} version @param {NodeJS.ProcessEnv} env @param {string} scope */
export function cacheKeys(version, env, scope) {
  const prefix = `stoop-${version}-${env.RUNNER_OS}-${env.RUNNER_ARCH}-${scope}.`;
  return {scope, prefix, key: `${prefix}${env.GITHUB_RUN_ID}-${env.GITHUB_RUN_ATTEMPT}`};
}

/** Only the run and attempt may follow the exact scope prefix. */
export function matchesCacheKey(prefix, key) {
  return typeof key === 'string' && key.startsWith(prefix) && /^\d+-\d+$(?![\s\S])/.test(key.slice(prefix.length));
}
