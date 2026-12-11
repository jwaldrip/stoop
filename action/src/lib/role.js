import {canWriteCache} from './store.js';

/**
 * A job records when it can write the cache, and only checks when it cannot (a read-only cache, such as
 * a fork's). The ref, the event and the attempt do not decide it: a proof is valid for the command and
 * the inputs it observed, not for the kind of job that made it. A scheduled run also executes every
 * command, because a file trace cannot see the clock.
 * @param {NodeJS.ProcessEnv} env
 * @returns {{role: 'record'|'check', full: boolean}}
 */
export function resolveRole(env) {
  const record = canWriteCache(env.ACTIONS_CACHE_MODE);
  return {role: record ? 'record' : 'check', full: record && env.GITHUB_EVENT_NAME === 'schedule'};
}
