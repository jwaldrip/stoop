import {canWriteCache} from './store.js';

/**
 * A job records when it can write the cache, and only checks when it cannot (a read-only cache, such as
 * a fork's). The ref, the event and the attempt do not decide it: a proof is valid for the command and
 * the inputs it observed, not for the kind of job that made it. A scheduled run reuses passes like any
 * other; their maximum age bounds what a file trace cannot see, such as the clock.
 * @param {NodeJS.ProcessEnv} env
 * @returns {{role: 'record'|'check'}}
 */
export function resolveRole(env) {
  return {role: canWriteCache(env.ACTIONS_CACHE_MODE) ? 'record' : 'check'};
}
