/**
 * @param {NodeJS.ProcessEnv} env
 * @param {object} payload
 * @returns {{role: 'record'|'check', full: boolean}}
 */
export function resolveRole(env, payload) {
  const event = env.GITHUB_EVENT_NAME;
  const ref = env.GITHUB_REF ?? '';
  const repository = payload && typeof payload === 'object' ? payload.repository : undefined;
  let branch = repository && typeof repository.default_branch === 'string'
    ? repository.default_branch : '';
  if (!branch && event === 'schedule' && ref.startsWith('refs/heads/')) {
    branch = ref.slice('refs/heads/'.length);
  }
  const trusted = event === 'push' || event === 'schedule' || event === 'workflow_dispatch';
  const record = env.GITHUB_RUN_ATTEMPT === '1' && trusted && branch !== '' && ref === `refs/heads/${branch}`;
  return {role: record ? 'record' : 'check', full: record && event === 'schedule'};
}
