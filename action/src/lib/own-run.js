export const WRITER_EVENTS = new Set(['push', 'merge_group', 'workflow_dispatch', 'repository_dispatch', 'schedule',
  'release', 'create', 'delete', 'deployment', 'deployment_status']);

/**
 * Whether this is the repository's own run, so its passes count. The branch and actor do not
 * matter; code from outside the repository does. A fork's pull request is not the repository's
 * run. Nor are `pull_request_target`, `issue_comment` and `workflow_run`: an outsider can start
 * them with the repository's secrets, and the job cannot prove what it has run.
 * @param {NodeJS.ProcessEnv} env
 */
export function ownRun(env, payload) {
  const id = env.GITHUB_REPOSITORY_ID;
  if (!/^[1-9]\d*$/.test(id ?? '')) return false;
  const event = env.GITHUB_EVENT_NAME ?? '';
  if (WRITER_EVENTS.has(event)) return true;
  return /^pull_request(?:_review|_review_comment)?$/.test(event) &&
    String(payload?.pull_request?.head?.repo?.id ?? '') === id;
}
