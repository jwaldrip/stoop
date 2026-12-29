export const WRITER_EVENTS = new Set(['push', 'merge_group', 'workflow_dispatch', 'repository_dispatch', 'schedule',
  'release', 'create', 'delete', 'deployment', 'deployment_status']);
const COLLABORATORS = new Set(['OWNER', 'MEMBER', 'COLLABORATOR']);

/**
 * Whether this is the repository's own run, so its passes count. The event, branch and actor do
 * not matter; code from outside the repository does: a fork's pull request, or a run an outsider
 * can start by itself.
 * @param {NodeJS.ProcessEnv} env
 */
export function ownRun(env, payload) {
  const id = env.GITHUB_REPOSITORY_ID;
  if (!/^[1-9]\d*$/.test(id ?? '')) return false;
  const event = env.GITHUB_EVENT_NAME ?? '';
  if (WRITER_EVENTS.has(event)) return true;
  if (/^pull_request(?:_target|_review|_review_comment)?$/.test(event)) {
    return String(payload?.pull_request?.head?.repo?.id ?? '') === id;
  }
  if (event === 'workflow_run') return String(payload?.workflow_run?.head_repository?.id ?? '') === id;
  return event === 'issue_comment' && COLLABORATORS.has(payload?.comment?.author_association);
}
