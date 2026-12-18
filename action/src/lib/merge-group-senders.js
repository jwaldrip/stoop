const POLICY_NAME = 'stoop-merge-group-senders';
const POLICY = `.github/${POLICY_NAME}`;
const MAX_POLICY_BYTES = 1024;

function matchesId(value, expected) {
  return Number.isSafeInteger(value) && value > 0 && String(value) === expected;
}

function sameRepository(repo, env) {
  if (typeof repo?.full_name !== 'string' || repo.full_name !== env.GITHUB_REPOSITORY || repo.fork !== false ||
      !matchesId(repo.id, env.GITHUB_REPOSITORY_ID) || !matchesId(repo.owner?.id, env.GITHUB_REPOSITORY_OWNER_ID)) return false;
  const [owner, name, extra] = repo.full_name.split('/');
  return extra === undefined && /^[a-z0-9](?:[a-z0-9-]{0,37}[a-z0-9])?$/i.test(owner) &&
    !!name && /^[a-z0-9._-]{1,100}$/i.test(name) && name !== '.' && name !== '..' &&
    (repo.name === undefined || repo.name === name) && (repo.owner.login === undefined || repo.owner.login === owner) &&
    (env.GITHUB_REPOSITORY_OWNER === undefined || env.GITHUB_REPOSITORY_OWNER === owner);
}

function validSha(value) {
  return typeof value === 'string' && /^[0-9a-f]{40}$/.test(value) && value !== '0'.repeat(40);
}

function matchesQueue(group, branch, env) {
  if (typeof branch !== 'string' || branch.length > 255 || branch.includes('..') ||
      /^(?:refs|gh-readonly-queue)\//.test(branch) || !branch.split('/').every((part) =>
        /^[a-z0-9_][a-z0-9._-]*$/i.test(part) && !part.endsWith('.') && !part.endsWith('.lock'))) return false;
  const prefix = `refs/heads/gh-readonly-queue/${branch}/`;
  if (group?.base_ref !== `refs/heads/${branch}` || typeof group.head_ref !== 'string' ||
      group.head_ref !== env.GITHUB_REF || !group.head_ref.startsWith(prefix) ||
      !validSha(group.base_sha) || !validSha(group.head_sha) || group.base_sha === group.head_sha ||
      group.head_sha !== env.GITHUB_SHA || (group.head_commit !== undefined && group.head_commit?.id !== group.head_sha)) return false;
  // The suffix identifies the queue ref, not the synthetic commit being built.
  const match = /^pr-([1-9]\d{0,15})-[0-9a-f]{40}$/.exec(group.head_ref.slice(prefix.length));
  return !!match && Number.isSafeInteger(Number(match[1]));
}

// Bound the GitHub JSON envelopes while streaming, independently of the decoded policy limit.
async function githubJson(fetcher, url, init, limit) {
  const response = await fetcher(url, init);
  const length = response.headers.get('content-length');
  if (response.status !== 200 || response.redirected || !response.body ||
      (length !== null && (!/^\d+$/.test(length) || Number(length) > limit))) return;
  const chunks = [];
  let size = 0;
  for await (const chunk of response.body) {
    size += chunk.byteLength;
    if (size > limit) return;
    chunks.push(chunk);
  }
  return JSON.parse(new TextDecoder('utf-8', {fatal: true}).decode(Buffer.concat(chunks, size)));
}

function listsSender(file, id) {
  if (file?.type !== 'file' || file.path !== POLICY || file.name !== POLICY_NAME ||
      'target' in file || 'submodule_git_url' in file || (file.mode !== undefined && !['100644', '100755'].includes(file.mode)) ||
      file.encoding !== 'base64' || !Number.isInteger(file.size) || file.size < 1 || file.size > MAX_POLICY_BYTES ||
      typeof file.content !== 'string' || !/^[A-Za-z0-9+/]+(?:\n[A-Za-z0-9+/]+)*={0,2}\n?$/.test(file.content)) return false;
  const encoded = file.content.replaceAll('\n', '');
  if (encoded.length !== 4 * Math.ceil(file.size / 3)) return false;
  const bytes = Buffer.from(encoded, 'base64');
  if (bytes.length !== file.size || bytes.toString('base64') !== encoded) return false;
  const ids = bytes.toString('latin1').replace(/\n$/, '').split('\n');
  return ids.length <= 4 && new Set(ids).size === ids.length && ids.includes(String(id)) &&
    ids.every((line) => /^[1-9]\d{0,15}$/.test(line) && Number.isSafeInteger(Number(line)));
}

/** Only for a custom Bot that passed the common managed event and actor checks. */
export async function pinnedMergeGroupSender(env, payload, token, signal, fetcher = fetch) {
  const {repository, sender, merge_group: group} = payload;
  if (env.GITHUB_SERVER_URL !== 'https://github.com' || payload.action !== 'checks_requested' ||
      env.GITHUB_TRIGGERING_ACTOR !== sender.login || !/^[a-z0-9][a-z0-9_-]*\[bot\]$/i.test(sender.login) ||
      !matchesId(sender.id, env.GITHUB_ACTOR_ID) || !sameRepository(repository, env) ||
      !matchesQueue(group, repository.default_branch, env) || typeof token !== 'string' || !/^[!-~]+$/.test(token) ||
      !env.ACTIONS_ID_TOKEN_REQUEST_URL || !env.ACTIONS_ID_TOKEN_REQUEST_TOKEN) return false;

  const url = `https://api.github.com/repos/${env.GITHUB_REPOSITORY}`;
  const init = {method: 'GET', redirect: 'error', signal, headers: {
    accept: 'application/vnd.github+json', authorization: `Bearer ${token}`, 'x-github-api-version': '2022-11-28',
  }};
  // A rerun can outlive a default-branch rename or a repository transfer. Never take the
  // policy ref from a checkout, an event ref or a caller-supplied SHA.
  const current = await githubJson(fetcher, url, init, 64 * 1024);
  if (signal.aborted || !sameRepository(current, env) || current.default_branch !== repository.default_branch) return false;
  const ref = encodeURIComponent(`refs/heads/${current.default_branch}`);
  const file = await githubJson(fetcher, `${url}/contents/${POLICY}?ref=${ref}`, init, 8 * 1024);
  return listsSender(file, sender.id);
}
