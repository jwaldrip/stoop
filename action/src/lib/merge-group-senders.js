const MAX_POLICY_BYTES = 1024;
const MAX_RESPONSE_BYTES = 8 * 1024;

// Read the live default branch, its policy and the checked commit together. Never resolve a
// policy in the workspace or on a ref supplied by a workflow, a PR or the merge queue.
const QUERY = `query($owner:String!, $name:String!, $at:GitObjectID!, $path:String!) {
  repository(owner:$owner, name:$name) {
    databaseId nameWithOwner isFork
    owner { login ... on Organization { databaseId } ... on User { databaseId } }
    defaultBranchRef {
      name
      target {
        oid
        ... on Commit {
          policy: file(path:$path) {
            path mode
            object { __typename ... on Blob { byteSize isBinary isTruncated text } }
          }
          ordinary: file(path:".github/stoop-pull-request-senders") {
            path mode
            object { __typename ... on Blob { byteSize isBinary isTruncated text } }
          }
        }
      }
    }
    merge: object(oid:$at) { ... on Commit { oid parents(first:2) { totalCount nodes { oid } } } }
  }
}`;

function matchesId(value, expected) {
  return Number.isSafeInteger(value) && value > 0 && String(value) === expected;
}

function sameRepository(repo, env) {
  if (typeof repo?.full_name !== 'string' || repo.full_name !== env.GITHUB_REPOSITORY || repo.fork !== false ||
      !matchesId(repo.id, env.GITHUB_REPOSITORY_ID) || !matchesId(repo.owner?.id, env.GITHUB_REPOSITORY_OWNER_ID)) return false;
  const [owner, name, extra] = repo.full_name.split('/');
  return extra === undefined && /^[a-z0-9](?:[a-z0-9-]{0,37}[a-z0-9])?$/i.test(owner) &&
    !!name && /^[a-z0-9._-]{1,100}$/i.test(name) && name !== '.' && name !== '..' &&
    repo.name === name && repo.owner.login === owner &&
    (env.GITHUB_REPOSITORY_OWNER === undefined || env.GITHUB_REPOSITORY_OWNER === owner);
}

function validSha(value) {
  return typeof value === 'string' && /^[0-9a-f]{40}$/.test(value) && value !== '0'.repeat(40);
}

function validBranch(branch) {
  return typeof branch === 'string' && branch.length <= 255 && !branch.includes('..') &&
    !/^(?:refs|gh-readonly-queue)\//.test(branch) && branch.split('/').every((part) =>
      /^[a-z0-9_][a-z0-9._-]*$/i.test(part) && !part.endsWith('.') && !part.endsWith('.lock'));
}

function queueParent(group, branch, env) {
  const prefix = `refs/heads/gh-readonly-queue/${branch}/`;
  if (group?.base_ref !== `refs/heads/${branch}` || typeof group.head_ref !== 'string' ||
      group.head_ref !== env.GITHUB_REF || !group.head_ref.startsWith(prefix) ||
      !validSha(group.base_sha) || !validSha(group.head_sha) || group.base_sha === group.head_sha ||
      group.head_sha !== env.GITHUB_SHA || (group.head_commit !== undefined && group.head_commit?.id !== group.head_sha)) return;
  // A group can build on an earlier group rather than on the live default-branch tip.
  const match = /^pr-([1-9]\d{0,15})-([0-9a-f]{40})$/.exec(group.head_ref.slice(prefix.length));
  if (match && Number.isSafeInteger(Number(match[1])) && validSha(match[2]) && match[2] !== group.head_sha) return match[2];
}

function matchesPullRequest({number, pull_request: pr}, branch, env) {
  return Number.isSafeInteger(number) && number > 0 && pr?.number === number &&
    env.GITHUB_REF === `refs/pull/${number}/merge` && pr.state === 'open' &&
    sameRepository(pr.base?.repo, env) && sameRepository(pr.head?.repo, env) &&
    pr.base.ref === branch && env.GITHUB_BASE_REF === branch && pr.head.ref === env.GITHUB_HEAD_REF &&
    typeof pr.head.ref === 'string' && pr.head.ref.length > 0 &&
    validSha(pr.base.sha) && validSha(pr.head.sha) && validSha(env.GITHUB_SHA) &&
    pr.base.sha !== pr.head.sha && pr.base.sha !== env.GITHUB_SHA && pr.head.sha !== env.GITHUB_SHA;
}

function matchesBatch(payload, branch, env) {
  const {pull_request: pr, sender} = payload;
  return matchesPullRequest(payload, branch, env) && pr.draft === false &&
    pr.user?.type === 'Bot' && pr.user.login === sender.login && pr.user.id === sender.id &&
    /^merge-batch\/v1\/[0-9a-f]{64}$/.test(pr.head.ref);
}

async function readRepository(fetcher, variables, token, signal) {
  const response = await fetcher('https://api.github.com/graphql', {
    method: 'POST', redirect: 'error', signal,
    headers: {authorization: `Bearer ${token}`, 'content-type': 'application/json'},
    body: JSON.stringify({query: QUERY, variables}),
  });
  const length = response.headers.get('content-length');
  if (response.status !== 200 || response.redirected || !response.body ||
      (length !== null && (!/^\d+$/.test(length) || Number(length) > MAX_RESPONSE_BYTES))) return;
  const chunks = [];
  let size = 0;
  for await (const chunk of response.body) {
    size += chunk.byteLength;
    if (size > MAX_RESPONSE_BYTES) return;
    chunks.push(chunk);
  }
  const doc = JSON.parse(new TextDecoder('utf-8', {fatal: true}).decode(Buffer.concat(chunks, size)));
  if (doc && !Object.hasOwn(doc, 'errors')) return doc.data?.repository;
}

function listsSender(entry, path, id) {
  // A symlink is also a blob. Never parse its target as a bot ID.
  if (entry?.path !== path || (entry.mode !== 0o100644 && entry.mode !== 0o100755)) return false;
  const file = entry.object;
  if (file?.__typename !== 'Blob' || file.isBinary !== false || file.isTruncated !== false ||
      typeof file.text !== 'string' || file.byteSize > MAX_POLICY_BYTES || file.byteSize !== Buffer.byteLength(file.text)) return false;
  const ids = file.text.replace(/\n$/, '').split('\n');
  return ids.length <= 4 && new Set(ids).size === ids.length && ids.includes(String(id)) &&
    ids.every((line) => /^[1-9]\d{0,15}$/.test(line) && Number.isSafeInteger(Number(line)));
}

/** Only for a custom Bot that passed the common managed event and actor checks. */
export async function pinnedManagedSender(env, payload, token, signal, fetcher = fetch) {
  const {repository, sender, action} = payload;
  if (env.GITHUB_SERVER_URL !== 'https://github.com' || env.GITHUB_TRIGGERING_ACTOR !== sender.login ||
      !/^[a-z0-9][a-z0-9_-]*\[bot\]$/i.test(sender.login) || !matchesId(sender.id, env.GITHUB_ACTOR_ID) ||
      !sameRepository(repository, env) || !validBranch(repository.default_branch) ||
      typeof token !== 'string' || !/^[!-~]+$/.test(token) ||
      !env.ACTIONS_ID_TOKEN_REQUEST_URL || !env.ACTIONS_ID_TOKEN_REQUEST_TOKEN) return false;

  const branch = repository.default_branch;
  let policy, first, second;
  if (env.GITHUB_EVENT_NAME === 'merge_group' && action === 'checks_requested') {
    first = queueParent(payload.merge_group, branch, env);
    if (!first) return false;
    policy = 'stoop-merge-group-senders';
  } else if (env.GITHUB_EVENT_NAME === 'pull_request' && ['opened', 'reopened', 'synchronize'].includes(action)) {
    if (!matchesPullRequest(payload, branch, env)) return false;
    first = payload.pull_request.base.sha;
    second = payload.pull_request.head.sha;
    policy = action !== 'reopened' && matchesBatch(payload, branch, env)
      ? 'stoop-batch-senders' : 'stoop-pull-request-senders';
  } else return false;

  const path = `.github/${policy}`;
  const current = await readRepository(fetcher, {
    owner: repository.owner.login, name: repository.name, at: env.GITHUB_SHA, path,
  }, token, signal);
  if (signal.aborted || current?.isFork !== false || current.databaseId !== repository.id ||
      current.nameWithOwner !== repository.full_name || current.owner?.databaseId !== repository.owner.id ||
      current.owner.login !== repository.owner.login || current.defaultBranchRef?.name !== branch ||
      !validSha(current.defaultBranchRef.target?.oid) || current.merge?.oid !== env.GITHUB_SHA) return false;
  const parents = current.merge.parents;
  if (parents?.totalCount !== 2 || !Array.isArray(parents.nodes) || parents.nodes.length !== 2) return false;
  const parent = parents.nodes[1]?.oid;
  return parents.nodes[0]?.oid === first && validSha(parent) && parent !== first && parent !== env.GITHUB_SHA &&
    (second === undefined || parent === second) &&
    (listsSender(current.defaultBranchRef.target.policy, path, sender.id) ||
      (policy === 'stoop-batch-senders' && listsSender(current.defaultBranchRef.target.ordinary,
        '.github/stoop-pull-request-senders', sender.id)));
}
