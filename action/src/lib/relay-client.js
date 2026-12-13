import {DefaultArtifactClient} from '@actions/artifact';

const RATE_HEADERS = {
  limit: 'x-ratelimit-limit', remaining: 'x-ratelimit-remaining', used: 'x-ratelimit-used',
  reset: 'x-ratelimit-reset', resource: 'x-ratelimit-resource', retryAfter: 'retry-after',
};

/** The rate limit headers of a response that are plain words or numbers, by short name. */
function rateOf(headers) {
  const rate = {};
  for (const [name, header] of Object.entries(RATE_HEADERS)) {
    const value = headers.get(header);
    if (value !== null && /^[\w.:-]{1,40}$/.test(value)) rate[name] = /^\d+$/.test(value) ? Number(value) : value;
  }
  return rate;
}

function parseNextLink(header) {
  if (typeof header !== 'string' || !header) return undefined;
  for (const match of header.matchAll(/<([^>]+)>\s*;([^,]*)/g)) {
    const [, href, params] = match;
    const relMatch = /(?:^|;)\s*rel\s*=\s*(?:"([^"]*)"|([^\s;]+))/i.exec(params);
    const rel = relMatch?.[1] ?? relMatch?.[2] ?? '';
    if (rel.split(/\s+/).includes('next')) return href;
  }
  return undefined;
}

export function validateArtifactNextUrl(rawUrl, {env, name, minPage = 2}) {
  if (typeof rawUrl !== 'string' || !rawUrl || !env?.GITHUB_REPOSITORY) return undefined;
  const origin = (env.GITHUB_API_URL || 'https://api.github.com').replace(/\/+$/, '');
  let baseUrl;
  let originPathPrefix;
  try {
    baseUrl = new URL(`${origin}/repos/${env.GITHUB_REPOSITORY}/actions/artifacts`);
    originPathPrefix = new URL(origin).pathname.replace(/\/+$/, '');
  } catch {
    return undefined;
  }
  const repoId = typeof env.GITHUB_REPOSITORY_ID === 'string' && /^\d+$/.test(env.GITHUB_REPOSITORY_ID)
    ? env.GITHUB_REPOSITORY_ID
    : '';
  const repoIdPath = repoId ? `${originPathPrefix}/repositories/${repoId}/actions/artifacts` : '';

  let parsed;
  try {
    parsed = new URL(rawUrl, baseUrl.origin);
  } catch {
    return undefined;
  }
  if (parsed.origin !== baseUrl.origin || parsed.username || parsed.password) return undefined;
  if (parsed.pathname !== baseUrl.pathname && (!repoIdPath || parsed.pathname !== repoIdPath)) return undefined;
  if (parsed.searchParams.get('name') !== name) return undefined;
  if (parsed.searchParams.has('per_page')) {
    const perPage = Number(parsed.searchParams.get('per_page'));
    if (!Number.isSafeInteger(perPage) || perPage < 1 || perPage > 100) return undefined;
  }
  let pageNumber;
  if (parsed.searchParams.has('page')) {
    pageNumber = Number(parsed.searchParams.get('page'));
    if (!Number.isSafeInteger(pageNumber) || pageNumber < minPage) return undefined;
  }
  return {url: parsed.href, page: pageNumber};
}

/**
 * The workflow artifacts API as the relay uses it. Listing queries one exact artifact name at a time
 * (never a repository-wide walk) and preserves rate headers plus validated pagination metadata.
 * Download and upload go through the official client, which handles the signed URLs and the zip.
 */
export function shareBackend() {
  return {
    /** One page, up to 100, of this repository's artifacts with exactly this name. */
    async list({env, token, name, page = 1, nextUrl, timeoutMs, signal}) {
      if (!Number.isSafeInteger(page) || page < 1) {
        throw new RangeError('artifact list page must be a positive integer');
      }
      const origin = (env.GITHUB_API_URL || 'https://api.github.com').replace(/\/+$/, '');
      const baseUrl = new URL(`${origin}/repos/${env.GITHUB_REPOSITORY}/actions/artifacts`);

      let url;
      let effectivePage = page;
      if (nextUrl !== undefined) {
        const checked = validateArtifactNextUrl(nextUrl, {env, name, minPage: 2});
        if (!checked) throw new Error('refused unsafe artifact pagination URL');
        url = checked.url;
        if (checked.page !== undefined) effectivePage = checked.page;
      } else {
        const target = new URL(baseUrl.href);
        target.searchParams.set('name', name);
        target.searchParams.set('per_page', '100');
        if (page > 1) target.searchParams.set('page', String(page));
        url = target.href;
      }

      const timeout = AbortSignal.timeout(Math.max(1, Number(timeoutMs) || 1));
      const requestSignal = signal ? AbortSignal.any([timeout, signal]) : timeout;
      const response = await fetch(url, {
        headers: {
          accept: 'application/vnd.github+json',
          authorization: `Bearer ${token}`,
          'x-github-api-version': '2022-11-28',
        },
        signal: requestSignal,
      });
      const rate = rateOf(response.headers);
      if (!response.ok) {
        await response.body?.cancel();
        const error = new Error(`artifact listing returned HTTP ${response.status}`);
        error.status = response.status;
        error.rate = rate;
        error.rateLimited = response.status === 429 || (response.status === 403 && rate.remaining === 0);
        throw error;
      }
      const body = await response.json();
      const artifacts = Array.isArray(body?.artifacts) ? body.artifacts : [];
      const totalCount = Number.isSafeInteger(body?.total_count) && body.total_count >= 0 ? body.total_count : undefined;
      const rawNext = parseNextLink(response.headers.get('link'));
      const checkedNext = rawNext
        ? validateArtifactNextUrl(rawNext, {env, name, minPage: effectivePage + 1})
        : undefined;
      const safeNextUrl = checkedNext && checkedNext.url !== url && artifacts.length > 0 ? checkedNext.url : undefined;
      // What is left of the job token's hourly quota, so the lookup can stop spending it.
      Object.defineProperty(artifacts, 'rate', {value: rate});
      Object.defineProperty(artifacts, 'page', {value: effectivePage});
      if (totalCount !== undefined) Object.defineProperty(artifacts, 'totalCount', {value: totalCount});
      if (safeNextUrl) Object.defineProperty(artifacts, 'nextUrl', {value: safeNextUrl});
      return artifacts;
    },

    /** Downloads one listed artifact and unpacks it into `into`. */
    async download({env, token, artifact, into}) {
      const [owner, repository] = String(env.GITHUB_REPOSITORY).split('/');
      const response = await new DefaultArtifactClient().downloadArtifact(artifact.id, {
        path: into,
        expectedHash: typeof artifact.digest === 'string' ? artifact.digest : undefined,
        findBy: {token, workflowRunId: artifact.workflow_run.id, repositoryOwner: owner, repositoryName: repository},
      });
      if (response.digestMismatch) throw new Error('the artifact does not match its digest');
    },

    /** Uploads `files` under `root` as one artifact of this run. */
    async upload({name, files, root, retentionDays}) {
      return new DefaultArtifactClient().uploadArtifact(name, files, root, {retentionDays, compressionLevel: 6});
    },
  };
}
