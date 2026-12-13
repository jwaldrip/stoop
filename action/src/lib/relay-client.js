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

/**
 * The workflow artifacts API as the relay uses it. Listing is one request for one name, so the
 * lookup is a single page and never a walk through the repository's artifacts. Download and upload
 * go through the official client, which handles the signed URLs and the zip.
 */
export function shareBackend() {
  return {
    /** One page, up to 100, of this repository's artifacts with exactly this name. */
    async list({env, token, name, timeoutMs, signal}) {
      const origin = (env.GITHUB_API_URL || 'https://api.github.com').replace(/\/+$/, '');
      const url = `${origin}/repos/${env.GITHUB_REPOSITORY}/actions/artifacts?name=${encodeURIComponent(name)}&per_page=100`;
      const timeout = AbortSignal.timeout(timeoutMs);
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
      // What is left of the job token's hourly quota, so the lookup can stop spending it.
      Object.defineProperty(artifacts, 'rate', {value: rate});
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
