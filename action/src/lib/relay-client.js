import {DefaultArtifactClient} from '@actions/artifact';

/**
 * The workflow artifacts API as the relay uses it. Listing is one request for one name, so the
 * lookup is a single page and never a walk through the repository's artifacts. Download and upload
 * go through the official client, which handles the signed URLs and the zip.
 */
export function shareBackend() {
  return {
    /** One page, up to 100, of this repository's artifacts with exactly this name. */
    async list({env, token, name, timeoutMs}) {
      const origin = (env.GITHUB_API_URL || 'https://api.github.com').replace(/\/+$/, '');
      const url = `${origin}/repos/${env.GITHUB_REPOSITORY}/actions/artifacts?name=${encodeURIComponent(name)}&per_page=100`;
      const response = await fetch(url, {
        headers: {
          accept: 'application/vnd.github+json',
          authorization: `Bearer ${token}`,
          'x-github-api-version': '2022-11-28',
        },
        signal: AbortSignal.timeout(timeoutMs),
      });
      const remaining = response.headers.get('x-ratelimit-remaining');
      if (!response.ok) {
        await response.body?.cancel();
        const error = new Error(`artifact listing returned HTTP ${response.status}`);
        error.status = response.status;
        error.rateLimited = response.status === 429 || (response.status === 403 && remaining === '0');
        throw error;
      }
      const body = await response.json();
      const artifacts = Array.isArray(body?.artifacts) ? body.artifacts : [];
      // How much of the job token's hourly quota is left, so the lookup can stop spending it.
      if (remaining !== null && /^\d+$/.test(remaining)) Object.defineProperty(artifacts, 'rateRemaining', {value: Number(remaining)});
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
