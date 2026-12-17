const OIDC_REQUEST = ['ACTIONS_ID_TOKEN_REQUEST_URL', 'ACTIONS_ID_TOKEN_REQUEST_TOKEN'];
const RUNTIME = ['ACTIONS_RUNTIME_TOKEN'];
/** The token the action lists other refs' artifacts with: the action process holds it, no child does. */
const LISTING = ['INPUT_GITHUB-TOKEN'];

/**
 * The environment for a process the action starts.
 *
 * The runner gives a JavaScript action two credentials that act as the job: the OIDC request
 * variables, which mint identity tokens, and the runtime token, which writes caches and artifacts
 * and which a `run:` step never receives. No child gets the runtime token. Only the child that
 * mints an attestation gets the OIDC request variables, by passing `oidc: true`.
 *
 * Windows environment names are case-insensitive, so they are compared that way there.
 * @param {NodeJS.ProcessEnv} env
 * @param {{oidc?: boolean, platform?: string}} [options]
 * @returns {NodeJS.ProcessEnv}
 */
export function childEnv(env, {oidc = false, platform = process.platform} = {}) {
  const withheld = new Set([...LISTING, 'STOOP_SECRET_KEY', ...(oidc ? RUNTIME : [...OIDC_REQUEST, ...RUNTIME])]);
  const name = platform === 'win32' ? (key) => key.toUpperCase() : (key) => key;
  return Object.fromEntries(Object.entries(env).filter(([key]) => !withheld.has(name(key))));
}
