import {mkdir, rm} from 'node:fs/promises';
import path from 'node:path';
import {cacheBackend} from './lib/cache-backend.js';
import {createRelayDispatcher, serveRelay} from './lib/outputs-relay.js';
import {seedDirectory} from './lib/relay-artifacts.js';
import {shareBackend} from './lib/relay-client.js';

/**
 * The outputs relay process. It holds the job's cache credentials and answers `fetch` requests from
 * the stoop CLI on a Unix socket, so the CLI never holds them. Started by the action's main step,
 * stopped by its post step. Arguments: socket path, stoop's base directory, the workspace.
 */
const MAX_LIFETIME_MS = 6 * 60 * 60 * 1000;

async function readCredentials() {
  const chunks = [];
  for await (const chunk of process.stdin) chunks.push(chunk);
  try {
    return JSON.parse(Buffer.concat(chunks).toString('utf8') || '{}');
  } catch {
    return {};
  }
}

async function main() {
  const [socket, base, workspace] = process.argv.slice(2);
  if (!socket || !base || !workspace) throw new Error('usage: relay SOCKET BASE WORKSPACE');
  const credentials = await readCredentials();
  const runtimeToken = typeof credentials.runtimeToken === 'string' ? credentials.runtimeToken : '';
  const githubToken = typeof credentials.githubToken === 'string' ? credentials.githubToken : '';
  const oidcRequestToken = typeof credentials.oidcRequestToken === 'string' ? credentials.oidcRequestToken : '';
  const oidcRequestUrl = typeof credentials.oidcRequestUrl === 'string' ? credentials.oidcRequestUrl : '';
  if (runtimeToken) {
    process.env.ACTIONS_RUNTIME_TOKEN = runtimeToken;
  }
  const dir = path.dirname(socket);
  const incoming = path.join(dir, 'incoming');
  const work = path.join(dir, 'work');
  await mkdir(incoming, {recursive: true, mode: 0o700});
  const cacheApi = cacheBackend();
  const shareApi = shareBackend();
  const handle = createRelayDispatcher({
    cacheApi,
    shareApi,
    env: process.env,
    base,
    work,
    incoming,
    workspace,
    seed: seedDirectory(base),
    cacheEnabled: credentials.cacheEnabled !== false,
    peer: credentials.peer && typeof credentials.peer === 'object' ? credentials.peer : {enabled: false},
    tokens: {runtimeToken, githubToken, oidcRequestToken, oidcRequestUrl},
  });
  const server = await serveRelay({socket, handle});
  const stop = async () => {
    server.close();
    await rm(socket, {force: true});
    process.exit(0);
  };
  process.once('SIGTERM', stop);
  process.once('SIGINT', stop);
  setTimeout(stop, MAX_LIFETIME_MS).unref();
}

main().catch(() => process.exit(1));
