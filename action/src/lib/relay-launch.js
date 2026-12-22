import {spawn} from 'node:child_process';
import {mkdir, rm} from 'node:fs/promises';
import net from 'node:net';
import path from 'node:path';

/** Longest socket path that fits `sockaddr_un` on every supported runner, with room to spare. */
const MAX_SOCKET_BYTES = 100;
const SECRET_NAMES = [
  'ACTIONS_RUNTIME_TOKEN',
  'ACTIONS_ID_TOKEN_REQUEST_TOKEN',
  'ACTIONS_ID_TOKEN_REQUEST_URL',
  'INPUT_GITHUB-TOKEN',
  'GITHUB_TOKEN',
];

function probe(socket) {
  return new Promise((resolve) => {
    const connection = net.connect(socket);
    connection.once('connect', () => {
      connection.destroy();
      resolve(true);
    });
    connection.once('error', () => resolve(false));
  });
}

const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

/**
 * Starts the outputs relay as its own process, detached from this step so it is still serving when
 * later steps run. The runtime token reaches it through a pipe, never its arguments or its
 * environment, so a later step cannot read it from the process table. Every failure returns a
 * reason instead of throwing: a job without a relay still runs, it just restores nothing from the cache.
 * @param {{env: NodeJS.ProcessEnv, base: string, script: string, workspace: string, nodePath?: string,
 *          timeoutMs?: number, spawnProcess?: typeof spawn, token?: string, cacheEnabled?: boolean, peer?: object}} options
 * @returns {Promise<{pid: number, socket: string, dir: string} | {reason: string}>}
 */
export async function startRelay(options) {
  const {
    env, script, workspace, nodePath = process.execPath, timeoutMs = 5000, spawnProcess = spawn,
    token, cacheEnabled = true, peer,
  } = options;
  const base = path.resolve(options.base);
  const dir = path.join(base, 'relay');
  const socket = path.join(dir, 'relay.sock');
  if (Buffer.byteLength(socket) > MAX_SOCKET_BYTES) return {reason: 'the socket path is too long'};
  let child;
  let reason;
  try {
    await rm(dir, {recursive: true, force: true});
    await mkdir(dir, {recursive: true, mode: 0o700});
    const childEnv = {...env};
    for (const name of SECRET_NAMES) delete childEnv[name];
    // A long-lived process in the checkout blocks the macOS overlay mount.
    child = spawnProcess(nodePath, [path.resolve(script), socket, base, path.resolve(workspace)], {
      cwd: dir, detached: true, stdio: ['pipe', 'ignore', 'ignore'], env: childEnv, windowsHide: true,
    });
    let exited = false;
    child.once('exit', () => { exited = true; });
    child.once('error', () => { exited = true; });
    child.unref();
    child.stdin.on('error', () => {});
    child.stdin.end(JSON.stringify({
      runtimeToken: env.ACTIONS_RUNTIME_TOKEN ?? '',
      githubToken: token ?? env.GITHUB_TOKEN ?? '',
      oidcRequestToken: env.ACTIONS_ID_TOKEN_REQUEST_TOKEN ?? '',
      oidcRequestUrl: env.ACTIONS_ID_TOKEN_REQUEST_URL ?? '',
      cacheEnabled,
      peer: peer ?? {enabled: false},
    }));
    const until = Date.now() + timeoutMs;
    while (reason === undefined) {
      if (await probe(socket)) return {pid: child.pid, socket, dir};
      if (exited) reason = 'the relay exited at start';
      else if (Date.now() >= until) reason = 'the relay did not start listening';
      else await sleep(25);
    }
  } catch (error) {
    reason = error instanceof Error ? error.message : String(error);
  }
  try { child?.kill('SIGKILL'); } catch { /* already gone */ }
  await rm(dir, {recursive: true, force: true});
  return {reason};
}

/** Stops the relay and removes its directory. Never throws. */
export async function stopRelay(relay) {
  if (!relay) return;
  try {
    process.kill(relay.pid, 'SIGTERM');
    const until = Date.now() + 2000;
    for (;;) {
      try {
        process.kill(relay.pid, 0);
      } catch {
        break;
      }
      if (Date.now() >= until) {
        process.kill(relay.pid, 'SIGKILL');
        break;
      }
      await sleep(25);
    }
  } catch {
    // Already gone.
  }
  await rm(relay.dir, {recursive: true, force: true});
}
