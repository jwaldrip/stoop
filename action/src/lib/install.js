import {createHash} from 'node:crypto';
import {execFile as execFileCallback} from 'node:child_process';
import {chmod, copyFile, lstat, mkdir, mkdtemp, readFile, rm, writeFile} from 'node:fs/promises';
import path from 'node:path';
import {promisify} from 'node:util';
import {describe} from './log.js';
import {targetFor, validateRelease} from './release.js';

const execFile = promisify(execFileCallback);
const RELEASE_BASE = 'https://github.com/jwaldrip/stoop/releases/download';
const LOOPBACK_HOSTS = new Set(['127.0.0.1', '[::1]']);
const REDIRECT_STATUS = new Set([301, 302, 303, 307, 308]);
const MAX_REDIRECTS = 5;
const REQUEST_TIMEOUT_MS = 30000;
const COMMAND_TIMEOUT_MS = 30000;
const PAUSES_MS = [2000, 4000, 6000];

/**
 * Runs a binary. A Windows launcher (.cmd or .bat) cannot run directly, so it goes through cmd.exe.
 * @param {string} file
 * @param {string[]} args
 * @param {import('node:child_process').ExecFileOptions} options
 */
export function runBinary(file, args, options) {
  if (process.platform === 'win32' && /\.(cmd|bat)$/i.test(file)) {
    const line = `"${[file, ...args].map((word) => `"${word}"`).join(' ')}"`;
    return execFile(process.env.ComSpec || 'cmd.exe', ['/d', '/s', '/c', line],
      {...options, windowsVerbatimArguments: true});
  }
  return execFile(file, args, options);
}

/**
 * Production downloads use https only. A test may name a loopback base URL and nothing else.
 * @returns {URL}
 */
function checkUrl(url, test) {
  const parsed = new URL(url);
  if (test) {
    if (!['http:', 'https:'].includes(parsed.protocol) || !LOOPBACK_HOSTS.has(parsed.hostname)
      || parsed.username || parsed.password) {
      throw new Error('test download URL must be loopback');
    }
  } else if (parsed.protocol !== 'https:') {
    throw new Error('release download requires https');
  }
  return parsed;
}

async function fetchFollowingRedirects(url, test, signal) {
  let current = url;
  for (let hop = 0; hop <= MAX_REDIRECTS; hop++) {
    checkUrl(current, test);
    const response = await fetch(current, {redirect: 'manual', signal});
    if (REDIRECT_STATUS.has(response.status)) {
      const location = response.headers.get('location');
      await response.body?.cancel().catch(() => {});
      if (!location) throw new Error('release redirect has no location');
      current = new URL(location, current).href;
      continue;
    }
    if (!response.ok) throw new Error(`release download returned HTTP ${response.status}`);
    return Buffer.from(await response.arrayBuffer());
  }
  throw new Error('too many release redirects');
}

/** Four attempts, with pauses of 2, 4 and 6 seconds between them. */
async function download(url, test, {timeoutMs = REQUEST_TIMEOUT_MS, pauses = PAUSES_MS} = {}) {
  let failure;
  for (let attempt = 0; attempt <= pauses.length; attempt++) {
    try {
      return await fetchFollowingRedirects(url, test, AbortSignal.timeout(timeoutMs));
    } catch (error) {
      failure = error;
      if (attempt < pauses.length) await new Promise((resolve) => setTimeout(resolve, pauses[attempt]));
    }
  }
  throw failure;
}

/** Copies the POSIX shim, and on Windows its launcher, into the bin directory. Returns the shim's path. */
export async function installShim(actionDir, binDir, windows) {
  await mkdir(binDir, {recursive: true});
  const file = path.join(binDir, 'stoop');
  await rm(file, {force: true});
  await copyFile(path.join(actionDir, 'fallback', 'stoop'), file);
  await chmod(file, 0o555);
  if (windows) {
    await rm(path.join(binDir, 'stoop.cmd'), {force: true});
    await copyFile(path.join(actionDir, 'fallback', 'stoop.cmd'), path.join(binDir, 'stoop.cmd'));
  }
  return file;
}

async function shimResult(actionDir, binDir, windows, fields) {
  const file = await installShim(actionDir, binDir, windows);
  return {shim: true, file, ...fields};
}

/** A binary the caller supplies runs once for its version. Nothing about it is verified. */
async function installSupplied(binary, env, binDir, windows, target) {
  const {stdout} = await runBinary(binary, ['--version'], {env, timeout: COMMAND_TIMEOUT_MS, windowsHide: true});
  const match = /^stoop\s+(\S+)\s*$/.exec(stdout);
  if (!match) throw new Error('the binary did not report a stoop version');
  const version = match[1].replace(/[^A-Za-z0-9._-]/g, '_');
  const extension = windows && /\.(exe|cmd|bat)$/i.test(binary) ? path.extname(binary).toLowerCase() : '';
  const file = path.join(binDir, `stoop${extension}`);
  if (path.resolve(binary) !== path.resolve(file)) {
    await rm(file, {force: true});
    await copyFile(binary, file);
  }
  if (!windows) await chmod(file, 0o555);
  return {shim: false, file, version, target};
}

/**
 * Downloads the pinned archive, checks its digest, extracts the binary with the system tar, and runs
 * `--version` on it before it is installed.
 */
async function installRelease({env, binDir, release, assetTarget, target, testBaseUrl, testDownloadOptions}) {
  const test = testBaseUrl !== undefined;
  const base = (testBaseUrl ?? RELEASE_BASE).replace(/\/$/, '');
  checkUrl(base, test);
  const url = `${base}/v${release.version}/stoop-${release.version}-${assetTarget}.tar.gz`;
  const archive = await download(url, test, test ? testDownloadOptions : undefined);
  if (createHash('sha256').update(archive).digest('hex') !== release.digest) {
    throw new Error('release digest mismatch');
  }
  const work = await mkdtemp(path.join(path.dirname(binDir), 'download-'));
  try {
    const archivePath = path.join(work, 'release.tar.gz');
    await writeFile(archivePath, archive, {mode: 0o600});
    await execFile('tar', ['-xzf', archivePath, '-C', work, 'stoop'], {timeout: COMMAND_TIMEOUT_MS, windowsHide: true});
    const extracted = path.join(work, 'stoop');
    if (!(await lstat(extracted)).isFile()) throw new Error('release stoop is not a regular file');
    await chmod(extracted, 0o555);
    const {stdout} = await runBinary(extracted, ['--version'], {timeout: COMMAND_TIMEOUT_MS, windowsHide: true});
    if (stdout.trim() !== `stoop ${release.version}`) throw new Error('release version mismatch');
    const file = path.join(binDir, 'stoop');
    await rm(file, {force: true});
    await copyFile(extracted, file);
    await chmod(file, 0o555);
    return {shim: false, file, version: release.version, target};
  } finally {
    await rm(work, {recursive: true, force: true});
  }
}

/**
 * Installs stoop for this job. It never throws: every failure becomes the shim with a reason.
 * @param {{env: NodeJS.ProcessEnv, actionDir: string, binDir: string, binary?: string, mode: string,
 *          manifest?: object, testBaseUrl?: string}} options
 */
export async function install(options) {
  const {env, actionDir, binDir, binary = '', mode} = options;
  const windows = env.RUNNER_OS === 'Windows';
  const assetTarget = targetFor(env.RUNNER_OS, env.RUNNER_ARCH);
  const target = assetTarget ?? `${env.RUNNER_OS}-${env.RUNNER_ARCH}`;
  if (mode === 'off') return shimResult(actionDir, binDir, windows, {target, version: null, reason: 'off'});
  let version = null;
  try {
    await mkdir(binDir, {recursive: true});
    if (binary) return await installSupplied(binary, env, binDir, windows, target);
    const manifest = options.manifest ?? JSON.parse(await readFile(path.join(actionDir, 'release.json'), 'utf8'));
    version = typeof manifest?.version === 'string' ? manifest.version : null;
    const release = validateRelease(manifest, assetTarget);
    return await installRelease({env, binDir, release, assetTarget, target, testBaseUrl: options.testBaseUrl,
      testDownloadOptions: options.testDownloadOptions});
  } catch (error) {
    return shimResult(actionDir, binDir, windows, {target, version, reason: describe(error)});
  }
}
