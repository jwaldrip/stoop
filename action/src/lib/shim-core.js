import {spawnSync} from 'node:child_process';
import {mkdirSync, statSync, writeFileSync} from 'node:fs';
import path from 'node:path';
import {spawnSync as spawnBatchSync} from 'cross-spawn';
import {safe} from './log.js';

const values = new Set(['--key', '--root', '--store', '--restore', '--outputs-store', '--grace', '--env',
  '--ignore', '--ignore-env', '--env-mention-ignore', '--identity-env', '--max-age', '--observer', '--probe', '--sync', '--status-fd']);
const noRun = new Set(['summary', 'prune', 'pull', 'push', 'forget', 'status', 'ls', 'plan',
  'mcp', 'report', 'help', 'version', '-h', '--help', '-V', '--version']);

function enabled(value = '') {
  // Rust str::trim uses Unicode White_Space, which differs slightly from JS trim().
  const trimmed = value.replace(/^\p{White_Space}+|\p{White_Space}+$/gu, '')
    .replace(/[A-Z]/g, (char) => char.toLowerCase());
  return !['', '0', 'false', 'no', 'off'].includes(trimmed);
}

function isFile(file) {
  try { return statSync(file).isFile(); } catch { return false; }
}

// Windows Command::new appends .exe, not PATHEXT; avoid searching the working directory.
function resolveWindows(command, env) {
  if (!command) return null;
  const executable = path.win32.extname(command) ? command : `${command}.exe`;
  if (/[\\/]/.test(executable) || path.win32.isAbsolute(executable)) {
    const candidate = path.win32.resolve(executable);
    return isFile(candidate) ? candidate : null;
  }
  const system = env.SystemRoot || env.SYSTEMROOT || env.WINDIR || env.windir;
  const paths = [...(system ? [path.win32.join(system, 'System32'), system] : []),
    ...(env.PATH || env.Path || env.path || '').split(';')];
  for (const dir of paths) {
    if (!path.win32.isAbsolute(dir)) continue;
    const candidate = path.win32.join(dir, executable);
    if (isFile(candidate)) return candidate;
  }
  return null;
}

function findBash(env) {
  if (process.platform === 'win32') {
    for (const dir of (env.PATH || env.Path || env.path || '').split(';')) {
      if (!path.win32.isAbsolute(dir) || /\\windows\\system32|\\windowsapps/i.test(dir)) continue;
      const candidate = path.win32.join(dir, 'bash.exe');
      if (isFile(candidate)) return candidate;
    }
  }
  return 'bash';
}

function childEnvironment(env) {
  const child = {...env};
  delete child.STOOP_SHIM_BASH;
  for (const [name, helper] of [['NODE_OPTIONS', 'STOOP_SHIM_NODE_OPTIONS'],
    ['NODE_V8_COVERAGE', 'STOOP_SHIM_NODE_V8_COVERAGE']]) {
    if (Object.hasOwn(child, helper)) {
      if (child[helper]) child[name] = child[helper];
      else delete child[name];
      delete child[helper];
    }
  }
  return child;
}

function recordFailure(env) {
  if (!env.RUNNER_TEMP || enabled(env.STOOP_OFF) || enabled(env.STOOP_NO_RECORD)) return;
  try {
    const directory = path.join(env.RUNNER_TEMP, 'stoop');
    mkdirSync(directory, {recursive: true});
    writeFileSync(path.join(directory, 'shim-failed'), '');
  } catch {
    // Match the shell shim: a marker failure must not hide the command status.
  }
}

export function shellExitStatus(status, bash, platform = process.platform) {
  if (platform === 'win32' && bash && status !== 0 && (status & 0xff) === 0) {
    console.error(`stoop: the command exited ${status}, which bash would report as 0; exiting 1`);
    return 1;
  }
  return status;
}

export function runShim(argv, env = process.env) {
  if (argv.length === 0) return 0;
  const first = argv[0];
  if (first === 'explain') {
    console.log('stoop: would run: stoop is not installed');
    return 1;
  }
  if (first === 'store') return ['verify', 'attest'].includes(argv[1]) ? 1 : 0;
  if (first === 'ci' || first === 'check') {
    console.error(`stoop: cannot run ${first}: stoop is not installed`);
    return 1;
  }
  if (first === 'plan' && argv.includes('--ci')) {
    console.error('stoop: cannot plan CI: stoop is not installed; running all work');
    return 0;
  }
  if (noRun.has(first)) return 0;
  const shell = first === 'sh';
  let i = first === 'run' || shell ? 1 : 0;
  while (i < argv.length) {
    if (argv[i] === '--') { i++; break; }
    if (values.has(argv[i])) { i += Math.min(2, argv.length - i); continue; }
    if (argv[i].startsWith('--')) { i++; continue; }
    break;
  }
  if (i === argv.length) {
    console.error(shell ? 'stoop: sh needs a script path' : 'stoop: nothing to run');
    return 2;
  }
  const args = argv.slice(i);
  if (shell) args.unshift(findBash(env), '--noprofile', '--norc', '-eo', 'pipefail', '--');
  const command = args.shift();
  const resolved = process.platform === 'win32' ? resolveWindows(command, env) : command;
  let status;
  const onSignal = () => {};
  process.on('SIGINT', onSignal);
  if (process.platform === 'win32') process.on('SIGBREAK', onSignal);
  try {
    if (!resolved) throw new Error('not found');
    const spawn = process.platform === 'win32' && /\.(?:cmd|bat)$/i.test(resolved) ? spawnBatchSync : spawnSync;
    const result = spawn(resolved, args, {stdio: 'inherit', env: childEnvironment(env), windowsHide: true});
    if (result.error) throw result.error;
    status = result.status ?? 1;
  } catch {
    console.error(`stoop: cannot run ${safe(command)}`);
    status = 127;
  } finally {
    process.removeListener('SIGINT', onSignal);
    if (process.platform === 'win32') process.removeListener('SIGBREAK', onSignal);
  }
  if (status !== 0) recordFailure(env);
  return status;
}
