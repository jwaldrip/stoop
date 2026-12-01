const fs = require('node:fs');
const path = require('node:path');
const {spawn} = require('node:child_process');

const directory = path.join(process.env.RUNNER_TEMP, 'stoop-shell-probe');
fs.mkdirSync(directory, {recursive: true});
const shim = path.join(directory, 'stoop');
const launcher = path.join(directory, 'stoop.cmd');
fs.copyFileSync('action/fallback/stoop', shim);
const original = fs.readFileSync('action/fallback/stoop.cmd', 'utf8');
fs.writeFileSync(launcher, original.replace('@echo off', '@echo off\r\necho [stoop-argv] %*'));
const command = `"${launcher}" run -- cmd.exe /d /c exit 7`;
const bashPath = path.join(process.env.ProgramFiles, 'Git', 'bin', 'bash.exe');
const bashLauncher = launcher.replace(/\\/g, '/').replace(/^([A-Za-z]):/, (_match, drive) => `/${drive.toLowerCase()}`);
const cases = [
  ['cmd', process.env.ComSpec || 'cmd.exe', ['/d', '/s', '/c', `"${command}"`], {windowsVerbatimArguments: true}],
  ['powershell', 'pwsh.exe', ['-NoLogo', '-NoProfile', '-NonInteractive', '-Command', `& '${launcher.replace(/'/g, "''")}' run -- cmd.exe /d /c exit 7; exit $LASTEXITCODE`], {}],
  ['git-bash', bashPath, ['--noprofile', '--norc', '-c', `"${bashLauncher}" run -- cmd.exe /d /c exit 7`], {}],
  ['git-bash-no-conversion', bashPath, ['--noprofile', '--norc', '-c', `"${bashLauncher}" run -- cmd.exe /d /c exit 7`], {env: {...process.env, MSYS2_ARG_CONV_EXCL: '*'}}],
];

async function run([name, file, args, options]) {
  return new Promise((resolve) => {
    const child = spawn(file, args, {...options, windowsHide: true, stdio: ['ignore', 'pipe', 'pipe']});
    let output = '';
    let timedOut = false;
    child.stdout.on('data', (data) => { output += data.toString(); });
    child.stderr.on('data', (data) => { output += data.toString(); });
    const timer = setTimeout(() => {
      timedOut = true;
      const killer = spawn('taskkill.exe', ['/F', '/T', '/PID', String(child.pid)], {windowsHide: true, stdio: 'ignore'});
      killer.on('error', () => child.kill());
    }, 5000);
    child.on('error', (error) => { clearTimeout(timer); console.log(`[${name}] spawn error: ${error.message}`); resolve(); });
    child.on('close', (code, signal) => {
      clearTimeout(timer);
      console.log(`[${name}] output:\n${output}[${name}] exit=${code} signal=${signal} timeout=${timedOut}`);
      resolve();
    });
  });
}

(async () => { for (const item of cases) await run(item); })().catch((error) => { console.error(error); process.exitCode = 1; });
