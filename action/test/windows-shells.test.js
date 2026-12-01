import test from 'node:test';
import assert from 'node:assert/strict';
import {spawnSync} from 'node:child_process';
import {access, mkdir, mkdtemp, readFile, rm, writeFile} from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import {fileURLToPath} from 'node:url';
import {installShim} from '../src/lib/install.js';

const windows = process.platform === 'win32';
const actionDir = fileURLToPath(new URL('..', import.meta.url));
const probe = path.join(actionDir, 'fixtures', 'argv-probe.cjs');
const forward = path.join(actionDir, 'fixtures', 'forward-argv.cmd');
const samples = ['alpha', 'value with spaces', 'marks&more', "it's", '"double quotes"',
  '*', '?', 'bang!name', 'caret^name', 'pipe|name', 'angle<name>', 'percent%STOOP_TEST_PERCENT%', 'trailing\\'];
const sq = (word) => `'${String(word).replace(/'/g, "''")}'`;
const sh = (word) => `'${String(word).replace(/'/g, "'\\''")}'`;
const cmd = (word) => `"${String(word).replace(/%/g, '%%')}"`;

for (const shell of ['cmd', 'pwsh', 'powershell', 'bash']) {
  test(`Windows ${shell} resolves the installed shim and preserves native argv and status`, {skip: !windows}, async () => {
    const root = await mkdtemp(path.join(os.tmpdir(), `stoop-${shell}-`));
    try {
      const bin = path.join(root, 'stoop', 'bin');
      await mkdir(bin, {recursive: true});
      await installShim(actionDir, bin, true);
      const filename = path.join(root, shell === 'cmd' ? 'case.cmd' : shell === 'bash' ? 'case.sh' : 'case.ps1');
      const out = (name) => path.join(root, name);
      const direct = out('direct.json');
      const actual = out('actual.json');
      const batchActual = out('batch-actual.json');
      const pipeDirect = out('pipe-direct.json');
      const pipeActual = out('pipe-actual.json');
      const resolution = out('resolution.txt');
      const statusFile = out('status.txt');
      const cmdExit = out('exit3.cmd');
      const canary = out('injected');
      await writeFile(cmdExit, '@echo off\r\nexit /b 3\r\n');
      let text;
      let file;
      let args;
      let options = {};
      if (shell === 'cmd') {
        const words = samples.map(cmd).join(' ');
        text = [
          '@echo off', `where stoop.cmd > ${cmd(resolution)}`,
          `set "STOOP_ARGV_OUTPUT=${direct}"`, `call ${cmd(process.execPath)} ${cmd(probe)} ${words}`,
          `set "STOOP_ARGV_OUTPUT=${actual}"`, `call stoop run -- ${cmd(process.execPath)} ${cmd(probe)} ${words}`,
          ...[0, 7, 256, 257].flatMap((status) => [
            `call ${cmd(process.execPath)} -e "process.exit(${status})"`, `>>${cmd(statusFile)} echo %errorlevel%`,
            `call stoop run -- ${cmd(process.execPath)} -e "process.exit(${status})"`, `>>${cmd(statusFile)} echo %errorlevel%`,
          ]),
          `call ${cmd(cmdExit)}`, `>>${cmd(statusFile)} echo %errorlevel%`,
          `call stoop run -- ${cmd(cmdExit)}`, `>>${cmd(statusFile)} echo %errorlevel%`,
          'exit /b 0', '',
        ].join('\r\n');
        file = process.env.ComSpec || 'cmd.exe';
        args = ['/D', '/E:ON', '/V:OFF', '/S', '/C', `"CALL "${filename}""`];
        options = {windowsVerbatimArguments: true};
      } else if (shell === 'bash') {
        const words = samples.map(sh).join(' ');
        text = [
          'set +e', `command -v stoop > ${sh(resolution)}`,
          `export STOOP_ARGV_OUTPUT=${sh(direct)}`, `${sh(process.execPath)} ${sh(probe)} ${words}`,
          `export STOOP_ARGV_OUTPUT=${sh(actual)}`, `stoop run -- ${sh(process.execPath)} ${sh(probe)} ${words}`,
          ...[0, 7, 256, 257].flatMap((status) => [
            `${sh(process.execPath)} -e 'process.exit(${status})'`, `echo $? >> ${sh(statusFile)}`,
            `stoop run -- ${sh(process.execPath)} -e 'process.exit(${status})'`, `echo $? >> ${sh(statusFile)}`,
          ]),
          `${sh(cmdExit)}`, `echo $? >> ${sh(statusFile)}`,
          `stoop run -- ${sh(cmdExit)}`, `echo $? >> ${sh(statusFile)}`,
          'exit 0', '',
        ].join('\n');
        file = path.join(process.env.ProgramFiles, 'Git', 'bin', 'bash.exe');
        args = ['--noprofile', '--norc', '-e', '-o', 'pipefail', filename];
      } else {
        const words = samples.map(sq).join(' ');
        text = [
          "$ErrorActionPreference = 'stop'", `(Get-Command stoop).Source | Set-Content -LiteralPath ${sq(resolution)} -Encoding UTF8`,
          `$env:STOOP_ARGV_OUTPUT = ${sq(direct)}`, `& ${sq(process.execPath)} ${sq(probe)} ${words}`,
          `$env:STOOP_ARGV_OUTPUT = ${sq(actual)}`, `stoop run -- ${sq(process.execPath)} ${sq(probe)} ${words}`,
          `$env:STOOP_ARGV_OUTPUT = ${sq(batchActual)}`, `stoop run -- ${sq(forward)} ${words}`,
          ...[0, 7, 256, 257].flatMap((status) => [
            `& ${sq(process.execPath)} -e ${sq(`process.exit(${status})`)}`, `$LASTEXITCODE | Add-Content -LiteralPath ${sq(statusFile)} -Encoding UTF8`,
            `stoop run -- ${sq(process.execPath)} -e ${sq(`process.exit(${status})`)}`, `$LASTEXITCODE | Add-Content -LiteralPath ${sq(statusFile)} -Encoding UTF8`,
          ]),
          `& ${sq(cmdExit)}`, `$LASTEXITCODE | Add-Content -LiteralPath ${sq(statusFile)} -Encoding UTF8`,
          `stoop run -- ${sq(cmdExit)}`, `$LASTEXITCODE | Add-Content -LiteralPath ${sq(statusFile)} -Encoding UTF8`,
          "$env:STOOP_READ_STDIN = '1'",
          `$env:STOOP_ARGV_OUTPUT = ${sq(pipeDirect)}`, `'input' | & ${sq(process.execPath)} ${sq(probe)}`,
          `$env:STOOP_ARGV_OUTPUT = ${sq(pipeActual)}`, `'input' | stoop run -- ${sq(process.execPath)} ${sq(probe)}`,
          'exit 0', '',
        ].join('\r\n');
        file = shell === 'pwsh' ? 'pwsh.exe' : 'powershell.exe';
        args = ['-NoLogo', '-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass', '-Command', `. ${sq(filename)}`];
      }
      await writeFile(filename, text);
      const result = spawnSync(file, args, {...options, encoding: 'utf8', timeout: 20000, stdio: ['ignore', 'pipe', 'pipe'],
        windowsHide: true, env: {...process.env, PATH: `${bin};${process.env.PATH}`, RUNNER_TEMP: root,
          STOOP_NO_RECORD: '1', STOOP_TEST_NODE: process.execPath, STOOP_TEST_PROBE: probe,
          STOOP_TEST_PERCENT: 'expanded', STOOP_SHIM_BASH: '1'}});
      assert.ifError(result.error);
      assert.equal(result.status, 0, `${result.stdout}\n${result.stderr}`);
      const resolved = (await readFile(resolution, 'utf8')).replace(/^\ufeff/, '').trim().split(/\r?\n/)[0];
      console.log(`${shell} resolves stoop to: ${resolved}`);
      const extension = shell === 'cmd' ? '.cmd' : shell === 'bash' ? '' : '.ps1';
      assert.ok(resolved.toLowerCase().endsWith(`stoop${extension}`), `resolved ${resolved}`);
      const directArgs = JSON.parse(await readFile(direct, 'utf8')).argv;
      const actualArgs = JSON.parse(await readFile(actual, 'utf8')).argv;
      console.log(`${shell} direct argv: ${JSON.stringify(directArgs)}`);
      console.log(`${shell} stoop argv: ${JSON.stringify(actualArgs)}`);
      assert.deepEqual(actualArgs, directArgs);
      if (shell === 'pwsh' || shell === 'powershell') {
        assert.deepEqual(JSON.parse(await readFile(batchActual, 'utf8')).argv, directArgs);
        assert.equal(JSON.parse(await readFile(pipeActual, 'utf8')).stdin,
          JSON.parse(await readFile(pipeDirect, 'utf8')).stdin, 'piped stdin must match the native command');
      }
      const statuses = (await readFile(statusFile, 'utf8')).replace(/^\ufeff/, '').trim().split(/\s+/).map(Number);
      console.log(`${shell} direct and stoop statuses: ${JSON.stringify(statuses)}`);
      assert.deepEqual(statuses, shell === 'bash' ? [0, 0, 7, 7, 0, 1, 1, 1, 3, 3]
        : [0, 0, 7, 7, 256, 256, 257, 257, 3, 3]);
      const notes = result.stderr.split(/\r?\n/).filter((line) => line.startsWith('stoop: the command exited '));
      assert.deepEqual(notes, shell === 'bash'
        ? ['stoop: the command exited 256, which bash would report as 0; exiting 1'] : []);
      if (shell === 'cmd') {
        const command = `"call stoop run -- "${process.execPath}" -e "process.exit(7)""`;
        const shadow = spawnSync(file, ['/d', '/v:off', '/s', '/c', command], {
          windowsVerbatimArguments: true, windowsHide: true, timeout: 5000, stdio: 'ignore',
          env: {...process.env, PATH: `${bin};${process.env.PATH}`, ERRORLEVEL: '0', STOOP_NO_RECORD: '1'},
        });
        assert.ifError(shadow.error);
        assert.equal(shadow.status, 7, 'an ERRORLEVEL environment variable must not shadow the child status');
      }
      await assert.rejects(access(canary), {code: 'ENOENT'});
      const marker = path.join(root, 'stoop', 'shim-failed');
      const failCommand = shell === 'cmd'
        ? `"call stoop run -- "${process.execPath}" -e "process.exit(7)""`
        : shell === 'bash'
          ? `stoop run -- ${sh(process.execPath)} -e 'process.exit(7)'; exit $?`
          : `stoop run -- ${sq(process.execPath)} -e 'process.exit(7)'; exit $LASTEXITCODE`;
      const failArgs = shell === 'cmd' ? ['/d', '/v:off', '/s', '/c', failCommand]
        : shell === 'bash' ? ['--noprofile', '--norc', '-c', failCommand]
          : ['-NoLogo', '-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass', '-Command', failCommand];
      for (const [noRecord, shouldMark] of [['0', true], ['1', false]]) {
        await rm(marker, {force: true});
        const failure = spawnSync(file, failArgs, {...options, encoding: 'utf8', timeout: 10000,
          stdio: ['ignore', 'pipe', 'pipe'], windowsHide: true,
          env: {...process.env, PATH: `${bin};${process.env.PATH}`, RUNNER_TEMP: root,
            STOOP_NO_RECORD: noRecord, STOOP_OFF: ''}});
        assert.ifError(failure.error);
        assert.equal(failure.status, 7, `${shell}: failed command status with STOOP_NO_RECORD=${noRecord}`);
        assert.equal(await access(marker).then(() => true, () => false), shouldMark,
          `${shell}: failure marker with STOOP_NO_RECORD=${noRecord}`);
      }
      await rm(marker, {force: true});
      await assert.rejects(access(path.join(root, 'stoop', 'shim-failed')), {code: 'ENOENT'});
    } finally {
      await rm(root, {recursive: true, force: true});
    }
  });
}
