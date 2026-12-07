const { spawnSync } = require('node:child_process');
const { Worker, isMainThread } = require('node:worker_threads');

if (!isMainThread) {
  void process.env['GITHUB_' + 'WORKER_PROBE'];
} else if (process.argv[2] === 'grandchild') {
  void process.env['GITHUB_' + 'GRANDCHILD_PROBE'];
} else if (process.argv[2] === 'child') {
  void process.env['GITHUB_' + 'CHILD_PROBE'];
  let result;
  if (process.platform === 'win32') {
    result = spawnSync(process.execPath, [__filename, 'grandchild'], { stdio: 'inherit' });
  } else {
    result = spawnSync('/bin/sh', ['-c', '"$1" "$2" grandchild', 'stoop', process.execPath, __filename], { stdio: 'inherit' });
  }
  if (result.status !== 0) process.exit(result.status || 1);
} else {
  const result = spawnSync(process.execPath, [__filename, 'child'], { stdio: 'inherit' });
  if (result.status !== 0) process.exit(result.status || 1);
  const worker = new Worker(__filename);
  worker.on('error', error => { throw error; });
  worker.on('exit', code => { if (code) process.exitCode = code; });
}
