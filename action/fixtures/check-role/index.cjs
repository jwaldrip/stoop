const {spawnSync} = require('node:child_process');
const path = require('node:path');

// The producer writes the cache; exercise the consumer role, a job that can read the cache but not
// write it, against the same real cache service.
const result = spawnSync(process.execPath, [path.resolve(__dirname, '../../dist/main.cjs')], {
  stdio: 'inherit',
  env: {...process.env, ACTIONS_CACHE_MODE: 'read'},
});
if (result.error) throw result.error;
process.exitCode = result.status ?? 1;
