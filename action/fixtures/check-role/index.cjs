const {spawnSync} = require('node:child_process');
const path = require('node:path');

// The producer must run on main; exercise the consumer role with the same real cache service.
const result = spawnSync(process.execPath, [path.resolve(__dirname, '../../dist/main.cjs')], {
  stdio: 'inherit',
  env: {...process.env, GITHUB_EVENT_NAME: 'pull_request'},
});
if (result.error) throw result.error;
process.exitCode = result.status ?? 1;
