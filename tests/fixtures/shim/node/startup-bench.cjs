const { spawnSync } = require('node:child_process');
for (let i = 0; i < 50; i++) {
  const start = process.hrtime.bigint();
  const result = spawnSync(process.execPath, ['-e', ''], { stdio: 'ignore' });
  if (result.status !== 0) process.exit(result.status || 1);
  console.log('STARTUP_NS=' + (process.hrtime.bigint() - start));
}
