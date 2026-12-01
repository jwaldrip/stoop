const fs = require('node:fs');
const path = require('node:path');

const marker = process.env.STUB_SUMMARY_MARKER ?? '';
const ran = marker !== '' && fs.existsSync(marker) && fs.readFileSync(marker, 'utf8') === 'summary ran';
let store;
try {
  store = JSON.parse(fs.readFileSync(`${marker}.env`, 'utf8')).store;
} catch {}
const expected = path.join(process.env.RUNNER_TEMP, 'stoop', 'store');
if (ran && store === expected) {
  console.log('stoop post ran summary with the exported store after the failed step');
} else {
  console.error('::error::stoop post did not run summary with the exported store after the failed step');
  process.exitCode = 1;
}
