const fs = require('node:fs');

const marker = process.env.STUB_SUMMARY_MARKER ?? '';
const ran = marker !== '' && fs.existsSync(marker) && fs.readFileSync(marker, 'utf8') === 'summary ran';
if (ran) {
  console.log('stoop post ran summary after the failed step');
} else {
  console.error('::error::stoop post did not run summary after the failed step');
  process.exitCode = 1;
}
