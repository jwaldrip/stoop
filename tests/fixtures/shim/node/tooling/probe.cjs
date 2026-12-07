const fs = require('node:fs');
const value = fs.readFileSync('input.txt', 'utf8').trim();
console.log('NPM_PROBE=' + value);
