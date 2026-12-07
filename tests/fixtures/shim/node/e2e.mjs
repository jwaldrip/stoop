import { readFileSync } from 'node:fs';
const key = 'GITHUB_' + 'STOOP_E2E';
console.log('INPUT=' + readFileSync('input.txt', 'utf8').trim());
console.log('VALUE=' + (process.env[key] ?? '<unset>'));
