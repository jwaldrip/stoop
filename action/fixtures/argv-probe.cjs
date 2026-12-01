const fs = require('node:fs');
const result = {argv: process.argv.slice(2), nodeOptions: process.env.NODE_OPTIONS ?? null,
  helper: process.env.STOOP_SHIM_NODE_OPTIONS ?? null, bashHelper: process.env.STOOP_SHIM_BASH ?? null};
if (process.env.STOOP_READ_STDIN) result.stdin = fs.readFileSync(0, 'utf8');
if (process.env.STOOP_ARGV_OUTPUT) fs.writeFileSync(process.env.STOOP_ARGV_OUTPUT, JSON.stringify(result));
else process.stdout.write(JSON.stringify(result));
if (process.env.STOOP_EXIT) process.exit(Number(process.env.STOOP_EXIT));
