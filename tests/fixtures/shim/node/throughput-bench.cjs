const fs = require('node:fs');
const start = process.hrtime.bigint();
for (let i = 0; i < 10000; i++) fs.readFileSync('files/' + i);
console.log('THROUGHPUT_NS=' + (process.hrtime.bigint() - start));
