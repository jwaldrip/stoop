const {test} = require('node:test');
const assert = require('node:assert/strict');

test('first partition', () => assert.equal(process.env.PART, 'a'));
test('the first partition uses its own input', () => assert.equal(__filename.endsWith('/a.cjs'), true));
