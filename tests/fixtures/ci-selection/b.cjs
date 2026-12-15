const {test} = require('node:test');
const assert = require('node:assert/strict');

test('second partition', () => assert.equal(process.env.PART, 'b'));
