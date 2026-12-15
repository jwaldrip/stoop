const {test} = require('node:test');
const assert = require('node:assert/strict');

test('first partition', () => assert.equal(process.env.PART, 'a'));
