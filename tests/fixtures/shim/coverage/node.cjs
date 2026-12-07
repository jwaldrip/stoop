'use strict';

const assert = require('node:assert/strict');
const fs = require('node:fs');
const childProcess = require('node:child_process');
const addon = require('./coverage.node');
const role = process.argv[2] || 'root';
if (role === 'root' && process.env.COVERAGE_UNDECLARED === '1') {
  assert.equal(addon.readPath('data/undeclared-early.txt').toString(), 'undeclared-early');
}

function read(path, expected) {
  assert.equal(fs.readFileSync(path, 'utf8'), expected);
}
function run(command, args) {
  const result = childProcess.spawnSync(command, args, { stdio: 'inherit' });
  assert.equal(result.status, 0, `child exited ${result.status}`);
}
if (process.arch === 'x64') {
  assert.ok(addon.initializeCpu() > 0);
}


read(`data/active-${role}.txt`, `active-${role}`);
read(`data/${role}.txt`, role);
assert.equal(process.env['COVERAGE_' + 'PROBE'], 'present');

if (role === 'root') {
  assert.equal(addon.readPath('data/root.txt').toString(), 'root');
  assert.deepEqual(fs.readdirSync('data/list-repeat'), ['member']);
  assert.deepEqual(fs.readdirSync('data/list-repeat'), ['member']);
  addon.listPath('data/list-native');
  assert.deepEqual(fs.readdirSync('data/list-mixed'), ['member']);
  addon.listPath('data/list-mixed');
  assert.deepEqual(fs.readdirSync('data/list-cross'), ['member']);
  assert.deepEqual(fs.readdirSync('data/listing'), ['member']);
  assert.throws(() => fs.statSync('data/missing.txt'), { code: 'ENOENT' });
  const fd = fs.openSync('data/map-api.txt', 'r');
  try {
    assert.equal(addon.mapFd(fd).toString(), 'api-map');
  } finally {
    fs.closeSync(fd);
  }
  assert.equal(addon.readPath('data/native.txt').toString(), 'native');
  assert.equal(addon.mapPath('data/map-native.txt').toString(), 'native-map');
  run(process.execPath, [__filename, 'child']);
  run('/bin/sh', ['-c', 'exec "$1" "$2" grandchild', 'coverage', process.execPath, __filename]);
  run('/bin/sh', ['-c', 'exec "$1" "$2"', 'coverage', './coverage-native', 'data/raw-child.txt']);
  if (process.env.COVERAGE_UNDECLARED === '1') {
    assert.equal(addon.readPath('data/undeclared.txt').toString(), 'undeclared');
  }
}
if (role === 'child') addon.listPath('data/list-cross');
console.log(`coverage ${role} ok`);
