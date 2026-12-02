import test from 'node:test';
import assert from 'node:assert/strict';
import {mkdtemp, mkdir, readFile, rm, writeFile} from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import {archiveFor} from '../fixtures/cache-plant/index.mjs';
import {unpack} from '../src/lib/unpack.js';

for (const [kind, reason] of [
  ['absolute', process.platform === 'win32' ? 'a member path has a forbidden character' : 'a member is outside the store'],
  ['parent', 'a member path escapes the store'],
  ['link', 'an unsupported member type'],
  ['oversize', 'the archive is too large when unpacked'],
  ['unknown', 'an unsupported member type'],
]) {
  test(`E1 ${kind} fixture is refused before publication`, async () => {
    const root = await mkdtemp(path.join(os.tmpdir(), 'stoop-e1-'));
    try {
      const workspace = path.join(root, 'work', 'repo');
      const store = path.join(root, 'temp', 'stoop', 'store');
      const stage = path.join(root, 'stage');
      const archive = path.join(root, 'archive');
      await mkdir(workspace, {recursive: true});
      await writeFile(archive, archiveFor(kind, store, workspace));
      await assert.rejects(unpack(archive, stage, store, workspace), {message: reason});
      await assert.rejects(readFile(path.join(stage, 'accepted-before-refusal')), {code: 'ENOENT'});
      await assert.rejects(readFile(path.join(path.dirname(store), `e1-sentinel-${kind}`)), {code: 'ENOENT'});
    } finally {
      await rm(root, {recursive: true, force: true});
    }
  });
}
